package saml

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	saml2 "github.com/russellhaering/gosaml2"
	"github.com/russellhaering/gosaml2/types"
	dsig "github.com/russellhaering/goxmldsig"

	"hyperdrop/server/internal/login"
)

const (
	// Skew is how far the provider's clock may be off: each time condition
	// of an answer is judged this much more loosely.
	Skew = 60 * time.Second
	// SubjectMax is the longest NameID taken, in bytes.
	SubjectMax = 256
	// ResponseMax is the most bytes an answer decodes to.
	ResponseMax = 192 << 10
	// AttributeNameMax is the longest attribute name a login may name, in
	// bytes.
	AttributeNameMax = 256
)

// DefaultEmailAttributes are the attributes an email is read from, the first
// present winning, when the login names none: the common name, LDAP's, the
// claim Microsoft Entra and ADFS send and the OID of mail.
var DefaultEmailAttributes = []string{"email", "mail",
	"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", "urn:oid:0.9.2342.19200300.100.1.3"}

// DefaultNameAttributes are the attributes a display name is read from, the
// first present winning, when the login names none.
var DefaultNameAttributes = []string{"displayName", "name",
	"http://schemas.microsoft.com/identity/claims/displayname", "urn:oid:2.16.840.1.113730.3.1.241"}

const (
	statusSuccess   = "urn:oasis:names:tc:SAML:2.0:status:Success"
	formatTransient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	// maxInflated bounds what the library would inflate a deflated answer
	// to; prescan keeps it from ever inflating one.
	maxInflated = 1 << 20
)

// Config is one SAML login.
type Config struct {
	IdP                              IdP
	EmailAttribute, NameAttribute    string           // "" = the defaults, in order
	RequiredAttribute, RequiredValue string           // "" = none
	Now                              func() time.Time // nil: time.Now
}

// Provider is a login.Provider for one SAML identity provider.
type Provider struct {
	cfg        Config
	sso        *url.URL
	certs      []*x509.Certificate
	emailAttrs []string
	nameAttrs  []string
}

var _ login.Provider = (*Provider)(nil)

// New answers a provider for c. It refuses an entity id ParseMetadata would
// refuse, an SSO address that is not an absolute http or https address, no
// certificate or more than MaxCertificates, one that is not an X.509
// certificate with a key ParseMetadata takes, a required attribute without
// its value or a value without its attribute, and an attribute name longer
// than AttributeNameMax bytes or holding a control character.
func New(c Config) (*Provider, error) {
	if err := entityIDValid(c.IdP.EntityID); err != nil {
		return nil, err
	}
	sso, err := url.Parse(c.IdP.SSOURL)
	if err != nil || (sso.Scheme != "https" && sso.Scheme != "http") || sso.Host == "" ||
		strings.IndexFunc(c.IdP.SSOURL, unicode.IsControl) >= 0 {
		return nil, fmt.Errorf("saml: the sign-in address %q is not an http or https address", short(c.IdP.SSOURL))
	}
	if n := len(c.IdP.Certificates); n == 0 || n > MaxCertificates {
		return nil, fmt.Errorf("saml: %d signing certificates; 1 to %d are taken", n, MaxCertificates)
	}
	p := &Provider{cfg: c, sso: sso}
	for _, der := range c.IdP.Certificates {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("saml: a signing certificate is not an X.509 certificate: %v", err)
		}
		if err := keyTaken(cert.PublicKey); err != nil {
			return nil, err
		}
		p.certs = append(p.certs, cert)
	}
	if (c.RequiredAttribute == "") != (c.RequiredValue == "") {
		return nil, errors.New("saml: a required attribute and its value are named together or not at all")
	}
	for _, name := range []string{c.EmailAttribute, c.NameAttribute, c.RequiredAttribute} {
		if len(name) > AttributeNameMax || !utf8.ValidString(name) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return nil, fmt.Errorf("saml: the attribute name %q is longer than %d bytes or holds a control character", short(name), AttributeNameMax)
		}
	}
	p.emailAttrs, p.nameAttrs = DefaultEmailAttributes, DefaultNameAttributes
	if c.EmailAttribute != "" {
		p.emailAttrs = []string{c.EmailAttribute}
	}
	if c.NameAttribute != "" {
		p.nameAttrs = []string{c.NameAttribute}
	}
	return p, nil
}

func (p *Provider) now() time.Time {
	if p.cfg.Now != nil {
		return p.cfg.Now()
	}
	return time.Now()
}

// Begin answers the provider's SSO address with the AuthnRequest of s by
// HTTP-Redirect: SAMLRequest, its ID requestID(s.Nonce) and its issuer the
// entity id of s's redirect URL (SPAddresses), and RelayState s's state,
// added to the query the address already carries. It answers "" for a start
// with no nonce or whose redirect URL is not a login's callback, which the
// server never makes.
func (p *Provider) Begin(s login.Start) string {
	entityID, _, err := SPAddresses(s.RedirectURL)
	if err != nil || s.Nonce == "" {
		return ""
	}
	return redirect(p.sso, authnRequest(requestID(s.Nonce), p.now(), p.cfg.IdP.SSOURL, entityID), s.State)
}

// Finish judges the answer the provider posted to the ACS for the start s
// (callback's one SAMLResponse) and answers the person it proves. Anything
// that does not prove a sign-in answering s's request is ResultBadProof;
// a refusal of s's request by the provider is ResultDenied; a person proved
// without the required attribute value is ResultOtherTenant.
//
// The answer is base64 (ASCII spaces dropped) of at most ResponseMax bytes,
// taken by prescan, then verified (check).
func (p *Provider) Finish(_ context.Context, s login.Start, callback url.Values) (login.Identity, login.Result) {
	answers := callback["SAMLResponse"]
	if len(answers) != 1 {
		return login.Identity{}, login.ResultBadProof
	}
	// ResponseMax is a multiple of 3, so an encoding no longer than its
	// EncodedLen decodes to at most ResponseMax bytes.
	enc := spaceless(answers[0])
	if enc == "" || len(enc) > base64.StdEncoding.EncodedLen(ResponseMax) {
		return login.Identity{}, login.ResultBadProof
	}
	doc, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return login.Identity{}, login.ResultBadProof
	}
	if err := prescan(doc); err != nil {
		return login.Identity{}, login.ResultBadProof
	}
	return p.check(s, doc)
}

// check judges an answer prescan took. gosaml2 verifies it against the
// provider's certificates valid now and checks its issuer, version, success
// status, the ACS as Destination when present and as the bearer
// confirmation's Recipient, and the confirmation's NotOnOrAfter; it answers
// only elements a verified signature covers, apart from the Response's own
// attributes, Issuer and Status when only the assertion is signed.
//
// A signature verifies under a listed certificate when its KeyInfo carries
// that certificate, or when it has no KeyInfo at all. The library tries a
// signature without KeyInfo only against a store of one certificate, so when
// the certificates together refuse an answer and more than one is valid, the
// whole verification runs again with each alone and the first pass that
// takes the answer is the one every later check reads. A KeyInfo naming its
// key some other way (a KeyName or KeyValue, no X509Certificate) is refused.
//
// On that answer check requires exactly one assertion, the Response's
// Destination present and the ACS, its InResponseTo, when present, and the
// confirmation's, always, s's request id, the time conditions (each with
// Skew), the login's entity id as the audience, and a NameID that is not
// empty, transient, longer than SubjectMax bytes, or holding a control
// character or invalid UTF-8, read exactly as signed.
//
// The library judges by a clock Skew behind now, so its own check of the
// confirmation's NotOnOrAfter, which allows no skew, refuses nothing the
// check with Skew here admits. Its check of a certificate's dates
// refuses a certificate in the first Skew after its NotBefore; a certificate
// past its NotAfter at now is not handed to it, so one is taken until its
// NotAfter exactly.
func (p *Provider) check(s login.Start, doc []byte) (login.Identity, login.Result) {
	entityID, acs, err := SPAddresses(s.RedirectURL)
	if err != nil || s.Nonce == "" {
		return login.Identity{}, login.ResultBadProof
	}
	rid := requestID(s.Nonce)
	now := p.now()
	var valid []*x509.Certificate
	for _, c := range p.certs {
		if !now.After(c.NotAfter) {
			valid = append(valid, c)
		}
	}
	if len(valid) == 0 {
		return login.Identity{}, login.ResultBadProof
	}
	trusting := func(roots []*x509.Certificate) *saml2.SAMLServiceProvider {
		return &saml2.SAMLServiceProvider{
			IdentityProviderIssuer:      p.cfg.IdP.EntityID,
			ServiceProviderIssuer:       entityID,
			AudienceURI:                 entityID,
			AssertionConsumerServiceURL: acs,
			IDPCertificateStore:         &dsig.MemoryX509CertificateStore{Roots: roots},
			Clock:                       dsig.NewFakeClockAt(now.Add(-Skew)),
			MaximumDecompressedBodySize: maxInflated,
			MaximumXMLTokens:            maxXMLTokens,
		}
	}
	encoded := base64.StdEncoding.EncodeToString(doc)
	sp := trusting(valid)
	resp, err := sp.ValidateEncodedResponse(encoded)
	if err != nil && len(valid) > 1 {
		for _, c := range valid {
			one := trusting([]*x509.Certificate{c})
			if r, e := one.ValidateEncodedResponse(encoded); e == nil {
				sp, resp, err = one, r, nil
				break
			}
		}
	}
	if err != nil {
		if deniedFor(doc, rid) {
			return login.Identity{}, login.ResultDenied
		}
		return login.Identity{}, login.ResultBadProof
	}
	if len(resp.Assertions) != 1 || len(resp.EncryptedAssertions) != 0 ||
		resp.Destination != acs || (resp.InResponseTo != "" && !same(resp.InResponseTo, rid)) {
		return login.Identity{}, login.ResultBadProof
	}
	a := &resp.Assertions[0]
	if a.Subject == nil || a.Subject.NameID == nil || a.Subject.SubjectConfirmation == nil ||
		a.Subject.SubjectConfirmation.SubjectConfirmationData == nil {
		return login.Identity{}, login.ResultBadProof
	}
	scd := a.Subject.SubjectConfirmation.SubjectConfirmationData
	if !same(scd.InResponseTo, rid) {
		return login.Identity{}, login.ResultBadProof
	}
	if !inTime(a, now) {
		return login.Identity{}, login.ResultBadProof
	}
	warn, err := sp.VerifyAssertionConditions(a)
	if err != nil || warn.NotInAudience || len(a.Conditions.AudienceRestrictions) == 0 {
		return login.Identity{}, login.ResultBadProof
	}
	n := a.Subject.NameID
	if n.Value == "" || len(n.Value) > SubjectMax || !utf8.ValidString(n.Value) ||
		strings.IndexFunc(n.Value, unicode.IsControl) >= 0 || n.Format == formatTransient {
		return login.Identity{}, login.ResultBadProof
	}
	return p.admit(a, n.Value)
}

// inTime reports whether now falls within an assertion's time conditions,
// each widened by Skew: Conditions' NotBefore and NotOnOrAfter and the bearer
// confirmation's NotOnOrAfter, all three required.
func inTime(a *types.Assertion, now time.Time) bool {
	c := a.Conditions
	if c == nil {
		return false
	}
	notBefore, err1 := time.Parse(time.RFC3339, c.NotBefore)
	until, err2 := time.Parse(time.RFC3339, c.NotOnOrAfter)
	confirmUntil, err3 := time.Parse(time.RFC3339, a.Subject.SubjectConfirmation.SubjectConfirmationData.NotOnOrAfter)
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	return !now.Before(notBefore.Add(-Skew)) && now.Before(until.Add(Skew)) && now.Before(confirmUntil.Add(Skew))
}

// admit answers the person a verified assertion proves: the login's required
// attribute value, when it names one, must be among the attribute's values,
// else ResultOtherTenant. Email and name are the first value of the named
// attribute or the defaults, spaces around it dropped, that is not empty, not
// longer than SubjectMax bytes and holds no control character or invalid
// UTF-8; the name falls back to the NameID.
func (p *Provider) admit(a *types.Assertion, subject string) (login.Identity, login.Result) {
	if p.cfg.RequiredAttribute != "" {
		found := false
		for _, v := range values(a, p.cfg.RequiredAttribute) {
			if same(v, p.cfg.RequiredValue) {
				found = true
			}
		}
		if !found {
			return login.Identity{}, login.ResultOtherTenant
		}
	}
	name := first(a, p.nameAttrs)
	if name == "" {
		name = subject
	}
	return login.Identity{Subject: subject, Tenant: p.cfg.IdP.EntityID, Email: first(a, p.emailAttrs), DisplayName: name}, login.ResultOK
}

// values answers the text values of an assertion's attributes called name.
func values(a *types.Assertion, name string) []string {
	if a.AttributeStatement == nil {
		return nil
	}
	var out []string
	for _, at := range a.AttributeStatement.Attributes {
		if at.Name != name {
			continue
		}
		for _, v := range at.Values {
			out = append(out, v.Value)
		}
	}
	return out
}

// first answers the first value among the attributes names, in order, with
// spaces around it dropped, that is not empty, not longer than SubjectMax
// bytes and holds no control character or invalid UTF-8.
func first(a *types.Assertion, names []string) string {
	for _, name := range names {
		for _, v := range values(a, name) {
			v = strings.TrimSpace(v)
			if v != "" && len(v) <= SubjectMax && utf8.ValidString(v) && strings.IndexFunc(v, unicode.IsControl) < 0 {
				return v
			}
		}
	}
	return ""
}

// deniedFor reports whether doc, an answer the library refused, is the
// provider's refusal of the request rid: a Response whose top-level status
// is not success and whose InResponseTo is rid. Its values are not verified;
// they decide only between a cancel and a bad proof, neither of which signs
// anyone in.
func deniedFor(doc []byte, rid string) bool {
	var r struct {
		XMLName xml.Name
		Attrs   []xml.Attr `xml:",any,attr"`
		Status  struct {
			Code struct {
				Value string `xml:"Value,attr"`
			} `xml:"urn:oasis:names:tc:SAML:2.0:protocol StatusCode"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:protocol Status"`
	}
	if xml.Unmarshal(doc, &r) != nil || r.XMLName.Space != protocolSAML2 || r.XMLName.Local != "Response" {
		return false
	}
	code := r.Status.Code.Value
	return code != "" && code != statusSuccess && same(unqualified(r.Attrs, "InResponseTo"), rid)
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
