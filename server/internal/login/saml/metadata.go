// Package saml is HyperDrop's side of a SAML 2.0 company login: the identity
// provider's metadata it reads, the service provider metadata it serves, the
// AuthnRequest it sends by HTTP-Redirect and the judging of the answer the
// provider posts back (Provider, a login.Provider).
package saml

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/outbound"
)

const (
	// MetadataMaxBody is the most bytes of metadata read or parsed.
	MetadataMaxBody = 2 << 20
	// MaxCertificates is the most signing certificates a provider may list.
	MaxCertificates = 4
	// EntityIDMax is the longest entity id taken, in bytes.
	EntityIDMax = 512
	// SignInAddressMax is the longest sign-in address taken, in bytes.
	SignInAddressMax = 2048
	// CertificateMax is the largest signing certificate taken, in bytes of
	// DER.
	CertificateMax = 16 << 10
)

var (
	// ErrMetadata is a document that is not an identity provider's metadata
	// HyperDrop can sign in with; the error wrapping it names the fault.
	ErrMetadata = errors.New("saml: not an identity provider's metadata")
	// ErrNotAnIdP is a service provider's metadata, such as HyperDrop's own.
	ErrNotAnIdP = errors.New("saml: this is a service provider's metadata")
	// ErrSignedRequests is a provider that takes only signed requests, which
	// HyperDrop does not send.
	ErrSignedRequests = errors.New("saml: the provider asks for signed requests")
	// ErrSignInAddress is metadata whose HTTP-Redirect sign-in address is not
	// an absolute http or https address with a host and no control
	// character, of at most SignInAddressMax bytes (signInAddress). It is an
	// ErrMetadata, and its sentence quotes nothing of the document.
	ErrSignInAddress = fmt.Errorf("%w: the HTTP-Redirect sign-in address cannot be used: it must be a full http or https address", ErrMetadata)
	// ErrQuotesDocument is wrapped, beside ErrMetadata, by a refusal whose
	// sentence quotes text of the document: an XML syntax error, the root
	// element's name, the certificate parser's error. Unquoted answers it
	// without the quote.
	ErrQuotesDocument = errors.New("saml: the refusal quotes the document")
	// ErrNoDocument is wrapped, beside ErrMetadata, by the refusal of a
	// metadata address that answered with something other than a document
	// (an answer other than 200 below 500); the refusal names the answer.
	ErrNoDocument = errors.New("saml: the metadata address did not answer with a document")
)

const (
	nsMetadata      = "urn:oasis:names:tc:SAML:2.0:metadata"
	protocolSAML2   = "urn:oasis:names:tc:SAML:2.0:protocol"
	bindingRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	bindingPOST     = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
)

// IdP is what HyperDrop signs in with: the provider's entity id, where the
// browser is sent with a request and the certificates its answers are signed
// with.
type IdP struct {
	EntityID     string
	SSOURL       string   // the HTTP-Redirect SingleSignOnService
	Certificates [][]byte // DER, the signing certificates
}

// The parts of a metadata document ParseMetadata reads. Every other element,
// such as a document's Signature or a WS-Federation RoleDescriptor, is skipped.
type (
	entitiesDescriptor struct {
		Entities []entityDescriptor `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`
	}
	entityDescriptor struct {
		Attrs []xml.Attr      `xml:",any,attr"`
		IdPs  []idpDescriptor `xml:"urn:oasis:names:tc:SAML:2.0:metadata IDPSSODescriptor"`
		SPs   []struct{}      `xml:"urn:oasis:names:tc:SAML:2.0:metadata SPSSODescriptor"`
	}
	idpDescriptor struct {
		Protocols  string          `xml:"protocolSupportEnumeration,attr"`
		WantSigned string          `xml:"WantAuthnRequestsSigned,attr"`
		Keys       []keyDescriptor `xml:"urn:oasis:names:tc:SAML:2.0:metadata KeyDescriptor"`
		SSO        []endpoint      `xml:"urn:oasis:names:tc:SAML:2.0:metadata SingleSignOnService"`
	}
	keyDescriptor struct {
		Use     string `xml:"use,attr"`
		KeyInfo []struct {
			X509Data []struct {
				Certificates []string `xml:"http://www.w3.org/2000/09/xmldsig# X509Certificate"`
			} `xml:"http://www.w3.org/2000/09/xmldsig# X509Data"`
		} `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo"`
	}
	endpoint struct {
		Attrs []xml.Attr `xml:",any,attr"`
	}
)

// unqualified answers the value of the attribute called local in no
// namespace, "" when there is none. An attribute of the same local name in a
// namespace is never read.
func unqualified(attrs []xml.Attr, local string) string {
	for _, a := range attrs {
		if a.Name.Space == "" && a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

func (e entityDescriptor) entityID() string { return unqualified(e.Attrs, "entityID") }
func (s endpoint) binding() string          { return unqualified(s.Attrs, "Binding") }
func (s endpoint) location() string         { return unqualified(s.Attrs, "Location") }

// The fixed parts of the sentences that quote the document.
const (
	notWellFormed   = "the document is not well-formed XML"
	notACertificate = "a signing certificate is not an X.509 certificate"
)

// readAttributes are the attributes whose value the parser reads; an element
// may carry each at most once, in any namespace.
var readAttributes = []string{"entityID", "Binding", "Location"}

// fault answers an ErrMetadata naming what is wrong.
func fault(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrMetadata}, a...)...)
}

// quotingFault is a refusal whose sentence quotes the document; plain is the
// same sentence without the quote.
type quotingFault struct {
	err   error
	plain string
}

func (f *quotingFault) Error() string   { return f.err.Error() }
func (f *quotingFault) Unwrap() []error { return []error{f.err, ErrQuotesDocument} }

// answerFault is the refusal of a metadata address's answer that is not a
// document, an ErrMetadata and an ErrNoDocument.
type answerFault struct{ err error }

func (f *answerFault) Error() string   { return f.err.Error() }
func (f *answerFault) Unwrap() []error { return []error{f.err, ErrNoDocument} }

// quoting answers an ErrMetadata naming the fault, with what the document
// says in it (format and a), that Unquoted answers as plain.
func quoting(plain, format string, a ...any) error {
	return &quotingFault{err: fault(format, a...), plain: plain}
}

// Unquoted answers err without text quoted from the document: for a refusal
// wrapping ErrQuotesDocument an ErrMetadata naming the same fault in a fixed
// sentence, and any other err as it is.
func Unquoted(err error) error {
	var q *quotingFault
	if errors.As(err, &q) {
		return fault("%s", q.plain)
	}
	return err
}

// short answers s cut to 64 bytes, for quoting a value from the document in
// an error.
func short(s string) string {
	if len(s) <= 64 {
		return s
	}
	return strings.ToValidUTF8(s[:64], "") + "…"
}

// ParseMetadata reads an identity provider's metadata. Spaces and a UTF-8
// byte-order mark around the document are ignored; a document over
// MetadataMaxBody bytes, holding a DOCTYPE or ENTITY declaration, a second
// root element or text outside its root, or an element carrying the entityID,
// Binding or Location attribute twice (in any namespaces) is refused before it
// is decoded; those three are read only from an attribute in no namespace.
// The root is an EntityDescriptor, or an EntitiesDescriptor holding exactly
// one EntityDescriptor with an IDPSSODescriptor. Of that descriptor's IDPSSODescriptors the first listing
// SAML 2.0 is read: its first HTTP-Redirect SingleSignOnService is the
// sign-in address, and its KeyDescriptors used for signing (use="signing" or
// no use) name 1 to MaxCertificates distinct certificates, each with an RSA
// key of 2048 bits or more or an ECDSA key on P-256, P-384 or P-521.
// Certificate dates are not judged. Every error wraps ErrMetadata,
// ErrNotAnIdP or ErrSignedRequests with a sentence naming the fault.
func ParseMetadata(raw []byte) (IdP, error) {
	if len(raw) > MetadataMaxBody {
		return IdP{}, fault("the document is larger than %d MiB", MetadataMaxBody>>20)
	}
	doc := bytes.TrimSpace(raw)
	doc = bytes.TrimSpace(bytes.TrimPrefix(doc, []byte("\ufeff")))
	if len(doc) == 0 {
		return IdP{}, fault("the document is empty")
	}
	root, err := scan(doc)
	if err != nil {
		return IdP{}, err
	}
	var entity entityDescriptor
	switch {
	case root.Space == nsMetadata && root.Local == "EntityDescriptor":
		if err := xml.Unmarshal(doc, &entity); err != nil {
			return IdP{}, quoting(notWellFormed, notWellFormed+" (%v)", err)
		}
	case root.Space == nsMetadata && root.Local == "EntitiesDescriptor":
		var all entitiesDescriptor
		if err := xml.Unmarshal(doc, &all); err != nil {
			return IdP{}, quoting(notWellFormed, notWellFormed+" (%v)", err)
		}
		if entity, err = onlyProvider(all.Entities); err != nil {
			return IdP{}, err
		}
	case root.Local == "EntityDescriptor" || root.Local == "EntitiesDescriptor":
		return IdP{}, fault("the root element is %s outside the SAML 2.0 metadata namespace", root.Local)
	default:
		return IdP{}, quoting("the root element is not an EntityDescriptor", "the root element is %s, not an EntityDescriptor", short(root.Local))
	}
	return provider(entity)
}

// scan reads every token of doc, refusing a declaration (<!DOCTYPE, <!ENTITY
// and the like), a document that is not well-formed, a second root element or
// text outside the root, and an element carrying one of readAttributes twice
// (by local name, in any namespaces), and answers the root element's name.
func scan(doc []byte) (xml.Name, error) {
	d := xml.NewDecoder(bytes.NewReader(doc))
	var root xml.Name
	depth := 0
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return xml.Name{}, quoting(notWellFormed, notWellFormed+" (%v)", err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			return xml.Name{}, fault("the document holds a DOCTYPE or ENTITY declaration, which is not taken")
		case xml.StartElement:
			if depth == 0 {
				if root.Local != "" {
					return xml.Name{}, fault("the document holds more than one root element")
				}
				root = t.Name
			}
			depth++
			for _, name := range readAttributes {
				n := 0
				for _, a := range t.Attr {
					if a.Name.Local == name {
						n++
					}
				}
				if n > 1 {
					return xml.Name{}, fault("an element carries the %s attribute twice", name)
				}
			}
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) > 0 {
				return xml.Name{}, fault("the document holds text outside its root element, so it is not one XML document")
			}
		}
	}
	if root.Local == "" {
		return xml.Name{}, fault("the document is not XML: it holds no element")
	}
	return root, nil
}

// onlyProvider answers the one EntityDescriptor of an EntitiesDescriptor that
// describes an identity provider.
func onlyProvider(entities []entityDescriptor) (entityDescriptor, error) {
	var idps []entityDescriptor
	sp := false
	for _, e := range entities {
		if len(e.IdPs) > 0 {
			idps = append(idps, e)
		} else if len(e.SPs) > 0 {
			sp = true
		}
	}
	switch {
	case len(idps) == 1:
		return idps[0], nil
	case len(idps) > 1:
		return entityDescriptor{}, fault("the EntitiesDescriptor lists %d identity providers; use the metadata of one", len(idps))
	case sp:
		return entityDescriptor{}, fmt.Errorf("%w: the EntitiesDescriptor lists only service providers", ErrNotAnIdP)
	default:
		return entityDescriptor{}, fault("the EntitiesDescriptor lists no identity provider")
	}
}

// provider answers what an EntityDescriptor names for signing in.
func provider(e entityDescriptor) (IdP, error) {
	if len(e.IdPs) == 0 {
		if len(e.SPs) > 0 {
			return IdP{}, fmt.Errorf("%w: it has an SPSSODescriptor and no IDPSSODescriptor", ErrNotAnIdP)
		}
		return IdP{}, fault("the EntityDescriptor has no IDPSSODescriptor")
	}
	if err := entityIDValid(e.entityID()); err != nil {
		return IdP{}, err
	}
	var d *idpDescriptor
	for i := range e.IdPs {
		if listsSAML2(e.IdPs[i].Protocols) {
			d = &e.IdPs[i]
			break
		}
	}
	if d == nil {
		return IdP{}, fault("the IDPSSODescriptor does not list the SAML 2.0 protocol")
	}
	if w := strings.TrimSpace(d.WantSigned); w == "true" || w == "1" {
		return IdP{}, fmt.Errorf("%w: the IDPSSODescriptor sets WantAuthnRequestsSigned, and HyperDrop sends its requests unsigned", ErrSignedRequests)
	}
	sso, err := redirectAddress(d.SSO)
	if err != nil {
		return IdP{}, err
	}
	certs, err := signingCertificates(d.Keys)
	if err != nil {
		return IdP{}, err
	}
	return IdP{EntityID: e.entityID(), SSOURL: sso, Certificates: certs}, nil
}

// entityIDValid refuses an entity id that is empty, longer than EntityIDMax
// bytes, not UTF-8 or holding a control character.
func entityIDValid(id string) error {
	switch {
	case id == "":
		return fault("the EntityDescriptor names no entity id")
	case len(id) > EntityIDMax:
		return fault("the entity id is longer than %d bytes", EntityIDMax)
	case !utf8.ValidString(id) || strings.IndexFunc(id, unicode.IsControl) >= 0:
		return fault("the entity id holds a control character")
	}
	return nil
}

// listsSAML2 reports whether a protocolSupportEnumeration lists SAML 2.0.
func listsSAML2(protocols string) bool {
	for _, p := range strings.Fields(protocols) {
		if p == protocolSAML2 {
			return true
		}
	}
	return false
}

// redirectAddress answers the first HTTP-Redirect sign-in address, which
// signInAddress must take, else ErrSignInAddress. Whether the login client
// takes its scheme is the caller's rule (outbound.SchemeAllowed).
func redirectAddress(sso []endpoint) (string, error) {
	for _, s := range sso {
		if strings.TrimSpace(s.binding()) != bindingRedirect {
			continue
		}
		loc := s.location()
		if _, err := signInAddress(loc); err != nil {
			return "", err
		}
		return loc, nil
	}
	return "", fault("the IDPSSODescriptor has no SingleSignOnService with the HTTP-Redirect binding")
}

// signInAddress parses a provider's sign-in address loc, the one rule for
// metadata and for New: an absolute http or https address with a host, no
// control character and at most SignInAddressMax bytes, else
// ErrSignInAddress.
func signInAddress(loc string) (*url.URL, error) {
	if len(loc) > SignInAddressMax || strings.IndexFunc(loc, unicode.IsControl) >= 0 {
		return nil, ErrSignInAddress
	}
	u, err := url.Parse(loc)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, ErrSignInAddress
	}
	return u, nil
}

// signingCertificates answers the distinct certificates of the KeyDescriptors
// used for signing, in document order, each at most CertificateMax bytes of
// DER and judged by keyTaken.
func signingCertificates(keys []keyDescriptor) ([][]byte, error) {
	var ders [][]byte
	seen := map[string]bool{}
	for _, k := range keys {
		if use := strings.TrimSpace(k.Use); use != "" && use != "signing" {
			continue
		}
		for _, info := range k.KeyInfo {
			for _, data := range info.X509Data {
				for _, c := range data.Certificates {
					der, err := base64.StdEncoding.DecodeString(strings.Map(dropSpace, c))
					if err != nil {
						return nil, fault("a signing certificate is not base64")
					}
					if len(der) > CertificateMax {
						return nil, fault("a signing certificate is larger than %d KiB", CertificateMax>>10)
					}
					if !seen[string(der)] {
						seen[string(der)] = true
						ders = append(ders, der)
					}
				}
			}
		}
	}
	switch {
	case len(ders) == 0:
		return nil, fault("the IDPSSODescriptor lists no signing certificate")
	case len(ders) > MaxCertificates:
		return nil, fault("the IDPSSODescriptor lists %d signing certificates; at most %d are taken", len(ders), MaxCertificates)
	}
	for _, der := range ders {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, quoting(notACertificate, notACertificate+" (%v)", err)
		}
		if err := keyTaken(cert.PublicKey); err != nil {
			return nil, err
		}
	}
	return ders, nil
}

// dropSpace drops the spaces and line breaks a base64 value is wrapped with.
func dropSpace(r rune) rune {
	switch r {
	case ' ', '\t', '\n', '\r':
		return -1
	}
	return r
}

// keyTaken refuses a signing key other than RSA of 2048 bits or more or
// ECDSA on P-256, P-384 or P-521.
func keyTaken(pub any) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if bits := k.N.BitLen(); bits < 2048 {
			return fault("a signing certificate has a %d-bit RSA key; 2048 bits or more are taken", bits)
		}
		return nil
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return nil
		}
		return fault("a signing certificate has an ECDSA key on %s; P-256, P-384 and P-521 are taken", k.Curve.Params().Name)
	case ed25519.PublicKey:
		return fault("a signing certificate has an Ed25519 key; RSA and ECDSA keys are taken")
	default:
		return fault("a signing certificate has a key of another kind; RSA and ECDSA keys are taken")
	}
}

// FetchMetadata reads and parses the metadata at addr through hc, the login
// client, with MetadataMaxBody as its body limit. A network failure, a body
// that breaks off and a 5xx answer wrap login.ErrUnreachable (with the
// client's own error, such as outbound.ErrRefused, beside it); any other
// answer than 200 is ErrMetadata and ErrNoDocument, naming the answer; a body
// over the limit and an address that does not parse are ErrMetadata; a body
// read whole is ParseMetadata's.
func FetchMetadata(ctx context.Context, hc *http.Client, addr string) (IdP, error) {
	if hc == nil {
		return IdP{}, errors.New("saml: no HTTP client")
	}
	req, err := http.NewRequestWithContext(outbound.WithMaxBody(ctx, MetadataMaxBody), http.MethodGet, addr, nil)
	if err != nil {
		return IdP{}, fault("the metadata address is not an address (%v)", err)
	}
	req.Header.Set("Accept", "application/samlmetadata+xml, application/xml, text/xml, */*;q=0.1")
	resp, err := hc.Do(req)
	if err != nil {
		return IdP{}, fmt.Errorf("%w: %w", login.ErrUnreachable, err)
	}
	defer resp.Body.Close()
	status := fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	switch {
	case resp.StatusCode >= 500:
		return IdP{}, fmt.Errorf("%w: the metadata address answered %s", login.ErrUnreachable, status)
	case resp.StatusCode != http.StatusOK:
		return IdP{}, &answerFault{fault("the metadata address answered %s", status)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MetadataMaxBody+1))
	// The login client fails the read one byte past the limit, after
	// MetadataMaxBody bytes; another client's body is cut there by the
	// LimitReader.
	if len(body) > MetadataMaxBody || (err != nil && len(body) >= MetadataMaxBody) {
		return IdP{}, fault("the document is larger than %d MiB", MetadataMaxBody>>20)
	}
	if err != nil {
		return IdP{}, fmt.Errorf("%w: %w", login.ErrUnreachable, err)
	}
	return ParseMetadata(body)
}

// SPAddresses answers HyperDrop's entity id and assertion consumer service
// for a login whose callback is <base>/login/<id>/callback:
// <base>/login/<id>/metadata and <base>/login/<id>/acs. Any other address,
// one with a query or fragment among them, is an error.
func SPAddresses(callback string) (entityID, acs string, err error) {
	bad := fmt.Errorf("saml: %q is not a login's callback address", short(callback))
	u, perr := url.Parse(callback)
	if perr != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil ||
		u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || !strings.HasSuffix(callback, "/callback") {
		return "", "", bad
	}
	segs := strings.Split(u.EscapedPath(), "/")
	n := len(segs)
	if n < 4 || segs[n-1] != "callback" || segs[n-3] != "login" || segs[n-2] == "" || segs[n-2] == "." || segs[n-2] == ".." {
		return "", "", bad
	}
	base := strings.TrimSuffix(callback, "callback")
	return base + "metadata", base + "acs", nil
}

// spEntity is HyperDrop's service provider metadata.
type spEntity struct {
	XMLName  xml.Name     `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`
	EntityID string       `xml:"entityID,attr"`
	SP       spDescriptor `xml:"SPSSODescriptor"`
}

type spDescriptor struct {
	AuthnRequestsSigned  string `xml:"AuthnRequestsSigned,attr"`
	WantAssertionsSigned string `xml:"WantAssertionsSigned,attr"`
	Protocols            string `xml:"protocolSupportEnumeration,attr"`
	ACS                  struct {
		Binding   string `xml:"Binding,attr"`
		Location  string `xml:"Location,attr"`
		Index     string `xml:"index,attr"`
		IsDefault string `xml:"isDefault,attr"`
	} `xml:"AssertionConsumerService"`
}

// SPMetadata answers HyperDrop's metadata for a login: an EntityDescriptor
// of entityID with an SPSSODescriptor that sends unsigned requests, wants
// signed assertions and takes them at acs by HTTP-POST. It names no key and
// no NameID format.
func SPMetadata(entityID, acs string) []byte {
	var m spEntity
	m.EntityID = entityID
	m.SP.AuthnRequestsSigned = "false"
	m.SP.WantAssertionsSigned = "true"
	m.SP.Protocols = protocolSAML2
	m.SP.ACS.Binding = bindingPOST
	m.SP.ACS.Location = acs
	m.SP.ACS.Index = "0"
	m.SP.ACS.IsDefault = "true"
	out, err := xml.MarshalIndent(m, "", "  ")
	if err != nil {
		// Strings and fixed structs always marshal.
		panic(err)
	}
	return append([]byte(xml.Header), append(out, '\n')...)
}
