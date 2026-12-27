package saml

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"io"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/samltest"
)

// callbackURL is the callback of the login every test signs in to; its
// entity id and ACS are SPAddresses' of it.
const callbackURL = "https://h.example/login/abc/callback"

// newStart answers a sign-in in flight with a fresh state and nonce, shaped as
// the server makes them.
func newStart() login.Start {
	return login.Start{State: rand.Text(), Nonce: rand.Text(), RedirectURL: callbackURL}
}

// newProvider answers a provider for the fake's metadata, with mod applied to
// its configuration.
func newProvider(t testing.TB, f *samltest.Fake, mod func(*Config)) *Provider {
	t.Helper()
	idp, err := ParseMetadata(f.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	c := Config{IdP: idp}
	if mod != nil {
		mod(&c)
	}
	p, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// answer runs Begin for s and plays the person at the fake, answering the
// form the fake posts to the ACS.
func answer(t testing.TB, p *Provider, f *samltest.Fake, s login.Start) url.Values {
	t.Helper()
	return f.Answer(t, p.Begin(s))
}

// finish hands Finish the callback the server builds for s: its state and the
// answer the ACS kept.
func finish(p *Provider, s login.Start, form url.Values) (login.Identity, login.Result) {
	cb := url.Values{"state": {s.State}}
	if v, ok := form["SAMLResponse"]; ok {
		cb["SAMLResponse"] = v
	}
	return p.Finish(context.Background(), s, cb)
}

// signIn runs Begin, the fake's answer and Finish for s.
func signIn(t testing.TB, p *Provider, f *samltest.Fake, s login.Start) (login.Identity, login.Result) {
	t.Helper()
	return finish(p, s, answer(t, p, f, s))
}

// decoded answers the XML of a form's SAMLResponse.
func decoded(t testing.TB, form url.Values) []byte {
	t.Helper()
	doc, err := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// encoded answers a form carrying doc as its SAMLResponse.
func encoded(doc []byte) url.Values {
	return url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(doc)}}
}

// A good answer signs the person in, and the request that asked for it is
// the one HyperDrop composes: its id the start's nonce, its issuer the
// login's entity id, the state as RelayState, and nothing else asked.
func TestSignIn(t *testing.T) {
	f := samltest.New(t)
	p := newProvider(t, f, nil)
	s := newStart()
	idn, res := signIn(t, p, f, s)
	if res != login.ResultOK {
		t.Fatalf("result %v", res)
	}
	want := login.Identity{Subject: "u-1", Tenant: f.EntityID(), Email: "u-1@example.com", DisplayName: "User One"}
	if idn != want {
		t.Fatalf("identity %+v, want %+v", idn, want)
	}
	reqs := f.Requests()
	if len(reqs) != 1 {
		t.Fatalf("%d requests", len(reqs))
	}
	r := reqs[0]
	if r.ID != "_"+s.Nonce || r.ID != requestID(s.Nonce) {
		t.Fatalf("request id %q, want _%s", r.ID, s.Nonce)
	}
	if r.Issuer != "https://h.example/login/abc/metadata" {
		t.Fatalf("issuer %q", r.Issuer)
	}
	if r.Destination != p.cfg.IdP.SSOURL {
		t.Fatalf("destination %q, want %q", r.Destination, p.cfg.IdP.SSOURL)
	}
	if r.RelayState != s.State {
		t.Fatalf("relay state %q, want %q", r.RelayState, s.State)
	}
	if r.NameIDPolicy || r.ACS || r.Signed {
		t.Fatalf("the request asks more than it should: %+v", r)
	}
}

// The request is the fixed document: ID, Version, IssueInstant and
// Destination and an Issuer, nothing more, every value escaped, the instant
// the provider's.
func TestTheRequest(t *testing.T) {
	f := samltest.New(t)
	at := time.Date(2026, 12, 8, 9, 30, 15, 500, time.UTC)
	p := newProvider(t, f, func(c *Config) { c.Now = func() time.Time { return at } })
	s := newStart()
	u, err := url.Parse(p.Begin(s))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		XMLName      xml.Name
		Attrs        []xml.Attr `xml:",any,attr"`
		Issuer       string     `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
		ChildrenSeen []struct {
			XMLName xml.Name
		} `xml:",any"`
	}
	if err := xml.Unmarshal(doc, &req); err != nil {
		t.Fatalf("%v: %s", err, doc)
	}
	if req.XMLName.Space != protocolSAML2 || req.XMLName.Local != "AuthnRequest" {
		t.Fatalf("root %v", req.XMLName)
	}
	got := map[string]string{}
	for _, a := range req.Attrs {
		if a.Name.Space == "xmlns" || a.Name.Local == "xmlns" {
			continue
		}
		got[a.Name.Local] = a.Value
	}
	want := map[string]string{"ID": "_" + s.Nonce, "Version": "2.0", "IssueInstant": "2026-12-08T09:30:15Z", "Destination": p.cfg.IdP.SSOURL}
	if len(got) != len(want) {
		t.Fatalf("attributes %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s = %q, want %q", k, got[k], v)
		}
	}
	if req.Issuer != "https://h.example/login/abc/metadata" || len(req.ChildrenSeen) != 0 {
		t.Fatalf("issuer %q, other children %v", req.Issuer, req.ChildrenSeen)
	}

	// A value carrying markup is escaped, never markup.
	q := newProvider(t, f, func(c *Config) { c.IdP.SSOURL = `https://idp.example/sso?a="<x>&b='y'` })
	u, _ = url.Parse(q.Begin(newStart()))
	raw, _ = base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	doc, _ = io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	var esc struct {
		Destination string `xml:"Destination,attr"`
	}
	if err := xml.Unmarshal(doc, &esc); err != nil || esc.Destination != `https://idp.example/sso?a="<x>&b='y'` {
		t.Fatalf("destination %q (%v): %s", esc.Destination, err, doc)
	}

	// No request is made for a start the server could not have built.
	if got := p.Begin(login.Start{State: "s", Nonce: "n", RedirectURL: "https://h.example/elsewhere"}); got != "" {
		t.Fatalf("a start with another redirect URL began %q", got)
	}
	if got := p.Begin(login.Start{State: "s", RedirectURL: callbackURL}); got != "" {
		t.Fatalf("a start with no nonce began %q", got)
	}
}

// An SSO address that carries a query of its own (Google's idpid) keeps it.
func TestAnSSOAddressWithAQueryKeepsIt(t *testing.T) {
	f := samltest.New(t)
	p := newProvider(t, f, func(c *Config) { c.IdP.SSOURL = "https://idp.example/sso?idpid=C01" })
	s := newStart()
	u, err := url.Parse(p.Begin(s))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Scheme != "https" || u.Host != "idp.example" || u.Path != "/sso" {
		t.Fatalf("address %s", u)
	}
	if q.Get("idpid") != "C01" || q.Get("SAMLRequest") == "" || q.Get("RelayState") != s.State || len(q) != 3 {
		t.Fatalf("query %v", q)
	}
}

// The assertion signed, the response signed and both are taken; an unsigned
// answer is not.
func TestSigningShapes(t *testing.T) {
	for _, mode := range []string{"assertion", "response", "both", "none"} {
		t.Run(mode, func(t *testing.T) {
			f := samltest.New(t)
			p := newProvider(t, f, nil)
			f.Sign(mode)
			idn, res := signIn(t, p, f, newStart())
			want := login.ResultOK
			if mode == "none" {
				want = login.ResultBadProof
			}
			if res != want {
				t.Fatalf("result %v, want %v", res, want)
			}
			if want == login.ResultOK && idn.Subject != "u-1" {
				t.Fatalf("subject %q", idn.Subject)
			}
			if want != login.ResultOK && idn != (login.Identity{}) {
				t.Fatalf("identity %+v with %v", idn, res)
			}
		})
	}
}

// Every certificate the metadata lists verifies an answer, so a provider
// rolling its key over signs in with the old key and the new, whether its
// signatures carry their certificate or no KeyInfo at all; a provider that
// holds only the old certificate refuses the new key, and a key the metadata
// does not list is refused with two listed.
func TestAnyListedCertificateVerifies(t *testing.T) {
	for _, shape := range []string{"certificate", "none"} {
		t.Run("KeyInfo "+shape, func(t *testing.T) {
			f := samltest.New(t)
			f.KeyInfo(shape)
			before := newProvider(t, f, nil)
			sOld := newStart()
			signedByOld := answer(t, before, f, sOld)
			if _, res := signIn(t, before, f, newStart()); res != login.ResultOK {
				t.Fatalf("one certificate listed: %v", res)
			}

			f.RotateKeys(true)
			after := newProvider(t, f, nil)
			if len(after.certs) != 2 {
				t.Fatalf("%d certificates after the rollover", len(after.certs))
			}
			if _, res := signIn(t, after, f, newStart()); res != login.ResultOK {
				t.Fatalf("the new key: %v", res)
			}
			if _, res := finish(after, sOld, signedByOld); res != login.ResultOK {
				t.Fatalf("the old key: %v", res)
			}
			if _, res := signIn(t, before, f, newStart()); res != login.ResultBadProof {
				t.Fatalf("the new key against the old certificate alone: %v", res)
			}
			f.Tamper("otherkey")
			idn, res := signIn(t, after, f, newStart())
			if res != login.ResultBadProof || idn != (login.Identity{}) {
				t.Fatalf("a key the metadata does not list: %v %+v", res, idn)
			}
		})
	}
}

// A signature whose KeyInfo names its key by a KeyName alone, with no
// certificate, is refused even with one certificate listed: the verifier
// finds a listed certificate only by the one a KeyInfo carries.
func TestAKeyNameAloneIsRefused(t *testing.T) {
	f := samltest.New(t)
	p := newProvider(t, f, nil)
	f.KeyInfo("keyname")
	for _, mode := range []string{"assertion", "response", "both"} {
		f.Sign(mode)
		if idn, res := signIn(t, p, f, newStart()); res != login.ResultBadProof || idn != (login.Identity{}) {
			t.Fatalf("%s: %v %+v", mode, res, idn)
		}
	}
}

// The provider's clock may be a minute off either way: each time condition
// is judged with Skew, and a second past it is refused.
func TestClockSkew(t *testing.T) {
	P := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name   string
		tamper string
		clock  func(d time.Duration) time.Time
	}{
		{"NotBefore ahead", "", func(d time.Duration) time.Time { return P.Add(d) }},
		{"Conditions NotOnOrAfter past", "expired", func(d time.Duration) time.Time { return P.Add(samltest.Shift - d) }},
		{"SubjectConfirmationData NotOnOrAfter past", "", func(d time.Duration) time.Time { return P.Add(-samltest.SubjectLifetime - d) }},
	} {
		for _, d := range []time.Duration{59 * time.Second, 61 * time.Second} {
			t.Run(c.name+" "+d.String(), func(t *testing.T) {
				f := samltest.New(t)
				p := newProvider(t, f, func(cfg *Config) { cfg.Now = func() time.Time { return P } })
				at := c.clock(d)
				f.Clock(func() time.Time { return at })
				if c.tamper != "" {
					f.Tamper(c.tamper)
				}
				_, res := signIn(t, p, f, newStart())
				want := login.ResultOK
				if d > Skew {
					want = login.ResultBadProof
				}
				if res != want {
					t.Fatalf("result %v, want %v", res, want)
				}
			})
		}
	}
}

// A signing certificate is taken from its NotBefore plus Skew until its
// NotAfter exactly: the library judges it at the provider's instant less Skew,
// and a certificate past its NotAfter at the provider's instant is never handed
// to it.
func TestCertificateDates(t *testing.T) {
	notBefore := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name string
		at   time.Time
		want login.Result
	}{
		{"at its NotAfter", notAfter, login.ResultOK},
		{"a second past its NotAfter", notAfter.Add(time.Second), login.ResultBadProof},
		{"Skew after its NotBefore", notBefore.Add(Skew), login.ResultOK},
		{"less than Skew after its NotBefore", notBefore.Add(Skew - time.Second), login.ResultBadProof},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := samltest.New(t)
			p := newProvider(t, f, func(cfg *Config) { cfg.Now = func() time.Time { return c.at } })
			f.Clock(func() time.Time { return c.at })
			if _, res := signIn(t, p, f, newStart()); res != c.want {
				t.Fatalf("result %v, want %v", res, c.want)
			}
		})
	}
}

// The NameID is the person's subject exactly as signed; one that names
// nobody for good is refused.
func TestNameIDs(t *testing.T) {
	for _, c := range []struct {
		name   string
		person samltest.Person
		tamper string
		want   login.Result
		sub    string
	}{
		{"transient", samltest.Person{}, "transient", login.ResultBadProof, ""},
		{"empty", samltest.Person{}, "empty-nameid", login.ResultBadProof, ""},
		{"257 bytes", samltest.Person{NameID: strings.Repeat("a", SubjectMax+1)}, "", login.ResultBadProof, ""},
		{"256 bytes", samltest.Person{NameID: strings.Repeat("a", SubjectMax)}, "", login.ResultOK, strings.Repeat("a", SubjectMax)},
		{"a line break", samltest.Person{NameID: "u-1\nadmin"}, "", login.ResultBadProof, ""},
		{"a tab", samltest.Person{NameID: "u-1\tadmin"}, "", login.ResultBadProof, ""},
		{"email format", samltest.Person{NameID: "Pat.Doe@Example.com", Format: "emailAddress"}, "", login.ResultOK, "Pat.Doe@Example.com"},
		{"spaces kept", samltest.Person{NameID: " u-1 "}, "", login.ResultOK, " u-1 "},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := samltest.New(t)
			p := newProvider(t, f, nil)
			f.NextSignIn(c.person)
			if c.tamper != "" {
				f.Tamper(c.tamper)
			}
			idn, res := signIn(t, p, f, newStart())
			if res != c.want || idn.Subject != c.sub {
				t.Fatalf("result %v subject %q, want %v %q", res, idn.Subject, c.want, c.sub)
			}
		})
	}
}

// A provider that says no to this start's request is a cancel; a refusal of
// another request proves nothing about this one.
func TestStatus(t *testing.T) {
	f := samltest.New(t)
	p := newProvider(t, f, nil)
	s := newStart()
	f.Tamper("status-denied")
	denied := answer(t, p, f, s)
	if idn, res := finish(p, s, denied); res != login.ResultDenied || idn != (login.Identity{}) {
		t.Fatalf("result %v identity %+v", res, idn)
	}
	if _, res := finish(p, newStart(), denied); res != login.ResultBadProof {
		t.Fatalf("another start: %v", res)
	}
	for _, mode := range []string{"response", "both"} {
		f.Sign(mode)
		f.Tamper("status-denied")
		s := newStart()
		if _, res := finish(p, s, answer(t, p, f, s)); res != login.ResultDenied {
			t.Fatalf("%s: %v", mode, res)
		}
	}

	// A refusal whose status names no code, or an empty one, proves nothing.
	doc := decoded(t, denied)
	code := regexp.MustCompile(`<samlp:StatusCode Value="[^"]*">.*</samlp:StatusCode>`)
	if !code.Match(doc) {
		t.Fatalf("no StatusCode in %s", doc)
	}
	for name, repl := range map[string]string{"no StatusCode": "", "an empty StatusCode": `<samlp:StatusCode Value=""/>`} {
		if _, res := finish(p, s, encoded(code.ReplaceAll(doc, []byte(repl)))); res != login.ResultBadProof {
			t.Fatalf("%s: %v", name, res)
		}
	}
}

// The form's answer is one base64 value of at most ResponseMax bytes; the
// line breaks a provider wraps it with are dropped.
func TestAnswerShapes(t *testing.T) {
	f := samltest.New(t)
	p := newProvider(t, f, nil)

	s := newStart()
	good := answer(t, p, f, s)
	doc := decoded(t, good)
	for _, c := range []struct {
		name string
		form url.Values
	}{
		{"no SAMLResponse", url.Values{}},
		{"an empty SAMLResponse", url.Values{"SAMLResponse": {""}}},
		{"two of them", url.Values{"SAMLResponse": {good.Get("SAMLResponse"), good.Get("SAMLResponse")}}},
		{"not base64", url.Values{"SAMLResponse": {"<samlp:Response/>"}}},
		{"base64 without its padding", url.Values{"SAMLResponse": {strings.TrimRight(base64.StdEncoding.EncodeToString(padTo(doc, 1)), "=")}}},
		{"ResponseMax+1 bytes", encoded(append(bytes.Clone(doc), bytes.Repeat([]byte(" "), ResponseMax+1-len(doc))...))},
		{"deflated", encoded(deflate(t, doc))},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, res := finish(p, s, c.form); res != login.ResultBadProof {
				t.Fatalf("result %v", res)
			}
		})
	}

	padded := append(bytes.Clone(doc), bytes.Repeat([]byte(" "), ResponseMax-len(doc))...)
	if _, res := finish(p, s, encoded(padded)); res != login.ResultOK {
		t.Fatalf("ResponseMax bytes: %v", res)
	}
	var wrapped strings.Builder
	for i, r := range good.Get("SAMLResponse") {
		if i > 0 && i%76 == 0 {
			wrapped.WriteString("\r\n")
		}
		wrapped.WriteRune(r)
	}
	if _, res := finish(p, s, url.Values{"SAMLResponse": {" " + wrapped.String() + "\n\t"}}); res != login.ResultOK {
		t.Fatalf("wrapped base64: %v", res)
	}
}

// padTo answers doc with spaces after it until its length is r modulo 3, so
// its base64 ends in padding.
func padTo(doc []byte, r int) []byte {
	d := bytes.Clone(doc)
	for len(d)%3 != r {
		d = append(d, ' ')
	}
	return d
}

func deflate(t testing.TB, doc []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := flate.NewWriter(&b, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(doc)
	w.Close()
	return b.Bytes()
}

// A required attribute admits only a person carrying the required value
// among its values; anyone else is someone the login does not admit.
func TestRequiredAttribute(t *testing.T) {
	for _, c := range []struct {
		name   string
		groups []string
		want   login.Result
	}{
		{"the value among others", []string{"a", "hyperdrop"}, login.ResultOK},
		{"other values", []string{"a", "HyperDrop", "hyperdrop "}, login.ResultOtherTenant},
		{"absent", nil, login.ResultOtherTenant},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := samltest.New(t)
			p := newProvider(t, f, func(cfg *Config) { cfg.RequiredAttribute, cfg.RequiredValue = "groups", "hyperdrop" })
			f.NextSignIn(samltest.Person{Attributes: map[string][]string{"groups": c.groups}})
			idn, res := signIn(t, p, f, newStart())
			if res != c.want {
				t.Fatalf("result %v, want %v", res, c.want)
			}
			if res != login.ResultOK && idn != (login.Identity{}) {
				t.Fatalf("identity %+v with %v", idn, res)
			}
		})
	}
}

// Email and name come from the attribute the administrator names, else the
// first default present; the name falls back to the NameID.
func TestAttributes(t *testing.T) {
	for _, c := range []struct {
		name        string
		attrs       map[string][]string
		mod         func(*Config)
		email, disp string
	}{
		{"mail when email is absent", map[string][]string{"email": nil, "mail": {"m@example.com"}}, nil, "m@example.com", "User One"},
		{"Entra's claims", map[string][]string{"email": nil, "displayName": nil,
			"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress": {"e@example.com"},
			"http://schemas.microsoft.com/identity/claims/displayname":           {"Entra Person"}}, nil, "e@example.com", "Entra Person"},
		{"a named email attribute wins", map[string][]string{"work": {"w@example.com"}},
			func(c *Config) { c.EmailAttribute = "work" }, "w@example.com", "User One"},
		{"a named name attribute wins", map[string][]string{"full": {"Full Name"}},
			func(c *Config) { c.NameAttribute = "full" }, "u-1@example.com", "Full Name"},
		{"a named attribute that is absent", nil,
			func(c *Config) { c.EmailAttribute, c.NameAttribute = "work", "full" }, "", "u-1"},
		{"no name attribute", map[string][]string{"displayName": nil}, nil, "u-1@example.com", "u-1"},
		{"an empty value is skipped", map[string][]string{"email": {"", "  "}, "mail": {"m@example.com"}}, nil, "m@example.com", "User One"},
		{"a value longer than SubjectMax is skipped", map[string][]string{"email": {strings.Repeat("e", SubjectMax+1)}, "mail": {"m@example.com"},
			"displayName": {strings.Repeat("n", SubjectMax+1)}}, nil, "m@example.com", "u-1"},
		{"a value of SubjectMax bytes is taken", map[string][]string{"displayName": {strings.Repeat("n", SubjectMax)}}, nil, "u-1@example.com", strings.Repeat("n", SubjectMax)},
		{"a value with a control character is skipped", map[string][]string{"email": {"e@example.com\nx"},
			"displayName": {"Pat\tDoe"}, "name": {"Pat Doe"}}, nil, "", "Pat Doe"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := samltest.New(t)
			p := newProvider(t, f, c.mod)
			f.NextSignIn(samltest.Person{Attributes: c.attrs})
			idn, res := signIn(t, p, f, newStart())
			if res != login.ResultOK || idn.Email != c.email || idn.DisplayName != c.disp {
				t.Fatalf("result %v email %q name %q, want %q %q", res, idn.Email, idn.DisplayName, c.email, c.disp)
			}
		})
	}
}

// New refuses a configuration it could never sign in with.
func TestNewRefuses(t *testing.T) {
	f := samltest.New(t)
	idp, err := ParseMetadata(f.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		mod  func(*Config)
	}{
		{"no entity id", func(c *Config) { c.IdP.EntityID = "" }},
		{"no SSO address", func(c *Config) { c.IdP.SSOURL = "" }},
		{"an SSO address of another scheme", func(c *Config) { c.IdP.SSOURL = "javascript:alert(1)" }},
		{"no certificate", func(c *Config) { c.IdP.Certificates = nil }},
		{"a certificate that does not parse", func(c *Config) { c.IdP.Certificates = [][]byte{[]byte("x")} }},
		{"too many certificates", func(c *Config) {
			for range MaxCertificates {
				c.IdP.Certificates = append(c.IdP.Certificates, c.IdP.Certificates[0])
			}
		}},
		{"a required attribute without its value", func(c *Config) { c.RequiredAttribute = "groups" }},
		{"a required value without its attribute", func(c *Config) { c.RequiredValue = "hyperdrop" }},
		{"a long attribute name", func(c *Config) { c.EmailAttribute = strings.Repeat("a", AttributeNameMax+1) }},
		{"a control character in an attribute name", func(c *Config) { c.NameAttribute = "a\nb" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := Config{IdP: idp}
			cfg.IdP.Certificates = append([][]byte(nil), idp.Certificates...)
			c.mod(&cfg)
			if _, err := New(cfg); err == nil {
				t.Fatal("taken")
			}
		})
	}
	if _, err := New(Config{IdP: idp, EmailAttribute: strings.Repeat("a", AttributeNameMax)}); err != nil {
		t.Fatalf("an attribute name of AttributeNameMax bytes: %v", err)
	}
}

// A listed certificate past its NotAfter beside a valid one, in either
// order, leaves the valid one to verify: a provider whose metadata still
// lists the certificate it rolled over from signs people in.
func TestAnExpiredCertificateBesideAValidOneSignsIn(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "idp.example.com"},
		NotBefore: time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)}
	expired, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	for _, shape := range []string{"certificate", "none"} {
		for _, first := range []bool{true, false} {
			name := "KeyInfo " + shape + ", the expired one listed last"
			if first {
				name = "KeyInfo " + shape + ", the expired one listed first"
			}
			t.Run(name, func(t *testing.T) {
				f := samltest.New(t)
				f.KeyInfo(shape)
				p := newProvider(t, f, func(c *Config) {
					if first {
						c.IdP.Certificates = append([][]byte{expired}, c.IdP.Certificates...)
					} else {
						c.IdP.Certificates = append(c.IdP.Certificates, expired)
					}
				})
				if len(p.certs) != 2 {
					t.Fatalf("%d certificates listed, want 2", len(p.certs))
				}
				if idn, res := signIn(t, p, f, newStart()); res != login.ResultOK || idn.Subject != "u-1" {
					t.Fatalf("result %v %+v, want the person signed in", res, idn)
				}
			})
		}
	}
}

// The sign-in address New takes is the one ParseMetadata takes: at most
// SignInAddressMax bytes.
func TestNewBoundsTheSignInAddress(t *testing.T) {
	f := samltest.New(t)
	at := func(n int) string {
		return "https://idp.example.com/sso?" + strings.Repeat("a", n-len("https://idp.example.com/sso?"))
	}
	newProvider(t, f, func(c *Config) { c.IdP.SSOURL = at(2048) })
	idp, err := ParseMetadata(f.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	idp.SSOURL = at(2049)
	if _, err := New(Config{IdP: idp}); err == nil {
		t.Fatal("a sign-in address of 2049 bytes was taken")
	}
}
