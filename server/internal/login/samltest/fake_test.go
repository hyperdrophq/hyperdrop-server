package samltest_test

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	saml2 "github.com/russellhaering/gosaml2"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/saml"
	"hyperdrop/server/internal/login/samltest"
)

const (
	spEntity = "https://share.example.com/login/abc/metadata"
	spACS    = "https://share.example.com/login/abc/acs"
)

// The fake's metadata is an identity provider's metadata HyperDrop takes,
// naming the fake's entity id and its signing certificate, both of them after
// a rollover that keeps the old one and only the new one after one that does
// not. It is served over TLS to the login client HTTP answers, and a fake that
// is down cannot be read.
func TestTheFakesMetadataParses(t *testing.T) {
	f := samltest.New(t)
	idp, err := saml.ParseMetadata(f.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	if idp.EntityID != f.EntityID() || len(idp.Certificates) != 1 || !strings.HasPrefix(idp.SSOURL, "https://") {
		t.Fatalf("metadata = %+v, want entity %s and one certificate", idp, f.EntityID())
	}
	first := idp.Certificates[0]

	fetched, err := saml.FetchMetadata(context.Background(), f.HTTP(), f.MetadataURL())
	if err != nil || fetched.EntityID != f.EntityID() {
		t.Fatalf("fetched over TLS = %+v, %v", fetched, err)
	}

	f.RotateKeys(true)
	idp, err = saml.ParseMetadata(f.Metadata())
	if err != nil || len(idp.Certificates) != 2 {
		t.Fatalf("after a rollover keeping the old key: %d certificates, %v", len(idp.Certificates), err)
	}
	if !bytes.Equal(idp.Certificates[1], first) || bytes.Equal(idp.Certificates[0], first) {
		t.Fatal("a rollover keeping the old key lists the new certificate then the old one")
	}
	f.RotateKeys(false)
	idp, err = saml.ParseMetadata(f.Metadata())
	if err != nil || len(idp.Certificates) != 1 || bytes.Equal(idp.Certificates[0], first) {
		t.Fatalf("after a rollover dropping the old key: %d certificates, %v", len(idp.Certificates), err)
	}

	f.Down(true)
	if _, err := saml.FetchMetadata(context.Background(), f.HTTP(), f.MetadataURL()); !errors.Is(err, login.ErrUnreachable) {
		t.Fatalf("a fake that is down: err = %v", err)
	}
}

// MetadataReads counts every read of /metadata, one answered while the fake
// is down included, and none of Metadata; ServeMetadata serves another
// document at the same address until it is given nil.
func TestTheFakeCountsAndReplacesItsMetadata(t *testing.T) {
	f := samltest.New(t)
	f.Metadata()
	if n := f.MetadataReads(); n != 0 {
		t.Fatalf("reads before any fetch = %d", n)
	}
	read := func() (int, []byte) {
		t.Helper()
		resp, err := f.HTTP().Get(f.MetadataURL())
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, body
	}
	if code, body := read(); code != http.StatusOK || !bytes.Equal(body, f.Metadata()) {
		t.Fatalf("the fake's own metadata = %d %s", code, body)
	}
	other := []byte(`<other/>`)
	f.ServeMetadata(other)
	if code, body := read(); code != http.StatusOK || !bytes.Equal(body, other) {
		t.Fatalf("the document served instead = %d %s", code, body)
	}
	f.Down(true)
	if code, _ := read(); code != http.StatusServiceUnavailable {
		t.Fatalf("a fake that is down answers %d", code)
	}
	f.Down(false)
	f.ServeMetadata(nil)
	if code, body := read(); code != http.StatusOK || !bytes.Equal(body, f.Metadata()) {
		t.Fatalf("the fake's own metadata again = %d %s", code, body)
	}
	if n := f.MetadataReads(); n != 4 {
		t.Fatalf("reads = %d, want 4", n)
	}
}

// authnRequest builds the address a service provider sends a browser to, by
// hand: an AuthnRequest of id issued by spEntity, deflated, with relayState.
// extra goes into the request element, after its Issuer.
func authnRequest(t *testing.T, sso, id, relayState, attrs, extra string) string {
	t.Helper()
	doc := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"` +
		` ID="` + id + `" Version="2.0" IssueInstant="2026-12-08T10:00:00Z" Destination="` + sso + `"` + attrs + `>` +
		`<saml:Issuer>` + spEntity + `</saml:Issuer>` + extra + `</samlp:AuthnRequest>`
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte(doc))
	w.Close()
	q := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(buf.Bytes())}, "RelayState": {relayState}}
	return sso + "?" + q.Encode()
}

// decode answers the document an answer's SAMLResponse carries.
func decode(t *testing.T, v url.Values) *etree.Document {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(v.Get("SAMLResponse"))
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		t.Fatalf("not XML: %v\n%s", err, raw)
	}
	return doc
}

func ssoOf(t *testing.T, f *samltest.Fake) string {
	t.Helper()
	idp, err := saml.ParseMetadata(f.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	return idp.SSOURL
}

// The fake records what a request names and answers it: InResponseTo is the
// request's id, and the Destination, Recipient and Audience are the
// addresses the request's issuer derives. Its /sso page posts that answer to
// the ACS.
func TestTheFakeReadsTheRequest(t *testing.T) {
	f := samltest.New(t)
	sso := ssoOf(t, f)
	out := f.Answer(t, authnRequest(t, sso, "_n-1", "rs-1", "", ""))
	if out.Get("RelayState") != "rs-1" {
		t.Fatalf("RelayState = %q", out.Get("RelayState"))
	}
	doc := decode(t, out)
	for path, want := range map[string]string{
		"./Response[@InResponseTo='_n-1']":         "",
		"./Response[@Destination='" + spACS + "']": "",
		"./Response/Assertion/Subject/SubjectConfirmation/SubjectConfirmationData[@InResponseTo='_n-1']":       "",
		"./Response/Assertion/Subject/SubjectConfirmation/SubjectConfirmationData[@Recipient='" + spACS + "']": "",
		"./Response/Assertion/Conditions/AudienceRestriction/Audience":                                         spEntity,
		"./Response/Assertion/Subject/NameID":                                                                  "u-1",
		"./Response/Issuer":                                                                                    f.EntityID(),
	} {
		el := doc.FindElement(path)
		if el == nil || (want != "" && el.Text() != want) {
			t.Errorf("%s: %v", path, el)
		}
	}

	f.Answer(t, authnRequest(t, sso, "_n-2", "rs-2", ` AssertionConsumerServiceURL="`+spACS+`"`,
		`<samlp:NameIDPolicy AllowCreate="true"/>`))
	reqs := f.Requests()
	if len(reqs) != 2 {
		t.Fatalf("requests = %+v", reqs)
	}
	want := samltest.AuthnRequest{ID: "_n-1", Issuer: spEntity, Destination: sso, RelayState: "rs-1"}
	if reqs[0] != want {
		t.Fatalf("first request = %+v, want %+v", reqs[0], want)
	}
	if r := reqs[1]; r.ID != "_n-2" || !r.NameIDPolicy || !r.ACS || r.Signed {
		t.Fatalf("second request = %+v", r)
	}

	resp, err := f.HTTP().Get(authnRequest(t, sso, "_n-3", "rs-3", "", ""))
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(page, []byte(`action="`+spACS+`"`)) ||
		!bytes.Contains(page, []byte(`name="SAMLResponse"`)) || !bytes.Contains(page, []byte(`value="rs-3"`)) ||
		!bytes.Contains(page, []byte(".submit()")) {
		t.Fatalf("the /sso page = %d\n%s", resp.StatusCode, page)
	}
	if reqs := f.Requests(); len(reqs) != 3 || reqs[2].ID != "_n-3" {
		t.Fatalf("requests after /sso = %+v", reqs)
	}
}

// provider is a gosaml2 service provider trusting the fake's metadata at now.
func provider(t *testing.T, f *samltest.Fake, now time.Time) *saml2.SAMLServiceProvider {
	t.Helper()
	idp, err := saml.ParseMetadata(f.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	store := dsig.MemoryX509CertificateStore{}
	for _, der := range idp.Certificates {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		store.Roots = append(store.Roots, c)
	}
	return &saml2.SAMLServiceProvider{IdentityProviderIssuer: idp.EntityID, ServiceProviderIssuer: spEntity,
		AudienceURI: spEntity, AssertionConsumerServiceURL: spACS, IDPCertificateStore: &store,
		Clock: dsig.NewFakeClockAt(now)}
}

// A good answer verifies under gosaml2 whichever element is signed, with
// SHA-256 or SHA-1, and carries the person NextSignIn names over the
// defaults; an unsigned one does not verify. An unsolicited answer names no
// InResponseTo and verifies.
func TestAGoodAnswerVerifies(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	f := samltest.New(t)
	f.Clock(func() time.Time { return now })
	sp := provider(t, f, now.Add(10*time.Second))
	sso := ssoOf(t, f)
	for _, sign := range []string{"assertion", "response", "both"} {
		f.Sign(sign)
		r, err := sp.ValidateEncodedResponse(f.Answer(t, authnRequest(t, sso, "_n", "rs", "", "")).Get("SAMLResponse"))
		if err != nil {
			t.Fatalf("signed %s: %v", sign, err)
		}
		if len(r.Assertions) != 1 || r.Assertions[0].Subject.NameID.Value != "u-1" {
			t.Fatalf("signed %s: %+v", sign, r)
		}
	}
	f.Sign("none")
	if _, err := sp.ValidateEncodedResponse(f.Answer(t, authnRequest(t, sso, "_n", "rs", "", "")).Get("SAMLResponse")); err == nil {
		t.Fatal("an unsigned answer verified")
	}

	f.Sign("both")
	f.SHA1(true)
	ans := f.Answer(t, authnRequest(t, sso, "_n", "rs", "", ""))
	for _, alg := range []string{dsig.RSASHA1SignatureMethod, "http://www.w3.org/2000/09/xmldsig#sha1"} {
		if n := strings.Count(decodeString(t, ans), `Algorithm="`+alg+`"`); n != 2 {
			t.Fatalf("SHA-1: %d of %s, want 2", n, alg)
		}
	}
	f.SHA1(false)

	f.Sign("assertion")
	f.NextSignIn(samltest.Person{NameID: "ada@example.com", Format: "emailAddress",
		Attributes: map[string][]string{"groups": {"a", "hyperdrop"}, "displayName": nil}})
	r, err := sp.ValidateEncodedResponse(f.Answer(t, authnRequest(t, sso, "_n", "rs", "", "")).Get("SAMLResponse"))
	if err != nil {
		t.Fatal(err)
	}
	a := r.Assertions[0]
	if a.Subject.NameID.Value != "ada@example.com" || a.Subject.NameID.Format != "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" {
		t.Fatalf("NameID = %+v", a.Subject.NameID)
	}
	got := map[string][]string{}
	for _, at := range a.AttributeStatement.Attributes {
		for _, v := range at.Values {
			got[at.Name] = append(got[at.Name], v.Value)
		}
	}
	if strings.Join(got["groups"], ",") != "a,hyperdrop" || len(got["email"]) != 1 || got["displayName"] != nil {
		t.Fatalf("attributes = %v", got)
	}

	u := f.Unsolicited(t, "rs-tile")
	if u.Get("RelayState") != "rs-tile" || strings.Contains(decodeString(t, u), "InResponseTo") {
		t.Fatalf("unsolicited = %s", decodeString(t, u))
	}
	if _, err := sp.ValidateEncodedResponse(u.Get("SAMLResponse")); err != nil {
		t.Fatalf("unsolicited: %v", err)
	}
}

func decodeString(t *testing.T, v url.Values) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(v.Get("SAMLResponse"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The stamps follow Clock: IssueInstant and NotBefore at its instant, the
// SubjectConfirmationData's NotOnOrAfter SubjectLifetime after it and the
// Conditions' ConditionsLifetime after it; notbefore moves NotBefore Shift
// ahead and expired ends the Conditions Shift behind, each leaving every other
// stamp valid.
func TestTheClock(t *testing.T) {
	base := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	f := samltest.New(t)
	f.Clock(func() time.Time { return base })
	sso := ssoOf(t, f)
	stamps := func() map[string]time.Time {
		doc := decode(t, f.Answer(t, authnRequest(t, sso, "_n", "rs", "", "")))
		out := map[string]time.Time{}
		for name, at := range map[string][2]string{
			"issue":     {"./Response/Assertion", "IssueInstant"},
			"notBefore": {"./Response/Assertion/Conditions", "NotBefore"},
			"conds":     {"./Response/Assertion/Conditions", "NotOnOrAfter"},
			"subject":   {"./Response/Assertion/Subject/SubjectConfirmation/SubjectConfirmationData", "NotOnOrAfter"},
		} {
			v, err := time.Parse(time.RFC3339, doc.FindElement(at[0]).SelectAttrValue(at[1], ""))
			if err != nil {
				t.Fatal(err)
			}
			out[name] = v
		}
		return out
	}
	want := func(got map[string]time.Time, issue, notBefore, conds, subject time.Time) {
		t.Helper()
		if !got["issue"].Equal(issue) || !got["notBefore"].Equal(notBefore) || !got["conds"].Equal(conds) || !got["subject"].Equal(subject) {
			t.Fatalf("stamps = %v", got)
		}
	}
	want(stamps(), base, base, base.Add(samltest.ConditionsLifetime), base.Add(samltest.SubjectLifetime))
	f.Tamper("notbefore")
	nb := base.Add(samltest.Shift)
	want(stamps(), base, nb, nb.Add(samltest.ConditionsLifetime), nb.Add(samltest.SubjectLifetime))
	f.Tamper("expired")
	end := base.Add(-samltest.Shift)
	start := end.Add(-samltest.ConditionsLifetime)
	want(stamps(), start, start, end, base.Add(samltest.SubjectLifetime))
	want(stamps(), base, base, base.Add(samltest.ConditionsLifetime), base.Add(samltest.SubjectLifetime))
}

// each answers the elements under root, root first, in document order.
func each(root *etree.Element) []*etree.Element {
	out := []*etree.Element{root}
	for _, c := range root.ChildElements() {
		out = append(out, each(c)...)
	}
	return out
}

// named answers the elements of doc in the namespace ns called tag.
func named(doc *etree.Document, ns, tag string) []*etree.Element {
	var out []*etree.Element
	for _, el := range each(doc.Root()) {
		if el.Tag == tag && el.NamespaceURI() == ns {
			out = append(out, el)
		}
	}
	return out
}

const (
	nsProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsDSig      = "http://www.w3.org/2000/09/xmldsig#"
)

// directChild answers parent's first child element in ns called tag.
func directChild(parent *etree.Element, ns, tag string) *etree.Element {
	for _, c := range parent.ChildElements() {
		if c.Tag == tag && c.NamespaceURI() == ns {
			return c
		}
	}
	return nil
}

func nameIDOf(el *etree.Element) string {
	if s := directChild(el, nsAssertion, "Subject"); s != nil {
		if n := directChild(s, nsAssertion, "NameID"); n != nil {
			return n.Text()
		}
	}
	return ""
}

// digestMatches reports whether some element of doc carrying the ID sig's
// reference names digests, with sig's enveloped transform and exclusive
// canonicalization, to sig's DigestValue: the signed bytes survive the
// wrapping where a verifier resolving the reference by ID can find them.
func digestMatches(t *testing.T, doc *etree.Document, sig *etree.Element) bool {
	t.Helper()
	ref := sig.FindElement("./SignedInfo/Reference")
	id := strings.TrimPrefix(ref.SelectAttrValue("URI", ""), "#")
	for _, el := range each(doc.Root()) {
		if el.SelectAttrValue("ID", "") != id {
			continue
		}
		ctx, err := etreeutils.NSBuildParentContext(el)
		if err != nil {
			t.Fatal(err)
		}
		detached, err := etreeutils.NSDetatch(ctx, el)
		if err != nil {
			t.Fatal(err)
		}
		if s := directChild(detached, nsDSig, "Signature"); s != nil && directChild(el, nsDSig, "Signature") == sig {
			detached.RemoveChild(s)
		}
		canonical, err := dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("").Canonicalize(detached)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(canonical)
		if base64.StdEncoding.EncodeToString(sum[:]) == ref.FindElement("./DigestValue").Text() {
			return true
		}
	}
	return false
}

// Each wrapping shape keeps the signed element's bytes, so its digest still
// matches where a verifier resolving the reference by ID finds it, and adds
// an evil clone naming admin where the published XSW form places it: two
// Response elements for XSW1 and XSW2, two Assertion elements for the rest.
func TestXSWShapesDifferFromTheOriginal(t *testing.T) {
	f := samltest.New(t)
	sso := ssoOf(t, f)
	good := map[string]url.Values{}
	for _, sign := range []string{"response", "assertion"} {
		f.Sign(sign)
		good[sign] = f.Answer(t, authnRequest(t, sso, "_n", "rs", "", ""))
	}
	origResponseID := decode(t, good["response"]).Root().SelectAttrValue("ID", "")
	origAssertionID := decode(t, good["assertion"]).FindElement("./Response/Assertion").SelectAttrValue("ID", "")

	for _, c := range []struct {
		shape, sign string
		check       func(doc *etree.Document) string
	}{
		{"XSW1", "response", func(doc *etree.Document) string {
			root := doc.Root()
			sig := directChild(root, nsDSig, "Signature")
			orig := directChild(sig, nsProtocol, "Response")
			switch {
			case len(named(doc, nsProtocol, "Response")) != 2 || orig == nil:
				return "the original Response is not a child of the root's Signature"
			case root.SelectAttrValue("ID", "") == origResponseID || orig.SelectAttrValue("ID", "") != origResponseID:
				return "the root keeps the original ID"
			case nameIDOf(directChild(root, nsAssertion, "Assertion")) != "admin" || nameIDOf(directChild(orig, nsAssertion, "Assertion")) != "u-1":
				return "the root's assertion does not name admin"
			}
			return ""
		}},
		{"XSW2", "response", func(doc *etree.Document) string {
			root := doc.Root()
			orig := directChild(root, nsProtocol, "Response")
			sig := directChild(root, nsDSig, "Signature")
			switch {
			case len(named(doc, nsProtocol, "Response")) != 2 || orig == nil || sig == nil:
				return "the original Response is not a child of the root"
			case orig.Index() > sig.Index():
				return "the original Response does not precede the Signature"
			case root.SelectAttrValue("ID", "") == origResponseID || orig.SelectAttrValue("ID", "") != origResponseID:
				return "the root keeps the original ID"
			case nameIDOf(directChild(root, nsAssertion, "Assertion")) != "admin":
				return "the root's assertion does not name admin"
			}
			return ""
		}},
		{"XSW3", "assertion", func(doc *etree.Document) string {
			as := named(doc, nsAssertion, "Assertion")
			switch {
			case len(as) != 2 || as[0].Parent() != doc.Root() || as[1].Parent() != doc.Root():
				return "not two assertions under the Response"
			case as[0].SelectAttrValue("ID", "") == origAssertionID || directChild(as[0], nsDSig, "Signature") != nil || nameIDOf(as[0]) != "admin":
				return "the first is not an unsigned evil clone"
			case as[1].SelectAttrValue("ID", "") != origAssertionID || directChild(as[1], nsDSig, "Signature") == nil:
				return "the second is not the signed original"
			}
			return ""
		}},
		{"XSW4", "assertion", func(doc *etree.Document) string {
			as := named(doc, nsAssertion, "Assertion")
			switch {
			case len(as) != 2 || as[0].Parent() != doc.Root() || as[1].Parent() != as[0]:
				return "the original is not a child of the evil clone"
			case as[0].SelectAttrValue("ID", "") == origAssertionID || nameIDOf(as[0]) != "admin":
				return "the outer assertion is not the evil clone"
			case as[1].SelectAttrValue("ID", "") != origAssertionID || nameIDOf(as[1]) != "u-1":
				return "the inner assertion is not the original"
			}
			return ""
		}},
		{"XSW5", "assertion", func(doc *etree.Document) string {
			as := named(doc, nsAssertion, "Assertion")
			kids := doc.Root().ChildElements()
			switch {
			case len(as) != 2 || as[1] != kids[len(kids)-1]:
				return "the original copy is not the Response's last child"
			case directChild(as[0], nsDSig, "Signature") == nil || as[0].SelectAttrValue("ID", "") == origAssertionID || nameIDOf(as[0]) != "admin":
				return "the first is not the evil assertion holding the signature"
			case directChild(as[1], nsDSig, "Signature") != nil || as[1].SelectAttrValue("ID", "") != origAssertionID:
				return "the copy keeps a signature"
			}
			return ""
		}},
		{"XSW6", "assertion", func(doc *etree.Document) string {
			as := named(doc, nsAssertion, "Assertion")
			switch {
			case len(as) != 2 || as[1].Parent() != directChild(as[0], nsDSig, "Signature"):
				return "the original copy is not a child of the evil assertion's Signature"
			case as[0].SelectAttrValue("ID", "") == origAssertionID || nameIDOf(as[0]) != "admin":
				return "the outer assertion is not the evil clone"
			case as[1].SelectAttrValue("ID", "") != origAssertionID || nameIDOf(as[1]) != "u-1":
				return "the copy is not the original"
			}
			return ""
		}},
		{"XSW7", "assertion", func(doc *etree.Document) string {
			as := named(doc, nsAssertion, "Assertion")
			ext := directChild(doc.Root(), nsProtocol, "Extensions")
			switch {
			case len(as) != 2 || ext == nil || as[0].Parent() != ext || as[1].Parent() != doc.Root():
				return "the evil clone is not inside an Extensions element of the Response"
			case ext.Index() > as[1].Index():
				return "the Extensions element does not precede the original"
			case directChild(as[0], nsDSig, "Signature") != nil || nameIDOf(as[0]) != "admin":
				return "the clone is not unsigned and evil"
			case directChild(as[1], nsDSig, "Signature") == nil || nameIDOf(as[1]) != "u-1":
				return "the original is not signed in place"
			}
			return ""
		}},
		{"XSW8", "assertion", func(doc *etree.Document) string {
			as := named(doc, nsAssertion, "Assertion")
			switch {
			case len(as) != 2:
				return "not two assertions"
			}
			sig := directChild(as[0], nsDSig, "Signature")
			obj := directChild(sig, nsDSig, "Object")
			switch {
			case obj == nil || as[1].Parent() != obj:
				return "the original copy is not inside an Object of the evil assertion's Signature"
			case nameIDOf(as[0]) != "admin" || nameIDOf(as[1]) != "u-1" || directChild(as[1], nsDSig, "Signature") != nil:
				return "the outer is not evil or the copy keeps a signature"
			}
			return ""
		}},
	} {
		t.Run(c.shape, func(t *testing.T) {
			wrapped := f.Wrap(t, good[c.sign], c.shape)
			if wrapped.Get("RelayState") != "rs" {
				t.Fatalf("RelayState = %q", wrapped.Get("RelayState"))
			}
			doc := decode(t, wrapped)
			if why := c.check(doc); why != "" {
				t.Fatalf("%s: %s\n%s", c.shape, why, decodeString(t, wrapped))
			}
			sigs := named(doc, nsDSig, "Signature")
			if len(sigs) != 1 || !digestMatches(t, doc, sigs[0]) {
				t.Fatalf("%s: the signed element's digest no longer matches where its ID leads\n%s", c.shape, decodeString(t, wrapped))
			}
		})
	}
}

// Serve answers on a real listener over http, at the address it listens on
// or the URL it is given, with no test to run under.
func TestServe(t *testing.T) {
	f, err := samltest.Serve("127.0.0.1:0", "")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !strings.HasPrefix(f.MetadataURL(), "http://127.0.0.1:") {
		t.Fatalf("metadata address = %s", f.MetadataURL())
	}
	idp, err := saml.FetchMetadata(context.Background(), f.HTTP(), f.MetadataURL())
	if err != nil || idp.EntityID != f.EntityID() || idp.SSOURL != strings.TrimSuffix(f.MetadataURL(), "/metadata")+"/sso" {
		t.Fatalf("metadata = %+v, %v", idp, err)
	}

	g, err := samltest.Serve("127.0.0.1:0", "http://idp.test:8089/")
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if g.EntityID() != "http://idp.test:8089/metadata" {
		t.Fatalf("entity id = %s", g.EntityID())
	}
}

// fatalRecorder stands in for a test so that a Fatal of the fake can be
// observed: it records the message and unwinds with itself as the panic.
type fatalRecorder struct {
	testing.TB
	msg string
}

func (r *fatalRecorder) Helper() {}

func (r *fatalRecorder) Fatal(args ...any) {
	r.msg = fmt.Sprint(args...)
	panic(r)
}

func (r *fatalRecorder) Fatalf(format string, args ...any) {
	r.msg = fmt.Sprintf(format, args...)
	panic(r)
}

// wrapRefusal answers the message Wrap fails the test with, "" when it wraps.
func wrapRefusal(t *testing.T, f *samltest.Fake, good url.Values, shape string) (msg string) {
	r := &fatalRecorder{TB: t}
	defer func() {
		if p := recover(); p != nil {
			if p != any(r) {
				panic(p)
			}
			msg = r.msg
		}
	}()
	f.Wrap(r, good, shape)
	return ""
}

// Each shape wraps an answer signed in the one way it needs: XSW1 and XSW2 a
// Response signed alone, XSW3 to XSW8 an Assertion signed alone. Under both
// signatures any shape only breaks a digest, so Wrap refuses it, as it
// refuses any other mode, naming the one the shape needs.
func TestWrapTakesOnlyTheSigningItsShapeNeeds(t *testing.T) {
	f := samltest.New(t)
	sso := ssoOf(t, f)
	answers := map[string]url.Values{}
	for _, sign := range []string{"assertion", "response", "both", "none"} {
		f.Sign(sign)
		answers[sign] = f.Answer(t, authnRequest(t, sso, "_n", "rs", "", ""))
	}
	for _, shape := range []string{"XSW1", "XSW2", "XSW3", "XSW4", "XSW5", "XSW6", "XSW7", "XSW8"} {
		needs := "assertion"
		if shape == "XSW1" || shape == "XSW2" {
			needs = "response"
		}
		for sign, good := range answers {
			msg := wrapRefusal(t, f, good, shape)
			switch {
			case sign == needs && msg != "":
				t.Errorf("%s under Sign(%q) refused: %s", shape, sign, msg)
			case sign != needs && msg == "":
				t.Errorf("%s under Sign(%q) was wrapped", shape, sign)
			case sign != needs && !strings.Contains(msg, `Sign("`+needs+`")`):
				t.Errorf("%s under Sign(%q): %q does not name Sign(%q)", shape, sign, msg, needs)
			}
		}
	}
}

// signedElements answers the elements of an answer that carry a signature of
// their own: the Response, and each Assertion directly under it, each
// detached from the document with the namespaces in scope.
func signedElements(t *testing.T, doc *etree.Document) []*etree.Element {
	t.Helper()
	var out []*etree.Element
	for _, el := range append([]*etree.Element{doc.Root()}, doc.Root().ChildElements()...) {
		if (el == doc.Root() || (el.Tag == "Assertion" && el.NamespaceURI() == nsAssertion)) && directChild(el, nsDSig, "Signature") != nil {
			ctx, err := etreeutils.NSBuildParentContext(el)
			if err != nil {
				t.Fatal(err)
			}
			detached, err := etreeutils.NSDetatch(ctx, el)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, detached)
		}
	}
	return out
}

// trusting answers a validation context trusting the DER certificates certs.
func trusting(t *testing.T, certs ...[]byte) *dsig.ValidationContext {
	t.Helper()
	store := dsig.MemoryX509CertificateStore{}
	for _, der := range certs {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		store.Roots = append(store.Roots, c)
	}
	return dsig.NewDefaultValidationContext(&store)
}

// opened answers the assertion inside an encrypted answer's
// EncryptedAssertion, decrypted with the fake's key.
func opened(t *testing.T, f *samltest.Fake, doc *etree.Document) *etree.Document {
	t.Helper()
	ek := doc.FindElement("./Response/EncryptedAssertion/EncryptedData/KeyInfo/EncryptedKey/CipherData/CipherValue")
	cv := doc.FindElement("./Response/EncryptedAssertion/EncryptedData/CipherData/CipherValue")
	if ek == nil || cv == nil || f.EncryptionKey() == nil {
		t.Fatal("no EncryptedAssertion to open")
	}
	wrapped, err := base64.StdEncoding.DecodeString(ek.Text())
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.DecryptOAEP(sha256.New(), nil, f.EncryptionKey(), wrapped, nil)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := base64.StdEncoding.DecodeString(cv.Text())
	if err != nil || len(sealed) < gcm.NonceSize() {
		t.Fatalf("cipher value: %v", err)
	}
	plain, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], nil)
	if err != nil {
		t.Fatal(err)
	}
	inner := etree.NewDocument()
	if err := inner.ReadFromBytes(plain); err != nil {
		t.Fatal(err)
	}
	return inner
}

// Every tamper that changes a value before signing keeps each signature the
// answer carries valid under the metadata's certificate, in every signing
// mode, the encrypted assertion's once opened; signature breaks every digest;
// otherkey verifies only under the certificate its own KeyInfo carries; the
// denied status carries no signature.
func TestTamperedSignatures(t *testing.T) {
	f := samltest.New(t)
	sso := ssoOf(t, f)
	idp, err := saml.ParseMetadata(f.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	metadata := trusting(t, idp.Certificates...)
	kept := []string{"", "issuer", "audience", "no-audience", "recipient", "destination", "inresponseto", "no-inresponseto",
		"notbefore", "expired", "two-assertions", "comment-in-nameid", "pi", "transient", "empty-nameid", "encrypted"}
	for _, sign := range []string{"assertion", "response", "both"} {
		f.Sign(sign)
		answer := func(tamper string) *etree.Document {
			f.Tamper(tamper)
			return decode(t, f.Answer(t, authnRequest(t, sso, "_n", "rs", "", "")))
		}
		for _, tamper := range kept {
			doc := answer(tamper)
			signed := signedElements(t, doc)
			want := 0
			if sign != "assertion" {
				want++
			}
			if sign != "response" {
				switch tamper {
				case "two-assertions":
					want += 2
				case "encrypted":
				default:
					want++
				}
			}
			if len(signed) != want {
				t.Errorf("Sign(%q) %q: %d signed elements, want %d", sign, tamper, len(signed), want)
			}
			for _, el := range signed {
				if _, err := metadata.Validate(el); err != nil {
					t.Errorf("Sign(%q) %q: the %s signature: %v", sign, tamper, el.Tag, err)
				}
			}
			if tamper == "encrypted" && sign != "response" {
				if _, err := metadata.Validate(opened(t, f, doc).Root()); err != nil {
					t.Errorf("Sign(%q) encrypted: the opened assertion's signature: %v", sign, err)
				}
			}
		}

		doc := answer("signature")
		signed := signedElements(t, doc)
		if len(signed) == 0 {
			t.Fatalf("Sign(%q) signature: nothing signed", sign)
		}
		for _, el := range signed {
			if _, err := metadata.Validate(el); err == nil {
				t.Errorf("Sign(%q) signature: the %s signature verified", sign, el.Tag)
			}
		}
		for _, sig := range named(doc, nsDSig, "Signature") {
			if digestMatches(t, doc, sig) {
				t.Errorf("Sign(%q) signature: a digest still matches", sign)
			}
		}

		doc = answer("otherkey")
		for _, el := range signedElements(t, doc) {
			if _, err := metadata.Validate(el); err == nil {
				t.Errorf("Sign(%q) otherkey: the %s signature verified under the metadata's certificate", sign, el.Tag)
			}
			own, err := base64.StdEncoding.DecodeString(directChild(el, nsDSig, "Signature").FindElement("./KeyInfo/X509Data/X509Certificate").Text())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := trusting(t, own).Validate(el); err != nil {
				t.Errorf("Sign(%q) otherkey: the %s signature under its own certificate: %v", sign, el.Tag, err)
			}
		}

		if doc := answer("status-denied"); len(named(doc, nsDSig, "Signature")) != 0 {
			t.Errorf("Sign(%q) status-denied carries a signature", sign)
		}
	}
}

// The tamper no-audience leaves the Conditions, signed, without an
// AudienceRestriction; every other answer carries one naming the service
// provider.
func TestNoAudience(t *testing.T) {
	f := samltest.New(t)
	sso := ssoOf(t, f)
	for _, tamper := range []string{"", "no-audience"} {
		f.Tamper(tamper)
		doc := decode(t, f.Answer(t, authnRequest(t, sso, "_n", "rs", "", "")))
		conds := named(doc, nsAssertion, "Conditions")
		restrictions := named(doc, nsAssertion, "AudienceRestriction")
		if len(conds) != 1 {
			t.Fatalf("%q: %d Conditions", tamper, len(conds))
		}
		switch {
		case tamper == "no-audience" && len(restrictions) != 0:
			t.Fatalf("no-audience: %d AudienceRestrictions", len(restrictions))
		case tamper == "" && (len(restrictions) != 1 || restrictions[0].FindElement("./Audience").Text() != spEntity):
			t.Fatalf("a good answer: %d AudienceRestrictions", len(restrictions))
		}
	}
}

// KeyInfo("none") signs without a KeyInfo and KeyInfo("keyname") with a
// KeyInfo naming the key by a KeyName alone; in either, every signature the
// answer carries, in every signing mode, still verifies under the metadata's
// certificate (the KeyInfo is outside what is signed), and KeyInfo
// ("certificate") puts the signing certificate back.
func TestKeyInfoShapes(t *testing.T) {
	f := samltest.New(t)
	sso := ssoOf(t, f)
	idp, err := saml.ParseMetadata(f.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	for _, shape := range []string{"none", "keyname", "certificate"} {
		f.KeyInfo(shape)
		for _, sign := range []string{"assertion", "response", "both"} {
			f.Sign(sign)
			doc := decode(t, f.Answer(t, authnRequest(t, sso, "_n", "rs", "", "")))
			signed := signedElements(t, doc)
			want := 1
			if sign == "both" {
				want = 2
			}
			if len(signed) != want {
				t.Fatalf("KeyInfo(%q) Sign(%q): %d signed elements, want %d", shape, sign, len(signed), want)
			}
			for _, el := range signed {
				sig := directChild(el, nsDSig, "Signature")
				info := directChild(sig, nsDSig, "KeyInfo")
				switch shape {
				case "none":
					if info != nil {
						t.Fatalf("KeyInfo(none) Sign(%q): the %s signature carries a KeyInfo", sign, el.Tag)
					}
				case "keyname":
					if info == nil || directChild(info, nsDSig, "KeyName") == nil || directChild(info, nsDSig, "X509Data") != nil {
						t.Fatalf("KeyInfo(keyname) Sign(%q): the %s signature's KeyInfo is not a KeyName alone", sign, el.Tag)
					}
				case "certificate":
					if info == nil || directChild(info, nsDSig, "X509Data") == nil {
						t.Fatalf("KeyInfo(certificate) Sign(%q): the %s signature carries no certificate", sign, el.Tag)
					}
				}
				bare := el.Copy()
				if info != nil {
					directChild(bare, nsDSig, "Signature").RemoveChild(directChild(directChild(bare, nsDSig, "Signature"), nsDSig, "KeyInfo"))
				}
				if _, err := trusting(t, idp.Certificates...).Validate(bare); err != nil {
					t.Errorf("KeyInfo(%q) Sign(%q): the %s signature under the metadata's certificate: %v", shape, sign, el.Tag, err)
				}
			}
		}
	}
}
