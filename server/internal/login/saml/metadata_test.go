package saml

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/outbound"
)

func sample(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "metadata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A document shaped as each vendor publishes it parses to its entity id,
// sign-in address and signing certificates; every document a person might
// paste by mistake is refused with the named error and a sentence naming the
// fault.
func TestMetadataShapes(t *testing.T) {
	type taken struct {
		entityID, sso string
		certs         int
	}
	okta := sample(t, "okta.xml")
	for _, c := range []struct {
		name  string
		doc   []byte
		want  *taken
		err   error
		fault string
	}{
		{"okta", okta, &taken{"http://www.okta.com/exk1a2b3c4d5e6f7g8h9", "https://acme.okta.com/app/acme_hyperdrop_1/exk1a2b3c4d5e6f7g8h9/sso/saml", 1}, nil, ""},
		{"entra, two certificates in a rollover", sample(t, "entra.xml"), &taken{"https://sts.windows.net/00aa00aa-bb11-cc22-dd33-44ee44ee44ee/", "https://login.microsoftonline.com/00aa00aa-bb11-cc22-dd33-44ee44ee44ee/saml2", 2}, nil, ""},
		{"google", sample(t, "google.xml"), &taken{"https://accounts.google.com/o/saml2?idpid=C01abcdef", "https://accounts.google.com/o/saml2/idp?idpid=C01abcdef", 1}, nil, ""},
		{"adfs, with an SP descriptor and an encryption key", sample(t, "adfs.xml"), &taken{"http://adfs.example.com/adfs/services/trust", "https://adfs.example.com/adfs/ls/", 1}, nil, ""},
		{"a byte-order mark and spaces", append([]byte("\ufeff \r\n\t"), append(okta, "\n  \n"...)...), &taken{"http://www.okta.com/exk1a2b3c4d5e6f7g8h9", "https://acme.okta.com/app/acme_hyperdrop_1/exk1a2b3c4d5e6f7g8h9/sso/saml", 1}, nil, ""},
		{"an EntitiesDescriptor with one provider", sample(t, "entities-one.xml"), &taken{"https://idp.example.com/saml", "https://idp.example.com/saml/sso", 1}, nil, ""},
		{"an EntitiesDescriptor with two providers", sample(t, "entities-two.xml"), nil, ErrMetadata, "2 identity providers"},
		{"a service provider's metadata", sample(t, "sp.xml"), nil, ErrNotAnIdP, "service provider"},
		{"only an HTTP-POST sign-in address", sample(t, "post-only.xml"), nil, ErrMetadata, "HTTP-Redirect"},
		{"signed requests wanted", sample(t, "signed-requests.xml"), nil, ErrSignedRequests, "WantAuthnRequestsSigned"},
		{"a 1024-bit RSA certificate", sample(t, "rsa-1024.xml"), nil, ErrMetadata, "1024-bit"},
		{"five certificates", sample(t, "five-certificates.xml"), nil, ErrMetadata, "5 signing certificates"},
		{"only an encryption certificate", sample(t, "encryption-only.xml"), nil, ErrMetadata, "no signing certificate"},
		{"a DOCTYPE with an entity", sample(t, "doctype.xml"), nil, ErrMetadata, "DOCTYPE"},
		{"MetadataMaxBody+1 bytes", append(slices.Clone(okta), bytes.Repeat([]byte(" "), MetadataMaxBody+1-len(okta))...), nil, ErrMetadata, "larger than 2 MiB"},
		{"an empty entity id", sample(t, "empty-entity-id.xml"), nil, ErrMetadata, "no entity id"},
	} {
		t.Run(c.name, func(t *testing.T) {
			idp, err := ParseMetadata(c.doc)
			if c.want != nil {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if idp.EntityID != c.want.entityID || idp.SSOURL != c.want.sso || len(idp.Certificates) != c.want.certs {
					t.Fatalf("got %q %q with %d certificates, want %+v", idp.EntityID, idp.SSOURL, len(idp.Certificates), *c.want)
				}
				for _, der := range idp.Certificates {
					if _, err := x509.ParseCertificate(der); err != nil {
						t.Fatalf("a certificate is not DER: %v", err)
					}
				}
				return
			}
			if !errors.Is(err, c.err) {
				t.Fatalf("err = %v, want %v", err, c.err)
			}
			if !strings.Contains(err.Error(), c.fault) {
				t.Fatalf("err = %q, want it to name %q", err, c.fault)
			}
		})
	}
}

// The two certificates of Entra's rollover are both answered, in the order
// the document lists them.
func TestARolloverListsBoth(t *testing.T) {
	idp, err := ParseMetadata(sample(t, "entra.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(idp.Certificates[0], idp.Certificates[1]) {
		t.Fatal("the rollover's two certificates are one")
	}
}

// certificate answers a self-signed certificate over pub, signed by priv.
func certificate(t testing.TB, pub, priv any) []byte {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "idp.example.com"},
		NotBefore:    time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// withCerts answers a document of one provider listing each of certs as a
// signing certificate.
func withCerts(certs ...string) []byte {
	var keys strings.Builder
	for _, c := range certs {
		keys.WriteString(`<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>` + c + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`)
	}
	return []byte(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com/saml">` +
		`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` + keys.String() +
		`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/saml/sso"/>` +
		`</md:IDPSSODescriptor></md:EntityDescriptor>`)
}

// An ECDSA key on P-256, P-384 or P-521 is taken, a key on another curve or
// of another kind is not, an expired certificate is taken, and a certificate
// listed twice counts once.
func TestCertificateKeys(t *testing.T) {
	ec := func(curve elliptic.Curve) string {
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(certificate(t, &k.PublicKey, k))
	}
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		c := ec(curve)
		idp, err := ParseMetadata(withCerts(c, c))
		if err != nil {
			t.Fatalf("%s: %v", curve.Params().Name, err)
		}
		if len(idp.Certificates) != 1 {
			t.Fatalf("%s: a certificate listed twice gave %d", curve.Params().Name, len(idp.Certificates))
		}
	}
	if _, err := ParseMetadata(withCerts(ec(elliptic.P224()))); !errors.Is(err, ErrMetadata) || !strings.Contains(err.Error(), "P-224") {
		t.Fatalf("P-224: err = %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseMetadata(withCerts(base64.StdEncoding.EncodeToString(certificate(t, pub, priv)))); !errors.Is(err, ErrMetadata) || !strings.Contains(err.Error(), "Ed25519") {
		t.Fatalf("Ed25519: err = %v", err)
	}
	// An X25519 key, which the certificate parser leaves unread: an Ed25519
	// certificate, signed by an ECDSA key, with its key's algorithm renamed
	// (1.3.101.112 to 1.3.101.110).
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x25519 := bytes.Replace(certificate(t, pub, signer), []byte{0x06, 0x03, 0x2b, 0x65, 0x70}, []byte{0x06, 0x03, 0x2b, 0x65, 0x6e}, 1)
	if _, err := ParseMetadata(withCerts(base64.StdEncoding.EncodeToString(x25519))); !errors.Is(err, ErrMetadata) ||
		!strings.Contains(err.Error(), "a key of another kind; RSA and ECDSA keys are taken") {
		t.Fatalf("X25519: err = %v", err)
	}
	if _, err := ParseMetadata(withCerts("not base64!")); !errors.Is(err, ErrMetadata) || !strings.Contains(err.Error(), "base64") {
		t.Fatalf("not base64: err = %v", err)
	}
	if _, err := ParseMetadata(withCerts(base64.StdEncoding.EncodeToString([]byte("not a certificate")))); !errors.Is(err, ErrMetadata) || !strings.Contains(err.Error(), "X.509") {
		t.Fatalf("not a certificate: err = %v", err)
	}
}

// Each other fault a document can carry is refused with a sentence naming it.
func TestMetadataFaults(t *testing.T) {
	okta := string(sample(t, "okta.xml"))
	for _, c := range []struct {
		name, doc, fault string
	}{
		{"not XML", "hello", "XML"},
		{"an empty document", " \ufeff ", "empty"},
		{"another root", `<html><body/></html>`, "the root element is html"},
		{"a root in another namespace", `<EntityDescriptor entityID="x"/>`, "the root element is EntityDescriptor"},
		{"no SAML 2.0 protocol", strings.Replace(okta, `protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"`, `protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol"`, 1), "SAML 2.0"},
		{"neither descriptor", `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com"/>`, "no IDPSSODescriptor"},
		{"a long entity id", strings.Replace(okta, "http://www.okta.com/exk1a2b3c4d5e6f7g8h9", "https://idp.example.com/"+strings.Repeat("a", EntityIDMax), 1), "longer than 512"},
		{"a control character in the entity id", strings.Replace(okta, "http://www.okta.com/exk1a2b3c4d5e6f7g8h9", "http://www.okta.com/exk&#9;1", 1), "control character"},
		{"a sign-in address that is not an address", strings.ReplaceAll(okta, "https://acme.okta.com/app/acme_hyperdrop_1/exk1a2b3c4d5e6f7g8h9/sso/saml", "/sso/saml"), "sign-in address"},
		{"a sign-in address of another scheme", strings.ReplaceAll(okta, "https://acme.okta.com/app/acme_hyperdrop_1/exk1a2b3c4d5e6f7g8h9/sso/saml", "javascript:alert(1)"), "sign-in address"},
		{"a DOCTYPE after the root", okta + `<!DOCTYPE x>`, "DOCTYPE"},
		{"two documents pasted together", okta + okta[strings.Index(okta, "<md:EntityDescriptor"):], "more than one root element"},
		{"text after the root", okta + "trailing words", "text outside its root element"},
		{"text before the root", "leading words" + okta[strings.Index(okta, "<md:EntityDescriptor"):], "text outside its root element"},
		{"an entity id given twice", strings.Replace(okta, `entityID="http://www.okta.com/exk1a2b3c4d5e6f7g8h9"`,
			`xmlns:x="urn:example:x" entityID="http://www.okta.com/exk1a2b3c4d5e6f7g8h9" x:entityID="https://evil.example/metadata"`, 1), "entityID attribute twice"},
		{"an entity id in another namespace only", strings.Replace(okta, `entityID="http://www.okta.com/exk1a2b3c4d5e6f7g8h9"`,
			`xmlns:x="urn:example:x" x:entityID="http://www.okta.com/exk1a2b3c4d5e6f7g8h9"`, 1), "no entity id"},
		{"a binding given twice", strings.Replace(okta, `Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"`,
			`xmlns:x="urn:example:x" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" x:Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"`, 1), "Binding attribute twice"},
		{"a sign-in address given twice", strings.Replace(okta, `Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location=`,
			`xmlns:x="urn:example:x" x:Location="https://evil.example/sso" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location=`, 1), "Location attribute twice"},
		{"a sign-in address in another namespace only", strings.Replace(okta, `Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location=`,
			`xmlns:x="urn:example:x" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" x:Location=`, 1), "sign-in address"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseMetadata([]byte(c.doc))
			if !errors.Is(err, ErrMetadata) {
				t.Fatalf("err = %v, want ErrMetadata", err)
			}
			if !strings.Contains(err.Error(), c.fault) {
				t.Fatalf("err = %q, want it to name %q", err, c.fault)
			}
		})
	}
	if _, err := ParseMetadata([]byte(strings.Replace(okta, `WantAuthnRequestsSigned="false"`, `WantAuthnRequestsSigned=" 1 "`, 1))); !errors.Is(err, ErrSignedRequests) {
		t.Fatalf(`WantAuthnRequestsSigned="1": err = %v`, err)
	}
}

// A sign-in address that is not an absolute http or https address is
// refused with ErrSignInAddress, still an ErrMetadata, whose sentence names
// the fault and quotes nothing of the document.
func TestARefusedSignInAddressQuotesNothing(t *testing.T) {
	okta := string(sample(t, "okta.xml"))
	const sso = "https://acme.okta.com/app/acme_hyperdrop_1/exk1a2b3c4d5e6f7g8h9/sso/saml"
	for _, bad := range []string{"javascript:alert(document.cookie)", "ftp://idp.example/token", "file:///etc/keys",
		"/sso/saml", "https://", "https://idp.example/s&#9;so"} {
		_, err := ParseMetadata([]byte(strings.ReplaceAll(okta, sso, bad)))
		if !errors.Is(err, ErrSignInAddress) || !errors.Is(err, ErrMetadata) {
			t.Fatalf("%s: err = %v, want ErrSignInAddress and ErrMetadata", bad, err)
		}
		shown := strings.ReplaceAll(bad, "&#9;", "\t")
		if msg := err.Error(); strings.Contains(msg, bad) || strings.Contains(msg, shown) || strings.Contains(msg, "idp.example") ||
			!strings.Contains(msg, "sign-in address") || !strings.Contains(msg, "must be a full http or https address") ||
			strings.Contains(msg, "is not an http or https address") {
			t.Fatalf("%s: the error %q quotes the address, does not name the sign-in address, or is not true of it", bad, msg)
		}
	}
}

// A fault whose sentence quotes the document (an XML syntax error, the root
// element's name, the certificate parser's error) wraps ErrQuotesDocument,
// and Unquoted answers it as an ErrMetadata naming the same fault without
// the quote; every other error Unquoted answers as it is.
func TestUnquotedLeavesTheDocumentOut(t *testing.T) {
	const marker = "QUOTED-MARKER-41c9"
	okta := string(sample(t, "okta.xml"))
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(9), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{{Scheme: "https", Host: "x.." + marker}}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, doc, plain string }{
		{"an element", strings.Replace(okta, "<md:IDPSSODescriptor ", "<"+marker+"><md:IDPSSODescriptor ", 1), "the document is not well-formed XML"},
		{"an entity", strings.Replace(okta, "<ds:X509Certificate>", "<ds:X509Certificate>&"+marker+";", 1), "the document is not well-formed XML"},
		{"a root", "<" + marker + "/>", "the root element is not an EntityDescriptor"},
		{"a certificate", string(withCerts(base64.StdEncoding.EncodeToString(der))), "a signing certificate is not an X.509 certificate"},
	} {
		_, err := ParseMetadata([]byte(c.doc))
		if !errors.Is(err, ErrQuotesDocument) || !errors.Is(err, ErrMetadata) || !strings.Contains(err.Error(), marker) {
			t.Fatalf("%s: err = %v, want ErrQuotesDocument and ErrMetadata quoting the marker", c.name, err)
		}
		u := Unquoted(err)
		if !errors.Is(u, ErrMetadata) || errors.Is(u, ErrQuotesDocument) || u.Error() != ErrMetadata.Error()+": "+c.plain {
			t.Fatalf("%s: Unquoted = %v, want ErrMetadata: %s", c.name, u, c.plain)
		}
	}
	for _, err := range []error{nil, ErrSignInAddress, fault("the document is empty"), ErrNotAnIdP} {
		if u := Unquoted(err); u != err {
			t.Fatalf("Unquoted(%v) = %v, want it as it is", err, u)
		}
	}
}

func TestSPAddresses(t *testing.T) {
	entityID, acs, err := SPAddresses("https://h.example/login/abc/callback")
	if err != nil {
		t.Fatal(err)
	}
	if entityID != "https://h.example/login/abc/metadata" || acs != "https://h.example/login/abc/acs" {
		t.Fatalf("got %q, %q", entityID, acs)
	}
	for _, bad := range []string{
		"", "https://h.example/login/abc", "https://h.example/login//callback", "https://h.example/abc/callback",
		"https://h.example/login/abc/callback/", "https://h.example/login/abc/callback?x=1", "https://h.example/login/abc/callback#f",
		"/login/abc/callback", "ftp://h.example/login/abc/callback", "https:///login/abc/callback",
		"https://h.example/login/abc/acs", "https://h.example/other/login/abc/metadata",
	} {
		if e, a, err := SPAddresses(bad); err == nil {
			t.Errorf("SPAddresses(%q) = %q, %q, want an error", bad, e, a)
		}
	}
}

func TestSPMetadata(t *testing.T) {
	entityID, acs := `https://h.example/login/abc/metadata`, `https://h.example/login/abc/acs?a=1&b="2"`
	doc := SPMetadata(entityID, acs)
	if _, err := ParseMetadata(doc); !errors.Is(err, ErrNotAnIdP) {
		t.Fatalf("our own metadata: err = %v, want ErrNotAnIdP", err)
	}
	const md = "urn:oasis:names:tc:SAML:2.0:metadata"
	want := []string{
		md + " EntityDescriptor entityID=" + entityID,
		md + " SPSSODescriptor AuthnRequestsSigned=false WantAssertionsSigned=true protocolSupportEnumeration=urn:oasis:names:tc:SAML:2.0:protocol",
		md + " AssertionConsumerService Binding=urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST Location=" + acs + " index=0 isDefault=true",
	}
	var got []string
	d := xml.NewDecoder(bytes.NewReader(doc))
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		line := se.Name.Space + " " + se.Name.Local
		var attrs []string
		for _, a := range se.Attr {
			if a.Name.Space == "xmlns" || a.Name.Local == "xmlns" {
				continue
			}
			attrs = append(attrs, a.Name.Local+"="+a.Value)
		}
		slices.Sort(attrs)
		for _, a := range attrs {
			line += " " + a
		}
		got = append(got, line)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("elements:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !bytes.HasPrefix(doc, []byte(xml.Header)) {
		t.Fatalf("no XML declaration: %s", doc)
	}
}

// metadataServer answers body with status at /metadata.
func metadataServer(t *testing.T, status int, body []byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		w.WriteHeader(status)
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/metadata"
}

// The metadata address is read through the login client with the metadata
// limit: a document of MetadataMaxBody bytes is read and one byte more is
// not; a server that is down or stalls is unreachable and an answer other
// than the document is not metadata (ErrNoDocument). The development policy takes http, the
// address a test server answers on.
func TestFetchMetadata(t *testing.T) {
	t.Parallel()
	hc := outbound.New(outbound.Policy{AllowPrivate: true})
	okta := sample(t, "okta.xml")
	full := append(slices.Clone(okta), bytes.Repeat([]byte(" "), MetadataMaxBody-len(okta))...)
	idp, err := FetchMetadata(context.Background(), hc, metadataServer(t, 200, full))
	if err != nil {
		t.Fatalf("a document of MetadataMaxBody bytes: %v", err)
	}
	if idp.EntityID != "http://www.okta.com/exk1a2b3c4d5e6f7g8h9" {
		t.Fatalf("entity id %q", idp.EntityID)
	}
	_, err = FetchMetadata(context.Background(), hc, metadataServer(t, 200, append(full, ' ')))
	if !errors.Is(err, ErrMetadata) || !strings.Contains(err.Error(), "larger than 2 MiB") {
		t.Fatalf("one byte more: err = %v", err)
	}
	if _, err := FetchMetadata(context.Background(), hc, metadataServer(t, 404, []byte("not found"))); !errors.Is(err, ErrMetadata) ||
		!errors.Is(err, ErrNoDocument) || !strings.Contains(err.Error(), "404") {
		t.Fatalf("404: err = %v", err)
	}
	if _, err := FetchMetadata(context.Background(), hc, metadataServer(t, 503, nil)); !errors.Is(err, login.ErrUnreachable) {
		t.Fatalf("503: err = %v", err)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	down := "http://" + l.Addr().String() + "/metadata"
	l.Close()
	if _, err := FetchMetadata(context.Background(), hc, down); !errors.Is(err, login.ErrUnreachable) {
		t.Fatalf("down: err = %v", err)
	}

	release := make(chan struct{})
	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(stall.Close)
	t.Cleanup(func() { close(release) })
	start := time.Now()
	if _, err := FetchMetadata(context.Background(), hc, stall.URL); !errors.Is(err, login.ErrUnreachable) {
		t.Fatalf("stall: err = %v", err)
	}
	if took := time.Since(start); took < outbound.Timeout-time.Second || took > outbound.Timeout+3*time.Second {
		t.Fatalf("a stall was given %v, want about %v", took, outbound.Timeout)
	}
}

// An address the login client refuses is unreachable and keeps the refusal.
func TestFetchMetadataRefused(t *testing.T) {
	_, err := FetchMetadata(context.Background(), outbound.New(outbound.Policy{}), metadataServer(t, 200, sample(t, "okta.xml")))
	if !errors.Is(err, login.ErrUnreachable) || !errors.Is(err, outbound.ErrRefused) {
		t.Fatalf("err = %v, want ErrUnreachable and ErrRefused", err)
	}
	if _, err := FetchMetadata(context.Background(), nil, "https://idp.example.com/metadata"); err == nil {
		t.Fatal("no client was taken")
	}
	if _, err := FetchMetadata(context.Background(), outbound.New(outbound.Policy{}), "https://idp.example.com/\x7fmetadata"); !errors.Is(err, ErrMetadata) {
		t.Fatalf("an address that does not parse: err = %v, want ErrMetadata", err)
	}
}

// A sign-in address of 2048 bytes is taken and one of 2049 is refused with
// ErrSignInAddress, quoting nothing.
func TestTheSignInAddressIsBounded(t *testing.T) {
	okta := string(sample(t, "okta.xml"))
	const sso = "https://acme.okta.com/app/acme_hyperdrop_1/exk1a2b3c4d5e6f7g8h9/sso/saml"
	at := func(n int) string { return sso + "?" + strings.Repeat("a", n-len(sso)-1) }
	idp, err := ParseMetadata([]byte(strings.ReplaceAll(okta, sso, at(2048))))
	if err != nil || idp.SSOURL != at(2048) {
		t.Fatalf("a sign-in address of 2048 bytes: %q, %v", idp.SSOURL, err)
	}
	_, err = ParseMetadata([]byte(strings.ReplaceAll(okta, sso, at(2049))))
	if !errors.Is(err, ErrSignInAddress) || strings.Contains(err.Error(), "aaaa") {
		t.Fatalf("a sign-in address of 2049 bytes: err = %v, want ErrSignInAddress quoting nothing", err)
	}
}

// sizedCertificate answers a certificate of exactly n bytes of DER for a
// P-256 key, its size made up by an extension of filler. An Ed25519 key
// signs it, whose signature has one length.
func sizedCertificate(t *testing.T, n int) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pad := n / 2
	for range 4 {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "idp.example.com"},
			NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
			ExtraExtensions: []pkix.Extension{{Id: []int{1, 3, 6, 1, 4, 1, 99999, 1}, Value: bytes.Repeat([]byte{0x41}, pad)}}}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		if len(der) == n {
			return der
		}
		pad += n - len(der)
	}
	t.Fatalf("no certificate of %d bytes", n)
	return nil
}

// A signing certificate of 16 KiB of DER is taken and one byte more is
// refused with a sentence naming the bound.
func TestACertificateIsBounded(t *testing.T) {
	if _, err := ParseMetadata(withCerts(base64.StdEncoding.EncodeToString(sizedCertificate(t, 16<<10)))); err != nil {
		t.Fatalf("a certificate of 16 KiB: %v", err)
	}
	_, err := ParseMetadata(withCerts(base64.StdEncoding.EncodeToString(sizedCertificate(t, 16<<10+1))))
	if !errors.Is(err, ErrMetadata) || !strings.Contains(err.Error(), "a signing certificate is larger than 16 KiB") {
		t.Fatalf("a certificate of 16 KiB and a byte: err = %v", err)
	}
}
