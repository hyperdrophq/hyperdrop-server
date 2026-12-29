// Package samltest is a fake SAML 2.0 identity provider for tests and local
// runs: its metadata at /metadata and its sign-in page at /sso, which takes an
// AuthnRequest by HTTP-Redirect and answers with a page that posts a signed
// Response to the service provider's ACS. A test drives it to sign, mis-sign
// and tamper with its answers, and to wrap a good answer in each of the
// published signature-wrapping shapes. New starts one over TLS on a loopback
// port of its own; Serve starts one on a real listener, for a program that is
// not a test, which adds its own control routes with Handle.
package samltest

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"hyperdrop/server/internal/login/outbound"
)

// The instants an answer is stamped with, from the Clock's instant (the base):
// IssueInstant, AuthnInstant and the Conditions' NotBefore are the base, the
// SubjectConfirmationData's NotOnOrAfter is SubjectLifetime after it and the
// Conditions' NotOnOrAfter ConditionsLifetime after it. The tamper notbefore
// puts NotBefore Shift after the base (both NotOnOrAfters moving with it, the
// IssueInstant staying at the base); the tamper expired ends the Conditions
// Shift before the base (its NotBefore and the IssueInstant ConditionsLifetime
// earlier still, the SubjectConfirmationData's NotOnOrAfter unchanged).
//
// With P the instant the service provider judges by, each stamp is put d
// away from it with every other stamp valid: NotBefore d ahead is Clock(P + d)
// with no tamper (NotBefore at the IssueInstant, as Entra issues it); the
// Conditions' NotOnOrAfter d past is Tamper("expired") with
// Clock(P + Shift - d); the SubjectConfirmationData's NotOnOrAfter d past is
// Clock(P - SubjectLifetime - d) with no tamper. The tamper notbefore is for a
// NotBefore ahead of an answer issued at the base.
const (
	SubjectLifetime    = 5 * time.Minute
	ConditionsLifetime = 70 * time.Minute
	Shift              = time.Hour
)

// EvilNameID is the NameID of every evil clone Wrap adds.
const EvilNameID = "admin"

// The SAML names the fake writes and reads.
const (
	nsProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsDSig      = "http://www.w3.org/2000/09/xmldsig#"
	nsXEnc      = "http://www.w3.org/2001/04/xmlenc#"
	nsXEnc11    = "http://www.w3.org/2009/xmlenc11#"

	formatPersistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	formatTransient  = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	formatEmail      = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	formatUnspec     = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"

	statusSuccess   = "urn:oasis:names:tc:SAML:2.0:status:Success"
	statusResponder = "urn:oasis:names:tc:SAML:2.0:status:Responder"
	statusFailed    = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"

	bindingRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
)

// Person is who an answer signs in: the NameID, its format (a full URN, or
// persistent, transient, emailAddress or unspecified) and the attributes.
type Person struct {
	NameID, Format string
	Attributes     map[string][]string
}

// AuthnRequest is what the fake read of a request: its ID, Issuer,
// Destination and RelayState, and whether it carried a NameIDPolicy, an
// AssertionConsumerServiceURL and a signature (a Signature element, or a
// Signature or SigAlg parameter).
type AuthnRequest struct {
	ID, Issuer, Destination, RelayState string
	NameIDPolicy, ACS, Signed           bool
}

// signer is a signing key and its self-signed certificate (DER).
type signer struct {
	key  *rsa.PrivateKey
	cert []byte
}

// Fake is a fake identity provider.
type Fake struct {
	srv   *httptest.Server
	base  string
	roots *x509.CertPool
	// control holds the routes Handle adds, served beside the fake's own.
	control *http.ServeMux

	mu       sync.Mutex
	keys     []*signer // keys[0] signs; the metadata lists them all
	forged   *signer
	encKey   *rsa.PrivateKey
	next     Person
	choose   func() Person
	sign     string
	sha1     bool
	keyInfo  string
	tamper   string
	down     bool
	served   []byte // served at /metadata in place of Metadata; nil serves Metadata
	reads    int    // the reads of /metadata
	now      func() time.Time
	requests []AuthnRequest
	lastSP   string
}

// New starts a fake identity provider over TLS that closes when the test
// ends; HTTP answers a client that trusts its certificate.
func New(t testing.TB) *Fake {
	t.Helper()
	f, err := build()
	if err != nil {
		t.Fatal(err)
	}
	f.srv = httptest.NewTLSServer(f.handler())
	f.base = f.srv.URL
	f.roots = x509.NewCertPool()
	f.roots.AddCert(f.srv.Certificate())
	t.Cleanup(f.Close)
	return f
}

// Serve starts a fake identity provider on addr (host:port) over http and
// serves until Close. base is the URL the fake is reached at, which its
// entity id and sign-in address name: "" for http:// and the address it
// listens on (127.0.0.1 for an empty or unspecified host).
func Serve(addr, base string) (*Fake, error) {
	f, err := build()
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	f.srv = &httptest.Server{Listener: l, Config: &http.Server{Handler: f.handler()}}
	f.srv.Start()
	host, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		f.srv.Close()
		return nil, err
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	f.base = strings.TrimSuffix(base, "/")
	if f.base == "" {
		f.base = "http://" + net.JoinHostPort(host, port)
	}
	return f, nil
}

func build() (*Fake, error) {
	s, err := newSigner()
	if err != nil {
		return nil, err
	}
	return &Fake{keys: []*signer{s}, sign: "assertion", keyInfo: "certificate", now: time.Now,
		control: http.NewServeMux()}, nil
}

// newSigner makes an RSA-2048 key and a self-signed certificate for it, valid
// from 2000 to 2100 so that any clock a test sets falls inside it.
func newSigner() (*signer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "HyperDrop fake identity provider"},
		NotBefore:    time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &signer{key: key, cert: der}, nil
}

// Close stops the fake.
func (f *Fake) Close() { f.srv.Close() }

// Handle adds a route to the fake's server, a control route for the test or
// program driving it: it answers ahead of the fake's own routes, also while
// the fake is Down, and a request it answers is not a read of /metadata.
func (f *Fake) Handle(pattern string, h http.Handler) { f.control.Handle(pattern, h) }

// EntityID is the fake's entity id, which its metadata and answers name.
func (f *Fake) EntityID() string { return f.base + "/metadata" }

// MetadataURL is where the fake serves its metadata.
func (f *Fake) MetadataURL() string { return f.base + "/metadata" }

// HTTP answers the login client a provider reaches the fake with: the
// development policy, trusting the TLS certificate of a fake New started.
func (f *Fake) HTTP() *http.Client {
	return outbound.New(outbound.Policy{AllowPrivate: true, RootCAs: f.roots})
}

// Metadata answers the fake's metadata: an EntityDescriptor with an
// IDPSSODescriptor naming its HTTP-Redirect sign-in address and a signing
// KeyDescriptor for each of its keys, the one that signs first.
func (f *Fake) Metadata() []byte {
	f.mu.Lock()
	keys := slices.Clone(f.keys)
	f.mu.Unlock()
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	fmt.Fprintf(&b, `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="%s" entityID="%s">`+"\n", nsDSig, escape(f.EntityID()))
	fmt.Fprintf(&b, `  <md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="%s">`+"\n", nsProtocol)
	for _, k := range keys {
		fmt.Fprintf(&b, `    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`+"\n",
			base64.StdEncoding.EncodeToString(k.cert))
	}
	fmt.Fprintf(&b, "    <md:NameIDFormat>%s</md:NameIDFormat>\n    <md:NameIDFormat>%s</md:NameIDFormat>\n", formatPersistent, formatEmail)
	fmt.Fprintf(&b, `    <md:SingleSignOnService Binding="%s" Location="%s"/>`+"\n", bindingRedirect, escape(f.base+"/sso"))
	b.WriteString("  </md:IDPSSODescriptor>\n</md:EntityDescriptor>\n")
	return []byte(b.String())
}

// escape answers s escaped for XML text or a quoted attribute value.
func escape(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// NextSignIn sets who the answers sign in from now on, merged over NameID
// "u-1" of format persistent, an email and a displayName attribute: an empty
// NameID or Format keeps the default, and an attribute set to nil is left out.
func (f *Fake) NextSignIn(p Person) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next = p
}

// ChooseAtAnswer makes each answer that signs someone in ask choose for the
// person, merged over the defaults as NextSignIn's is, in place of
// NextSignIn's; nil goes back to NextSignIn's. A status-denied answer asks
// nothing. choose runs while the fake holds its lock, so it must not call the
// fake.
func (f *Fake) ChooseAtAnswer(choose func() Person) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.choose = choose
}

// Sign sets what the answers sign from now on: "assertion" (the default),
// "response", "both" or "none".
func (f *Fake) Sign(what string) {
	switch what {
	case "assertion", "response", "both", "none":
	default:
		panic("samltest: no signing choice " + what)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sign = what
}

// SHA1 makes the answers from now on sign with rsa-sha1 and digest with sha1
// while on is true; otherwise they use rsa-sha256 and sha256.
func (f *Fake) SHA1(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sha1 = on
}

// KeyInfo sets what each signature's KeyInfo carries from now on:
// "certificate" (the default) the signing certificate, "none" no KeyInfo at
// all, "keyname" a KeyName alone, with no certificate. The KeyInfo is outside
// what is signed, so every shape verifies under the signing certificate.
func (f *Fake) KeyInfo(shape string) {
	switch shape {
	case "certificate", "none", "keyname":
	default:
		panic("samltest: no KeyInfo shape " + shape)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keyInfo = shape
}

// tampers are the ways Tamper makes the next answer wrong.
var tampers = []string{"", "signature", "otherkey", "issuer", "audience", "no-audience", "recipient", "destination",
	"inresponseto", "no-inresponseto", "notbefore", "expired", "encrypted", "two-assertions",
	"comment-in-nameid", "doctype", "pi", "transient", "empty-nameid", "status-denied"}

// Tamper makes the next answer wrong in one way; "" makes it right again.
// Each answer is otherwise signed as Sign and SHA1 set.
//
//   - signature: one bit of the NameID's last byte is flipped after signing
//     ("u-1" becomes "u-0").
//   - otherkey: signed by a key the metadata does not list, its certificate
//     in the KeyInfo.
//   - issuer, audience, recipient, destination: the Issuer (of the Response
//     and the Assertion), the Audience, the SubjectConfirmationData's
//     Recipient or the Response's Destination names another party, signed.
//   - no-audience: the Conditions carry no AudienceRestriction, signed.
//   - inresponseto: both InResponseTo name another request; no-inresponseto:
//     neither is present.
//   - notbefore, expired: the stamps move as the constants' comment says.
//   - encrypted: the signed Assertion is encrypted (AES-256-GCM under a key
//     wrapped with RSA-OAEP for a key of the fake's) into an
//     EncryptedAssertion.
//   - two-assertions: a second assertion, for EvilNameID with its own ID,
//     signed as the first, follows it.
//   - comment-in-nameid: "u-1.evil" is signed and the NameID then reads
//     u-1<!---->.evil, which exclusive canonicalization leaves the signature
//     valid over.
//   - doctype: a DOCTYPE declaring the billion-laughs entities follows the
//     XML declaration and the NameID ends with &lol9;.
//   - pi: the NameID reads u-1<?evil x?>.evil, signed so.
//   - transient: the NameID's format is transient.
//   - empty-nameid: the NameID is empty.
//   - status-denied: an unsigned Response with Status Responder/AuthnFailed,
//     InResponseTo the request's, and no assertion.
func (f *Fake) Tamper(what string) {
	if !slices.Contains(tampers, what) {
		panic("samltest: no tamper kind " + what)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tamper = what
}

// RotateKeys makes a new key sign from now on; the metadata lists the key it
// replaces after it when keepOld is true, and the new key alone otherwise.
func (f *Fake) RotateKeys(keepOld bool) {
	s, err := newSigner()
	if err != nil {
		panic(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if keepOld {
		f.keys = []*signer{s, f.keys[0]}
	} else {
		f.keys = []*signer{s}
	}
}

// Down makes /metadata and /sso answer 503 with an HTML page while down is
// true.
func (f *Fake) Down(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
}

// ServeMetadata makes /metadata answer doc in place of the fake's own
// metadata, such as another provider's or a document that is not metadata;
// nil makes it answer Metadata again. Answers stay signed by the fake's key.
func (f *Fake) ServeMetadata(doc []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.served = bytes.Clone(doc)
}

// MetadataReads answers how many requests have reached /metadata, those
// answered while the fake is down included.
func (f *Fake) MetadataReads() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

// Clock sets the instant the answers are stamped from; nil is time.Now. now
// runs while the fake holds its lock, so it must not call the fake.
func (f *Fake) Clock(now func() time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if now == nil {
		now = time.Now
	}
	f.now = now
}

// Requests answers the AuthnRequests the fake has read, in order.
func (f *Fake) Requests() []AuthnRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

// Answer plays the person at the fake's sign-in page for authURL, the address
// a provider's Begin answered, and returns the form the page posts to the
// ACS: SAMLResponse and RelayState.
func (f *Fake) Answer(t testing.TB, authURL string) url.Values {
	t.Helper()
	if !strings.HasPrefix(authURL, f.base+"/sso?") {
		t.Fatalf("samltest: not this fake's sign-in address: %s", authURL)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := f.serveRequest(u.Query())
	if err != nil {
		t.Fatalf("samltest: %v: %s", err, authURL)
	}
	return out
}

// Unsolicited answers an IdP-initiated sign-in, with no InResponseTo, for the
// service provider of the last request the fake read, carrying relayState.
func (f *Fake) Unsolicited(t testing.TB, relayState string) url.Values {
	t.Helper()
	f.mu.Lock()
	sp := f.lastSP
	f.mu.Unlock()
	if sp == "" {
		t.Fatal("samltest: an unsolicited answer names the service provider of a request the fake read; it has read none")
	}
	out, err := f.respond(sp, "", relayState)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// UnsolicitedTo answers an IdP-initiated sign-in posted to acs, an http or
// https address with a host whose path ends /acs and with no query or
// fragment, as a HyperDrop login's ACS is, for the entity id the address
// names with /acs replaced by /metadata: no InResponseTo and no RelayState.
// It needs no request read first.
func (f *Fake) UnsolicitedTo(acs string) (url.Values, error) {
	u, err := url.Parse(acs)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" ||
		u.Fragment != "" || !strings.HasSuffix(acs, "/acs") {
		return nil, fmt.Errorf("%q is not the http or https address of a HyperDrop login's ACS", acs)
	}
	out, err := f.respond(strings.TrimSuffix(acs, "/acs")+"/metadata", "", "")
	if err != nil {
		return nil, err
	}
	delete(out, "RelayState")
	return out, nil
}

// serveRequest reads a sign-in request's query, records it and answers it,
// with the ACS the answer is posted to.
func (f *Fake) serveRequest(q url.Values) (url.Values, string, error) {
	req, err := readRequest(q)
	if err != nil {
		return nil, "", err
	}
	acs, err := acsOf(req.Issuer)
	if err != nil {
		return nil, "", err
	}
	f.mu.Lock()
	f.requests = append(f.requests, req)
	f.lastSP = req.Issuer
	f.mu.Unlock()
	out, err := f.respond(req.Issuer, req.ID, req.RelayState)
	return out, acs, err
}

// acsOf answers the ACS of a service provider whose entity id is
// <base>/login/<id>/metadata: <base>/login/<id>/acs.
func acsOf(entityID string) (string, error) {
	base, ok := strings.CutSuffix(entityID, "/metadata")
	if !ok {
		return "", fmt.Errorf("the request's issuer %q is not a HyperDrop login's entity id", entityID)
	}
	return base + "/acs", nil
}

// readRequest reads the AuthnRequest of an HTTP-Redirect query.
func readRequest(q url.Values) (AuthnRequest, error) {
	raw, err := base64.StdEncoding.DecodeString(q.Get("SAMLRequest"))
	if err != nil || len(raw) == 0 {
		return AuthnRequest{}, errors.New("no SAMLRequest in base64")
	}
	xmlBytes, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(raw)), 1<<20))
	if err != nil {
		return AuthnRequest{}, fmt.Errorf("the SAMLRequest does not inflate: %v", err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(xmlBytes); err != nil {
		return AuthnRequest{}, fmt.Errorf("the SAMLRequest is not XML: %v", err)
	}
	root := doc.Root()
	if root == nil || root.Tag != "AuthnRequest" || root.NamespaceURI() != nsProtocol {
		return AuthnRequest{}, errors.New("the SAMLRequest is not an AuthnRequest")
	}
	r := AuthnRequest{
		ID:          root.SelectAttrValue("ID", ""),
		Destination: root.SelectAttrValue("Destination", ""),
		RelayState:  q.Get("RelayState"),
		ACS:         root.SelectAttr("AssertionConsumerServiceURL") != nil,
		Signed:      q.Has("Signature") || q.Has("SigAlg") || child(root, nsDSig, "Signature") != nil,
	}
	r.NameIDPolicy = child(root, nsProtocol, "NameIDPolicy") != nil
	if issuer := child(root, nsAssertion, "Issuer"); issuer != nil {
		r.Issuer = strings.TrimSpace(issuer.Text())
	}
	if r.ID == "" || r.Issuer == "" {
		return AuthnRequest{}, errors.New("the AuthnRequest names no ID or no Issuer")
	}
	return r, nil
}

// child answers parent's first child element in ns called tag.
func child(parent *etree.Element, ns, tag string) *etree.Element {
	for _, c := range parent.ChildElements() {
		if c.Tag == tag && c.NamespaceURI() == ns {
			return c
		}
	}
	return nil
}

// page is the fake's sign-in page: it posts the answer to the ACS at once.
var page = template.Must(template.New("sso").Parse(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Fake identity provider</title></head>
<body>
<form method="post" action="{{.ACS}}">
<input type="hidden" name="SAMLResponse" value="{{.Response}}">
{{- if .HasRelayState}}
<input type="hidden" name="RelayState" value="{{.RelayState}}">
{{- end}}
<noscript><button type="submit">Continue</button></noscript>
</form>
<script>document.forms[0].submit()</script>
</body></html>
`))

// WritePage writes the fake's sign-in page, which posts form's SAMLResponse,
// and its RelayState when form carries one, to acs as soon as it loads.
func WritePage(w http.ResponseWriter, acs string, form url.Values) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, hasRelayState := form["RelayState"]
	page.Execute(w, map[string]any{"ACS": acs, "Response": form.Get("SAMLResponse"),
		"HasRelayState": hasRelayState, "RelayState": form.Get("RelayState")})
}

func (f *Fake) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metadata", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		doc := f.served
		f.mu.Unlock()
		if doc == nil {
			doc = f.Metadata()
		}
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		w.Write(doc)
	})
	mux.HandleFunc("GET /sso", func(w http.ResponseWriter, r *http.Request) {
		out, acs, err := f.serveRequest(r.URL.Query())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		WritePage(w, acs, out)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := f.control.Handler(r); pattern != "" {
			f.control.ServeHTTP(w, r)
			return
		}
		f.mu.Lock()
		down := f.down
		if r.URL.Path == "/metadata" {
			f.reads++
		}
		f.mu.Unlock()
		if down {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte("<html><body>the identity provider is down</body></html>"))
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func random() string {
	b := make([]byte, 16)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}

// stamp writes an instant as SAML does, in UTC.
func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// formatURN answers the URN of a NameID format given by its short name.
func formatURN(f string) string {
	switch f {
	case "", "persistent":
		return formatPersistent
	case "transient":
		return formatTransient
	case "emailAddress":
		return formatEmail
	case "unspecified":
		return formatUnspec
	}
	return f
}

// answer is everything one answer is built from, read under the lock.
type answer struct {
	sp, acs, inResponseTo string
	issuer                string
	key                   *signer
	sign                  string
	sha1                  bool
	keyInfo               string
	tamper                string
	now                   time.Time
	nameID, format        string
	attrs                 map[string][]string
	encKey                *rsa.PrivateKey
}

// respond builds and encodes the answer to a request of sp (or an unsolicited
// one, for an empty inResponseTo), consuming the tamper.
func (f *Fake) respond(sp, inResponseTo, relayState string) (url.Values, error) {
	acs, err := acsOf(sp)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	a := answer{sp: sp, acs: acs, inResponseTo: inResponseTo, issuer: f.EntityID(),
		key: f.keys[0], sign: f.sign, sha1: f.sha1, keyInfo: f.keyInfo, tamper: f.tamper, now: f.now()}
	f.tamper = ""
	next := f.next
	if f.choose != nil && a.tamper != "status-denied" {
		next = f.choose()
	}
	a.nameID, a.format = "u-1", formatPersistent
	if next.NameID != "" {
		a.nameID = next.NameID
	}
	if next.Format != "" {
		a.format = formatURN(next.Format)
	}
	a.attrs = map[string][]string{"email": {"u-1@example.com"}, "displayName": {"User One"}}
	for k, v := range next.Attributes {
		if v == nil {
			delete(a.attrs, k)
		} else {
			a.attrs[k] = slices.Clone(v)
		}
	}
	switch a.tamper {
	case "otherkey":
		if f.forged == nil {
			if f.forged, err = newSigner(); err != nil {
				f.mu.Unlock()
				return nil, err
			}
		}
		a.key = f.forged
	case "encrypted":
		if f.encKey == nil {
			if f.encKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
				f.mu.Unlock()
				return nil, err
			}
		}
		a.encKey = f.encKey
	}
	f.mu.Unlock()

	doc, err := a.build()
	if err != nil {
		return nil, err
	}
	return url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(doc)}, "RelayState": {relayState}}, nil
}

// build writes the answer's document.
func (a answer) build() ([]byte, error) {
	other := "https://another.example/login/other/"
	destination, recipient, audience, issuer := a.acs, a.acs, a.sp, a.issuer
	irt := a.inResponseTo
	switch a.tamper {
	case "issuer":
		issuer = "https://issuer.invalid/metadata"
	case "audience":
		audience = other + "metadata"
	case "recipient":
		recipient = other + "acs"
	case "destination":
		destination = other + "acs"
	case "inresponseto":
		irt = "_another-request"
	case "no-inresponseto":
		irt = ""
	}

	issued, notBefore := a.now, a.now
	condsEnd, subjectEnd := a.now.Add(ConditionsLifetime), a.now.Add(SubjectLifetime)
	switch a.tamper {
	case "notbefore":
		notBefore = a.now.Add(Shift)
		condsEnd, subjectEnd = notBefore.Add(ConditionsLifetime), notBefore.Add(SubjectLifetime)
	case "expired":
		condsEnd = a.now.Add(-Shift)
		issued = condsEnd.Add(-ConditionsLifetime)
		notBefore = issued
	}

	resp := etree.NewElement("samlp:Response")
	resp.CreateAttr("xmlns:samlp", nsProtocol)
	resp.CreateAttr("xmlns:saml", nsAssertion)
	resp.CreateAttr("ID", "_r"+random())
	resp.CreateAttr("Version", "2.0")
	resp.CreateAttr("IssueInstant", stamp(issued))
	resp.CreateAttr("Destination", destination)
	if irt != "" {
		resp.CreateAttr("InResponseTo", irt)
	}
	resp.CreateElement("saml:Issuer").SetText(issuer)
	status := resp.CreateElement("samlp:Status")
	code := status.CreateElement("samlp:StatusCode")
	if a.tamper == "status-denied" {
		code.CreateAttr("Value", statusResponder)
		code.CreateElement("samlp:StatusCode").CreateAttr("Value", statusFailed)
		return serialize(resp)
	}
	code.CreateAttr("Value", statusSuccess)

	nameID := a.nameID
	switch a.tamper {
	case "empty-nameid":
		nameID = ""
	case "comment-in-nameid":
		nameID += ".evil"
	}
	format := a.format
	if a.tamper == "transient" {
		format = formatTransient
	}
	times := [4]time.Time{issued, notBefore, condsEnd, subjectEnd}
	assertion := a.assertion(issuer, audience, recipient, irt, nameID, format, times)
	if a.tamper == "pi" {
		n := assertion.FindElement("./Subject/NameID")
		n.SetText(nameID)
		n.CreateProcInst("evil", "x")
		n.CreateText(".evil")
	}
	if a.sign == "assertion" || a.sign == "both" {
		if err := a.key.signEl(assertion, a.sha1, a.keyInfo); err != nil {
			return nil, err
		}
	}
	signed := []*etree.Element{assertion}
	if a.tamper == "two-assertions" {
		second := a.assertion(issuer, audience, recipient, irt, EvilNameID, format, times)
		if a.sign == "assertion" || a.sign == "both" {
			if err := a.key.signEl(second, a.sha1, a.keyInfo); err != nil {
				return nil, err
			}
		}
		signed = append(signed, second)
	}
	if a.tamper == "encrypted" {
		enc, err := encrypt(assertion, &a.encKey.PublicKey)
		if err != nil {
			return nil, err
		}
		signed = []*etree.Element{enc}
	}
	for _, el := range signed {
		resp.AddChild(el)
	}
	if a.sign == "response" || a.sign == "both" {
		if err := a.key.signEl(resp, a.sha1, a.keyInfo); err != nil {
			return nil, err
		}
	}

	if n := resp.FindElement("./Assertion/Subject/NameID"); n != nil {
		switch a.tamper {
		case "signature":
			if t := n.Text(); t != "" {
				n.SetText(t[:len(t)-1] + string([]byte{t[len(t)-1] ^ 1}))
			}
		case "comment-in-nameid":
			n.SetText(a.nameID)
			n.CreateComment("")
			n.CreateText(".evil")
		}
	}
	out, err := serialize(resp)
	if err != nil {
		return nil, err
	}
	if a.tamper == "doctype" {
		out = billionLaughs(out)
	}
	return out, nil
}

// assertion builds an unsigned assertion; times are its IssueInstant, the
// Conditions' NotBefore and NotOnOrAfter and the SubjectConfirmationData's
// NotOnOrAfter. It declares its own namespace, so it signs the same alone as
// inside the Response.
func (a answer) assertion(issuer, audience, recipient, irt, nameID, format string, times [4]time.Time) *etree.Element {
	id := "_a" + random()
	as := etree.NewElement("saml:Assertion")
	as.CreateAttr("xmlns:saml", nsAssertion)
	as.CreateAttr("ID", id)
	as.CreateAttr("Version", "2.0")
	as.CreateAttr("IssueInstant", stamp(times[0]))
	as.CreateElement("saml:Issuer").SetText(issuer)
	subject := as.CreateElement("saml:Subject")
	n := subject.CreateElement("saml:NameID")
	n.CreateAttr("Format", format)
	n.SetText(nameID)
	sc := subject.CreateElement("saml:SubjectConfirmation")
	sc.CreateAttr("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
	data := sc.CreateElement("saml:SubjectConfirmationData")
	if irt != "" {
		data.CreateAttr("InResponseTo", irt)
	}
	data.CreateAttr("NotOnOrAfter", stamp(times[3]))
	data.CreateAttr("Recipient", recipient)
	conds := as.CreateElement("saml:Conditions")
	conds.CreateAttr("NotBefore", stamp(times[1]))
	conds.CreateAttr("NotOnOrAfter", stamp(times[2]))
	if a.tamper != "no-audience" {
		conds.CreateElement("saml:AudienceRestriction").CreateElement("saml:Audience").SetText(audience)
	}
	authn := as.CreateElement("saml:AuthnStatement")
	authn.CreateAttr("AuthnInstant", stamp(times[0]))
	authn.CreateAttr("SessionIndex", id)
	authn.CreateElement("saml:AuthnContext").CreateElement("saml:AuthnContextClassRef").
		SetText("urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport")
	if len(a.attrs) > 0 {
		st := as.CreateElement("saml:AttributeStatement")
		names := make([]string, 0, len(a.attrs))
		for k := range a.attrs {
			names = append(names, k)
		}
		slices.Sort(names)
		for _, name := range names {
			at := st.CreateElement("saml:Attribute")
			at.CreateAttr("Name", name)
			at.CreateAttr("NameFormat", "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified")
			for _, v := range a.attrs[name] {
				at.CreateElement("saml:AttributeValue").SetText(v)
			}
		}
	}
	return as
}

// signEl signs el with an enveloped signature over exclusive
// canonicalization, rsa-sha256 (rsa-sha1 for sha1), placed after el's Issuer
// as the schema places it, its KeyInfo shaped as KeyInfo describes.
func (s *signer) signEl(el *etree.Element, sha1 bool, keyInfo string) error {
	ctx, err := dsig.NewSigningContext(s.key, [][]byte{s.cert})
	if err != nil {
		return err
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if sha1 {
		if err := ctx.SetSignatureMethod(dsig.RSASHA1SignatureMethod); err != nil {
			return err
		}
	}
	sig, err := ctx.ConstructSignature(el, true)
	if err != nil {
		return err
	}
	if info := child(sig, nsDSig, "KeyInfo"); info != nil && keyInfo != "certificate" {
		if keyInfo == "none" {
			sig.RemoveChild(info)
		} else {
			for _, c := range info.ChildElements() {
				info.RemoveChild(c)
			}
			info.CreateElement(sig.Space + ":KeyName").SetText("HyperDrop fake identity provider")
		}
	}
	at := len(el.Child)
	if issuer := child(el, nsAssertion, "Issuer"); issuer != nil {
		at = issuer.Index() + 1
	}
	el.InsertChildAt(at, sig)
	return nil
}

// encrypt answers an EncryptedAssertion holding el, encrypted with
// AES-256-GCM under a fresh key that RSA-OAEP (SHA-256, MGF1 with SHA-256)
// wraps for pub.
func encrypt(el *etree.Element, pub *rsa.PublicKey) (*etree.Element, error) {
	var plain bytes.Buffer
	el.WriteTo(&plain, &etree.WriteSettings{})
	key := make([]byte, 32)
	rand.Read(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	sealed := gcm.Seal(slices.Clone(nonce), nonce, plain.Bytes(), nil)
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, key, nil)
	if err != nil {
		return nil, err
	}

	ea := etree.NewElement("saml:EncryptedAssertion")
	ea.CreateAttr("xmlns:saml", nsAssertion)
	data := ea.CreateElement("xenc:EncryptedData")
	data.CreateAttr("xmlns:xenc", nsXEnc)
	data.CreateAttr("Type", nsXEnc+"Element")
	data.CreateElement("xenc:EncryptionMethod").CreateAttr("Algorithm", nsXEnc11+"aes256-gcm")
	info := data.CreateElement("ds:KeyInfo")
	info.CreateAttr("xmlns:ds", nsDSig)
	ek := info.CreateElement("xenc:EncryptedKey")
	method := ek.CreateElement("xenc:EncryptionMethod")
	method.CreateAttr("Algorithm", nsXEnc11+"rsa-oaep")
	method.CreateElement("ds:DigestMethod").CreateAttr("Algorithm", nsXEnc+"sha256")
	mgf := method.CreateElement("xenc11:MGF")
	mgf.CreateAttr("xmlns:xenc11", nsXEnc11)
	mgf.CreateAttr("Algorithm", nsXEnc11+"mgf1sha256")
	ek.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(wrapped))
	data.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(sealed))
	return ea, nil
}

const xmlDeclaration = `version="1.0" encoding="UTF-8"`

// serialize writes root as a document with an XML declaration.
func serialize(root *etree.Element) ([]byte, error) {
	doc := etree.NewDocument()
	doc.CreateProcInst("xml", xmlDeclaration)
	doc.SetRoot(root)
	return doc.WriteToBytes()
}

// billionLaughs puts the billion-laughs DOCTYPE after doc's XML declaration
// and a reference to its last entity at the end of the NameID.
func billionLaughs(doc []byte) []byte {
	var dtd strings.Builder
	dtd.WriteString(`<!DOCTYPE samlp:Response [` + "\n" + `<!ENTITY lol0 "lol">` + "\n")
	for i := 1; i <= 9; i++ {
		fmt.Fprintf(&dtd, `<!ENTITY lol%d "%s">`+"\n", i, strings.Repeat(fmt.Sprintf("&lol%d;", i-1), 10))
	}
	dtd.WriteString("]>\n")
	decl := []byte("?>")
	at := bytes.Index(doc, decl) + len(decl)
	out := append(slices.Clone(doc[:at]), '\n')
	out = append(out, dtd.String()...)
	out = append(out, doc[at:]...)
	return bytes.Replace(out, []byte("</saml:NameID>"), []byte("&lol9;</saml:NameID>"), 1)
}

// Wrap answers good, an answer the fake gave, rewritten into one of the
// published XML signature wrapping shapes: the signed element keeps its bytes
// (moved, or left in place) so a verifier that resolves the signature's
// reference by ID alone still finds a digest that matches, and an evil clone
// naming EvilNameID sits where the shape places it. XSW1 and XSW2 take a
// Response signed alone (Sign("response")), XSW3 to XSW8 an Assertion signed
// alone (Sign("assertion"), the default): under both signatures each shape
// would only break the digest of the signature it does not move, so Wrap
// fails the test for any other answer, naming the mode the shape needs.
//
//   - XSW1: the root is the evil Response (a new ID); a copy of the original
//     Response, unsigned, is the last child of the root's Signature.
//   - XSW2: as XSW1, the copy of the original Response a child of the root
//     just before the Signature (a detached signature).
//   - XSW3: an unsigned evil clone of the Assertion (a new ID) precedes the
//     signed original, both children of the Response.
//   - XSW4: the unsigned evil clone (a new ID) takes the original's place in
//     the Response, and the signed original is its last child.
//   - XSW5: the original Assertion becomes the evil one in place (a new ID,
//     keeping the Signature); an unsigned copy of the original is the
//     Response's last child.
//   - XSW6: as XSW5, the unsigned copy of the original the last child of the
//     evil Assertion's Signature.
//   - XSW7: an Extensions element before the signed original holds an
//     unsigned evil clone with the original's ID.
//   - XSW8: the original Assertion becomes the evil one in place keeping its
//     ID and Signature; an unsigned copy of the original sits in an Object,
//     the last child of that Signature.
func (f *Fake) Wrap(t testing.TB, good url.Values, shape string) url.Values {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(good.Get("SAMLResponse"))
	if err != nil {
		t.Fatalf("samltest: the answer is not base64: %v", err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		t.Fatalf("samltest: the answer is not XML: %v", err)
	}
	root := doc.Root()
	if root == nil || child(root, nsAssertion, "Assertion") == nil {
		t.Fatal("samltest: the answer holds no Assertion")
	}
	assertion := child(root, nsAssertion, "Assertion")
	unsigned := func(el *etree.Element) *etree.Element {
		c := el.Copy()
		if s := child(c, nsDSig, "Signature"); s != nil {
			c.RemoveChild(s)
		}
		return c
	}
	evil := func(el *etree.Element) {
		if n := el.FindElement("./Subject/NameID"); n != nil {
			n.SetText(EvilNameID)
		}
	}
	setID := func(el *etree.Element, id string) {
		el.RemoveAttr("ID")
		el.CreateAttr("ID", id)
	}
	switch shape {
	case "XSW1", "XSW2":
		sig := child(root, nsDSig, "Signature")
		if sig == nil || child(assertion, nsDSig, "Signature") != nil {
			t.Fatalf("samltest: %s wraps a Response signed alone; answer with Sign(\"response\") first", shape)
		}
		orig := unsigned(root)
		if shape == "XSW1" {
			sig.AddChild(orig)
		} else {
			root.InsertChildAt(sig.Index(), orig)
		}
		setID(root, "_evil_response")
		evil(assertion)
	case "XSW3", "XSW4", "XSW5", "XSW6", "XSW7", "XSW8":
		sig := child(assertion, nsDSig, "Signature")
		if sig == nil || child(root, nsDSig, "Signature") != nil {
			t.Fatalf("samltest: %s wraps an Assertion signed alone; answer with Sign(\"assertion\") first", shape)
		}
		switch shape {
		case "XSW3":
			clone := unsigned(assertion)
			setID(clone, "_evil_assertion")
			evil(clone)
			root.InsertChildAt(assertion.Index(), clone)
		case "XSW4":
			clone := unsigned(assertion)
			setID(clone, "_evil_assertion")
			evil(clone)
			at := assertion.Index()
			root.RemoveChild(assertion)
			clone.AddChild(assertion)
			root.InsertChildAt(at, clone)
		case "XSW5":
			root.AddChild(unsigned(assertion))
			setID(assertion, "_evil_assertion")
			evil(assertion)
		case "XSW6":
			sig.AddChild(unsigned(assertion))
			setID(assertion, "_evil_assertion")
			evil(assertion)
		case "XSW7":
			clone := unsigned(assertion)
			evil(clone)
			ext := etree.NewElement(root.Space + ":Extensions")
			ext.AddChild(clone)
			root.InsertChildAt(assertion.Index(), ext)
		case "XSW8":
			obj := etree.NewElement(sig.Space + ":Object")
			obj.AddChild(unsigned(assertion))
			sig.AddChild(obj)
			evil(assertion)
		}
	default:
		t.Fatalf("samltest: no wrapping shape %s", shape)
	}
	out, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(out)}, "RelayState": {good.Get("RelayState")}}
}
