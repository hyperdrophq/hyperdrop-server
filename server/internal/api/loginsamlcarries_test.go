package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hyperdrop/server/internal/login/saml"
	"hyperdrop/server/internal/metadb"
)

// The SAML details' smaller rules: the read's time, the paste text's
// addresses, the SCIM match a save keeps, and the sentences the web client
// reads.

// A read of the metadata address is stamped with the registry's clock, on
// a save and on a paste.
func TestSAMLReadTimeIsTheRegistrysClock(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	at := time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)
	s.f.hd.logins.now = func() time.Time { return at }
	id := s.createKind(t, "saml")
	if rec := s.credentials(t, id, jsonBody(t, s.byAddress(nil), true)); rec.Code != http.StatusOK {
		t.Fatalf("details = %d %s", rec.Code, rec.Body)
	}
	if pc, err := s.f.db.PendingCredentials(id); err != nil || pc.Settings.SAML.FetchedAt != at.Unix() {
		t.Fatalf("the save's read at %d, want %d (%v)", pc.Settings.SAML.FetchedAt, at.Unix(), err)
	}
	at = at.Add(time.Hour)
	raw := s.mintSetupLink(t, id)
	if rec := pasteBody(t, s.f, raw, jsonBody(t, s.byAddress(nil), false)); rec.Code != http.StatusOK {
		t.Fatalf("the paste = %d %s", rec.Code, rec.Body)
	}
	if pc, err := s.f.db.PendingCredentials(id); err != nil || !pc.Pasted || pc.Settings.SAML.FetchedAt != at.Unix() {
		t.Fatalf("the paste's read at %d, want %d (%v)", pc.Settings.SAML.FetchedAt, at.Unix(), err)
	}
}

// A redirect address the SAML addresses cannot be derived from refuses the
// paste link as a server with no domain is refused, minting nothing.
func TestASAMLPasteLinkNeedsItsAddresses(t *testing.T) {
	t.Parallel()
	if _, err := samlSetupRequest(metadb.LoginProvider{Label: "Acme"}, "share.example.com",
		"https://share.example.com/elsewhere", "https://share.example.com/login/x/start", "https://p"); err == nil {
		t.Fatal("a text was composed without the login's addresses")
	}
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	s.f.hd.dep.LoginRedirectBase = "https://" + webAppHost + "/?at=1"
	rec := s.admin(t, "POST", providerPath(id, "/setup-link"), withStepUpIn(t, "{}"))
	wantRefusal(t, "a paste link with no SAML addresses", rec, http.StatusConflict, "provider-not-ready")
	if !strings.Contains(rec.Body.String(), `"reason":"domain"`) || strings.Contains(rec.Body.String(), "login-setup/") {
		t.Fatalf("the refusal = %s", rec.Body)
	}
}

func TestTheSAMLAppStepsSayWhatNeverChanges(t *testing.T) {
	t.Parallel()
	text, err := samlSetupRequest(metadb.LoginProvider{Label: "Acme"}, "share.example.com",
		"https://share.example.com/login/x/callback", "https://share.example.com/login/x/start", "https://p")
	if err != nil {
		t.Fatal(err)
	}
	want := "Set its NameID to a value that never changes for a person (Entra: user.objectid; Okta: the Okta username; " +
		"Google: the primary email), and assign it to the people who sign in."
	if !strings.Contains(text, want) || strings.Contains(text, "Persistent") {
		t.Fatalf("the text %q does not say %q", text, want)
	}
}

// The SCIM token is not minted while waiting details would change how
// people are matched.
func TestTheSCIMTokenWaitsForAMatchChange(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	s.adoptSAML(t, id)
	s.pendingSAML(t, id, map[string]any{"scimMatch": "userName"})
	rec := s.admin(t, "POST", providerPath(id, "/scim-token"), withStepUpIn(t, "{}"))
	wantRefusal(t, "a mint while the waiting details change the match", rec, http.StatusConflict, "conflict")
	if !strings.Contains(rec.Body.String(), samlMatchWaiting) {
		t.Fatalf("the refusal = %s", rec.Body)
	}
	if p := s.stored(t, id); p.SCIMTokenAt != nil {
		t.Fatal("a token was minted")
	}
	s.pendingSAML(t, id, map[string]any{"scimMatch": "externalId"})
	if rec := s.admin(t, "POST", providerPath(id, "/scim-token"), withStepUpIn(t, "{}")); rec.Code != http.StatusOK {
		t.Fatalf("a mint with the same match waiting = %d %s", rec.Code, rec.Body)
	}
}

// duringFetch is a login client's transport that runs during before each
// request it sends, for a write that overlaps a metadata read.
type duringFetch struct {
	rt     http.RoundTripper
	during func()
}

func (d duringFetch) RoundTrip(r *http.Request) (*http.Response, error) {
	d.during()
	return d.rt.RoundTrip(r)
}

func (d duringFetch) Unwrap() http.RoundTripper { return d.rt }

// A save and a mint that overlap cannot leave a SCIM token beside waiting
// details that change the match, in either order, so no test sign-in flips
// the match under a token: the writes refuse inside their transactions.
func TestAnOverlappingMintKeepsTheMatch(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	s.adoptSAML(t, id) // matched by the externalId

	// The save reads no token, then a mint lands while it reads the metadata.
	var minted atomic.Bool
	hc := *s.f.hd.logins.outbound
	rt := hc.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	hc.Transport = duringFetch{rt: rt, during: func() {
		if minted.CompareAndSwap(false, true) {
			if err := s.f.db.SetSCIMToken(id, "hash-during", time.Now()); err != nil {
				t.Error(err)
			}
		}
	}}
	s.f.hd.logins.outbound = &hc
	rec := s.credentials(t, id, jsonBody(t, s.byAddress(map[string]any{"scimMatch": "userName"}), true))
	if !minted.Load() {
		t.Fatal("the save read no metadata")
	}
	wantRefusal(t, "a save overlapped by a mint", rec, http.StatusConflict, "conflict")
	if !strings.Contains(rec.Body.String(), samlMatchFixed) {
		t.Fatalf("the refusal = %s", rec.Body)
	}
	if p := s.stored(t, id); p.HasPending || p.SCIMTokenAt == nil || metadb.SCIMMatchOf(p.Settings) != metadb.SCIMMatchExternalID {
		t.Fatalf("after the overlap: pending %v, token %v, match %q", p.HasPending, p.SCIMTokenAt != nil, metadb.SCIMMatchOf(p.Settings))
	}

	// The other order: the save stores its details, then a mint that read
	// nothing waiting before the save is refused by its own write.
	if err := s.f.db.RevokeSCIMToken(id, time.Now()); err != nil {
		t.Fatal(err)
	}
	s.pendingSAML(t, id, map[string]any{"scimMatch": "userName"})
	if err := s.f.db.SetSCIMToken(id, "hash-after", time.Now()); !errors.Is(err, metadb.ErrSCIMMatchWaiting) {
		t.Fatalf("a mint after the save = %v, want ErrSCIMMatchWaiting", err)
	}
	if rf := refusalOf(metadb.ErrSCIMMatchWaiting); rf.status != http.StatusConflict || rf.code != "conflict" || rf.msg != samlMatchWaiting {
		t.Fatalf("the mint's refusal = %d %s %q", rf.status, rf.code, rf.msg)
	}
	// The test sign-in adopts the new match with no token set.
	landsOn(t, s.samlTest(t, id), "/app/admin/teams/logins?tested="+id)
	if p := s.stored(t, id); p.SCIMTokenAt != nil || metadb.SCIMMatchOf(p.Settings) != metadb.SCIMMatchUserName {
		t.Fatalf("after the test: token %v, match %q", p.SCIMTokenAt != nil, metadb.SCIMMatchOf(p.Settings))
	}
}

// samlMatches answers the scimMatch the login id's record answers for its
// live details and its waiting ones ("" for details that are not there).
func (s samlFixture) samlMatches(t *testing.T, id string) (live, pending string) {
	t.Helper()
	rec := s.admin(t, "GET", providerPath(id, ""), "")
	var out struct {
		SAML *struct {
			SCIMMatch *string `json:"scimMatch"`
		} `json:"saml"`
		Pending *struct {
			SAML *struct {
				SCIMMatch *string `json:"scimMatch"`
			} `json:"saml"`
		} `json:"pending"`
	}
	unmarshal(t, rec, &out)
	if out.SAML != nil {
		if out.SAML.SCIMMatch == nil {
			t.Fatalf("the live details answer no scimMatch: %s", rec.Body)
		}
		live = *out.SAML.SCIMMatch
	}
	if out.Pending != nil && out.Pending.SAML != nil {
		if out.Pending.SAML.SCIMMatch == nil {
			t.Fatalf("the waiting details answer no scimMatch: %s", rec.Body)
		}
		pending = *out.Pending.SAML.SCIMMatch
	}
	return live, pending
}

// An absent scimMatch keeps the login's stored match: the waiting details'
// when some wait, else the live ones', else externalId.
func TestAnAbsentMatchKeepsTheStoredOne(t *testing.T) {
	t.Parallel()
	t.Run("a new login", func(t *testing.T) {
		t.Parallel()
		s := newSAMLFixture(t)
		id := s.createKind(t, "saml")
		s.pendingSAML(t, id, nil)
		if live, pending := s.samlMatches(t, id); live != "" || pending != metadb.SCIMMatchExternalID {
			t.Fatalf("matches = %q, %q", live, pending)
		}
	})
	t.Run("waiting details", func(t *testing.T) {
		t.Parallel()
		s := newSAMLFixture(t)
		id := s.createKind(t, "saml")
		s.adoptSAML(t, id)
		s.pendingSAML(t, id, map[string]any{"scimMatch": "userName"})
		s.pendingSAML(t, id, map[string]any{"label": "Again"})
		if live, pending := s.samlMatches(t, id); live != metadb.SCIMMatchExternalID || pending != metadb.SCIMMatchUserName {
			t.Fatalf("matches = %q, %q; want the waiting userName kept", live, pending)
		}
	})
	for _, token := range []bool{false, true} {
		name := "matched by userName"
		if token {
			name += " with a SCIM token"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSAMLFixture(t)
			id := s.createKind(t, "saml")
			s.pendingSAML(t, id, map[string]any{"scimMatch": "userName"})
			pc, err := s.f.db.PendingCredentials(id)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.f.db.AdoptPendingCredentials(id, metadb.Adoption{Proven: pc, RedirectURL: mustRedirect(t, s.f, id)}, time.Now()); err != nil {
				t.Fatal(err)
			}
			if token {
				if rec := s.admin(t, "POST", providerPath(id, "/scim-token"), withStepUpIn(t, "{}")); rec.Code != http.StatusOK {
					t.Fatalf("mint = %d %s", rec.Code, rec.Body)
				}
			}
			raw := s.mintSetupLink(t, id)
			if rec := pasteBody(t, s.f, raw, jsonBody(t, s.byDocument(nil), false)); rec.Code != http.StatusOK {
				t.Fatalf("a paste with no scimMatch = %d %s", rec.Code, rec.Body)
			}
			if live, pending := s.samlMatches(t, id); live != metadb.SCIMMatchUserName || pending != metadb.SCIMMatchUserName {
				t.Fatalf("after the paste: matches = %q, %q", live, pending)
			}
			if rec := s.credentials(t, id, jsonBody(t, s.byDocument(map[string]any{"label": "Saved"}), true)); rec.Code != http.StatusOK {
				t.Fatalf("a save with no scimMatch = %d %s", rec.Code, rec.Body)
			}
			if pc, err := s.f.db.PendingCredentials(id); err != nil || pc.Settings.SCIMMatch != metadb.SCIMMatchUserName || pc.Label != "Saved" {
				t.Fatalf("after the save: pending match %q label %q (%v)", pc.Settings.SCIMMatch, pc.Label, err)
			}
		})
	}
}

// The web client tells a metadata refusal from the other refusals of a SAML
// save and of a paste by the server's sentence (platforms/web/src/views/
// admin/companylogin/refusals.ts, LoginSetup.vue): every 400 invalid sentence
// about the metadata says "metadata" or "this provider", no other one says
// either, and the refusal of a match change under a SCIM token is
// samlMatchFixed word for word. The paste route answers each refusal the
// save does, a parser's sentence without what it quotes of the document and
// an address that answered no document in one fixed sentence.
func TestTheSAMLSentencesTheWebReads(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	s.f.hd.dep.AllowPrivate = false
	id := s.createKind(t, "saml")
	raw := s.mintSetupLink(t, id)
	at := time.Now()
	s.f.hd.pasteReads.now = func() time.Time {
		at = at.Add(pasteReadSpacing + time.Second)
		return at
	}
	good := string(s.idp.Metadata())
	entity := `entityID="` + s.idp.EntityID() + `"`
	sso := `Location="` + strings.TrimSuffix(s.idp.EntityID(), "/metadata") + `/sso"`
	certTag := "<ds:X509Certificate>"
	keyStart := strings.Index(good, "    <md:KeyDescriptor")
	keyEnd := strings.Index(good, "</md:KeyDescriptor>") + len("</md:KeyDescriptor>\n")
	key := good[keyStart:keyEnd]
	doc := func(d string) map[string]any { return map[string]any{"metadataXml": d} }
	long := strings.Repeat("a", saml.AttributeNameMax+1)
	sp := string(saml.SPMetadata("https://sp.example/metadata", "https://sp.example/acs"))
	sp = sp[strings.LastIndex(sp[:strings.Index(sp, "EntityDescriptor")], "<"):]
	md := `xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"`
	var five string
	for i := range 5 {
		five += withCertificate(key, base64.StdEncoding.EncodeToString(fmt.Appendf(nil, "certificate %d", i)))
	}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyed := func(pub any) map[string]any { return doc(withCertificate(good, certFor(t, pub, signer))) }
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// A certificate for an X25519 key: the Ed25519 one with its key's
	// algorithm renamed (1.3.101.112 to 1.3.101.110), both keys 32 bytes.
	der, err := base64.StdEncoding.DecodeString(certFor(t, ed, signer))
	if err != nil {
		t.Fatal(err)
	}
	x25519 := map[string]any{"metadataXml": withCertificate(good, base64.StdEncoding.EncodeToString(
		bytes.Replace(der, []byte{0x06, 0x03, 0x2b, 0x65, 0x70}, []byte{0x06, 0x03, 0x2b, 0x65, 0x6e}, 1)))}
	n := 0
	for _, c := range []struct {
		fields   map[string]any
		metadata bool
		// parser is a refusal the metadata parser words (metadataRefusal).
		parser bool
		// serve is what the fake's metadata address answers, when set.
		serve []byte
		// noDocument: the metadata address answers something other than
		// a document, which the paste route words as samlNoDocument.
		noDocument bool
	}{
		{map[string]any{"label": nil}, false, false, nil, false},
		{map[string]any{"label": strings.Repeat("a", 61)}, false, false, nil, false},
		{map[string]any{"emailAttribute": long}, false, false, nil, false},
		{map[string]any{"nameAttribute": "a\nb"}, false, false, nil, false},
		{map[string]any{"requiredValue": "staff"}, false, false, nil, false},
		{map[string]any{"requiredClaim": "groups"}, false, false, nil, false},
		{map[string]any{"requiredClaim": "groups", "requiredValue": "a\nb"}, false, false, nil, false},
		{map[string]any{"scimMatch": "email"}, false, false, nil, false},
		{map[string]any{"clientId": "c"}, false, false, nil, false},
		{map[string]any{"clientSecret": "s"}, false, false, nil, false},
		{map[string]any{"rosterToken": "xoxb-1"}, false, false, nil, false},
		{map[string]any{"tenants": []string{}}, false, false, nil, false},
		{map[string]any{"issuer": "https://idp.acme.example"}, false, false, nil, false},
		{map[string]any{"tenantId": "t"}, false, false, nil, false},
		{map[string]any{"domains": []string{"acme.com"}}, false, false, nil, false},
		{map[string]any{"confirmPending": true}, false, false, nil, false},

		{map[string]any{"metadataXml": nil}, true, false, nil, false},
		{map[string]any{"metadataUrl": "https://idp.acme.example/metadata"}, true, false, nil, false},
		{map[string]any{"metadataXml": nil, "metadataUrl": "http://idp.acme.example/metadata"}, true, false, nil, false},
		{map[string]any{"metadataXml": nil, "metadataUrl": "https://u:p@idp.acme.example/metadata"}, true, false, nil, false},
		{map[string]any{"metadataXml": nil, "metadataUrl": "https://idp.acme.example/" + strings.Repeat("m", 2048)}, true, false, nil, false},
		{map[string]any{"metadataXml": strings.Repeat(" ", saml.MetadataMaxBody+1)}, true, false, nil, false},
		{map[string]any{"metadataXml": nil, "metadataUrl": strings.TrimSuffix(s.idp.EntityID(), "/metadata") + "/nothing"}, true, true, nil, true},
		{doc("   "), true, true, nil, false},
		{doc("not xml"), true, true, nil, false},
		{doc("<a/><b/>"), true, true, nil, false},
		{doc(`<!DOCTYPE x><x/>`), true, true, nil, false},
		{doc(`<EntityDescriptor entityID="x"/>`), true, true, nil, false},
		{doc(`<md:Other xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"/>`), true, true, nil, false},
		{doc(good[:len(good)/2]), true, true, nil, false},
		{doc(strings.Replace(good, entity, entity+` md:entityID="y"`, 1)), true, true, nil, false},
		{doc(strings.Replace(good, entity, `entityID=""`, 1)), true, true, nil, false},
		{doc(strings.Replace(good, entity, `entityID="`+strings.Repeat("e", saml.EntityIDMax+1)+`"`, 1)), true, true, nil, false},
		{doc(strings.Replace(good, "urn:oasis:names:tc:SAML:2.0:protocol", "urn:example:other", 1)), true, true, nil, false},
		{doc(strings.Replace(good, `WantAuthnRequestsSigned="false"`, `WantAuthnRequestsSigned="true"`, 1)), true, false, nil, false},
		{doc(strings.Replace(good, sso, `Location="javascript:alert(1)"`, 1)), true, false, nil, false},
		{doc(strings.Replace(good, "HTTP-Redirect", "HTTP-Artifact", 1)), true, true, nil, false},
		{doc(strings.Replace(good, certTag, certTag+"!!", 1)), true, true, nil, false},
		{doc(strings.Replace(good, key, "", 1)), true, true, nil, false},
		{doc(strings.Replace(good, certTag, certTag+"AAAA", 1)), true, true, nil, false},
		{doc(string(saml.SPMetadata("https://sp.example/metadata", "https://sp.example/acs"))), true, false, nil, false},
		{doc(`<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">` + good[strings.Index(good, "<md:EntityDescriptor"):] +
			good[strings.Index(good, "<md:EntityDescriptor"):] + `</md:EntitiesDescriptor>`), true, true, nil, false},
		{doc(`<?xml version="1.0"?><!-- nothing else -->`), true, true, nil, false},
		{doc(`<md:EntitiesDescriptor ` + md + `/>`), true, true, nil, false},
		{doc(`<md:EntitiesDescriptor ` + md + `>` + sp + `</md:EntitiesDescriptor>`), true, false, nil, false},
		{doc(`<md:EntityDescriptor ` + md + ` entityID="https://idp.acme.example"/>`), true, true, nil, false},
		{doc(strings.Replace(good, entity, `entityID="https://idp.acme.example/a&#9;b"`, 1)), true, true, nil, false},
		{doc(strings.Replace(good, key, five, 1)), true, true, nil, false},
		{doc(withCertificate(good, base64.StdEncoding.EncodeToString(make([]byte, saml.CertificateMax+1)))), true, true, nil, false},
		{keyed(&small.PublicKey), true, true, nil, false},
		{keyed(&p224.PublicKey), true, true, nil, false},
		{keyed(ed), true, true, nil, false},
		{x25519, true, true, nil, false},
		{map[string]any{"metadataXml": nil, "metadataUrl": s.idp.MetadataURL()}, true, true, make([]byte, saml.MetadataMaxBody+1), false},
	} {
		what := jsonBody(t, c.fields, false)
		if len(what) > 120 {
			what = what[:120]
		}
		s.idp.ServeMetadata(c.serve)
		sentence := func(route string, rec *httptest.ResponseRecorder) string {
			t.Helper()
			wantRefusal(t, route+" "+what, rec, http.StatusBadRequest, "invalid")
			var body struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			lower := strings.ToLower(body.Error)
			says := strings.Contains(lower, "metadata") || strings.Contains(lower, "this provider")
			if says != c.metadata {
				t.Errorf("%s %s: the sentence %q says metadata or this provider: %v, want %v", route, what, body.Error, says, c.metadata)
			}
			return body.Error
		}
		saved := sentence("the save", s.credentials(t, id, plainJSON(t, s.byDocument(c.fields), false)))
		if c.parser && !strings.HasPrefix(saved, "HyperDrop cannot sign in with this metadata: ") {
			t.Errorf("the save %s: the sentence %q is not the parser's", what, saved)
		}
		if _, ok := c.fields["confirmPending"]; ok {
			continue // a field the paste's body does not carry
		}
		if _, ok := c.fields["tenants"]; ok {
			continue
		}
		pasted := sentence("the paste", pasteBody(t, s.f, raw, plainJSON(t, s.byDocument(c.fields), false),
			from(fmt.Sprintf("198.51.100.%d:4000", 100+n))))
		n++
		switch {
		case c.noDocument:
			if pasted != samlNoDocument || !strings.Contains(saved, "404") {
				t.Errorf("an address answering 404: the paste said %q, the save %q", pasted, saved)
			}
		case c.parser:
			if pasted != saved && !unquotedSentences[pasted] {
				t.Errorf("the paste %s: the sentence %q, want the save's %q or one quoting nothing", what, pasted, saved)
			}
		}
	}
	if p := s.stored(t, id); p.HasPending {
		t.Fatal("a refused paste stored details")
	}

	if rec := s.admin(t, "POST", providerPath(id, "/scim-token"), withStepUpIn(t, "{}")); rec.Code != http.StatusOK {
		t.Fatalf("mint = %d %s", rec.Code, rec.Body)
	}
	rec := s.credentials(t, id, jsonBody(t, s.byDocument(map[string]any{"scimMatch": "userName"}), true))
	wantRefusal(t, "a match change under a token", rec, http.StatusConflict, "conflict")
	var body struct {
		Error string `json:"error"`
	}
	unmarshal(t, rec, &body)
	if body.Error != "Revoke the SCIM token before changing how people are matched." {
		t.Fatalf("the refusal = %q", body.Error)
	}
}

// unquotedSentences are the parser's sentences a paste answers in place of
// one quoting the document (saml.Unquoted).
var unquotedSentences = map[string]bool{
	"HyperDrop cannot sign in with this metadata: the document is not well-formed XML.":               true,
	"HyperDrop cannot sign in with this metadata: the root element is not an EntityDescriptor.":       true,
	"HyperDrop cannot sign in with this metadata: a signing certificate is not an X.509 certificate.": true,
}

// A paste is told less than the administrator's save: the parser's sentence
// without the document's text in it, and one sentence for a metadata
// address that answers anything but a document.
func TestAPasteQuotesNothing(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	raw := s.mintSetupLink(t, id)
	at := time.Now()
	s.f.hd.pasteReads.now = func() time.Time {
		at = at.Add(pasteReadSpacing + time.Second)
		return at
	}
	const marker = "QUOTED-MARKER-7d2e"
	for _, c := range []struct {
		fields map[string]any
		want   string
	}{
		{map[string]any{"metadataXml": "<" + marker + "/>"},
			"HyperDrop cannot sign in with this metadata: the root element is not an EntityDescriptor."},
		{map[string]any{"metadataXml": "<x><" + marker + "></x>"},
			"HyperDrop cannot sign in with this metadata: the document is not well-formed XML."},
		{map[string]any{"metadataXml": nil, "metadataUrl": strings.TrimSuffix(s.idp.EntityID(), "/metadata") + "/" + marker},
			samlNoDocument},
	} {
		saved := s.credentials(t, id, plainJSON(t, s.byDocument(c.fields), false))
		if saved.Code != http.StatusBadRequest || !strings.Contains(saved.Body.String(), "HyperDrop cannot sign in with this metadata: ") {
			t.Fatalf("the save = %d %s, want the parser's sentence", saved.Code, saved.Body)
		}
		rec := pasteBody(t, s.f, raw, plainJSON(t, s.byDocument(c.fields), false))
		wantRefusal(t, c.want, rec, http.StatusBadRequest, "invalid")
		var body struct {
			Error string `json:"error"`
		}
		unmarshal(t, rec, &body)
		if body.Error != c.want || strings.Contains(rec.Body.String(), marker) || strings.Contains(rec.Body.String(), "404") {
			t.Fatalf("the paste's refusal = %s, want %q", rec.Body, c.want)
		}
	}
}

// certFor is a certificate, base64 DER, for the key pub, signed by signer.
func certFor(t *testing.T, pub any, signer *ecdsa.PrivateKey) string {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// A paste names no SCIM match, with a token or without one: a body naming
// one is refused, stores nothing and leaves the link to the next paste;
// the administrator's save keeps taking one.
func TestAPasteTakesNoMatch(t *testing.T) {
	t.Parallel()
	for _, token := range []bool{false, true} {
		name := "no token"
		if token {
			name = "a SCIM token"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSAMLFixture(t)
			id := s.createKind(t, "saml")
			s.adoptSAML(t, id)
			if token {
				if err := s.f.db.SetSCIMToken(id, "hash-x", time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			raw := s.mintSetupLink(t, id)
			for _, match := range []string{"userName", "externalId", ""} {
				rec := pasteBody(t, s.f, raw, jsonBody(t, s.byDocument(map[string]any{"scimMatch": match}), false))
				wantRefusal(t, "a paste naming scimMatch "+match, rec, http.StatusBadRequest, "invalid")
				var body struct {
					Error string `json:"error"`
				}
				unmarshal(t, rec, &body)
				if lower := strings.ToLower(body.Error); body.Error != samlPasteNoMatch ||
					strings.Contains(lower, "metadata") || strings.Contains(lower, "this provider") {
					t.Fatalf("the refusal = %q", body.Error)
				}
			}
			if p := s.stored(t, id); p.HasPending {
				t.Fatal("a paste naming a match stored details")
			}
			if rec := pasteBody(t, s.f, raw, jsonBody(t, s.byDocument(nil), false)); rec.Code != http.StatusOK {
				t.Fatalf("a paste naming none = %d %s", rec.Code, rec.Body)
			}
			if pc, err := s.f.db.PendingCredentials(id); err != nil || pc.Settings.SCIMMatch != "" || !pc.Pasted {
				t.Fatalf("the pasted details: match %q, pasted %v, %v", pc.Settings.SCIMMatch, pc.Pasted, err)
			}
		})
	}
}

// A pending slot that holds nothing, or one that cannot be opened, is no
// waiting details: a save keeps the live match and a mint is not held back,
// as metadb.SetSCIMToken judges the same slot.
func TestAnEmptyOrUnreadableSlotHoldsNoMatch(t *testing.T) {
	t.Parallel()
	for _, slot := range []string{"empty", "unreadable"} {
		t.Run(slot, func(t *testing.T) {
			t.Parallel()
			s := newSAMLFixture(t)
			id := s.createKind(t, "saml")
			s.pendingSAML(t, id, map[string]any{"scimMatch": "userName"})
			pc, err := s.f.db.PendingCredentials(id)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.f.db.AdoptPendingCredentials(id, metadb.Adoption{Proven: pc, RedirectURL: mustRedirect(t, s.f, id)}, time.Now()); err != nil {
				t.Fatal(err)
			}
			s.pendingSAML(t, id, map[string]any{"scimMatch": "externalId"})
			p := s.stored(t, id) // read while the details wait
			if !p.HasPending || p.Settings.SCIMMatch != metadb.SCIMMatchUserName {
				t.Fatalf("the login = %+v", p)
			}
			raw, err := sql.Open("sqlite", "file:"+filepath.Join(s.f.dir, metadb.FileName))
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			value := any(nil)
			if slot == "unreadable" {
				value = []byte("not a sealed slot")
			}
			if _, err := raw.Exec(`UPDATE login_providers SET pending_credentials_sealed = ? WHERE id = ?`, value, id); err != nil {
				t.Fatal(err)
			}
			if match, err := s.f.hd.storedMatch(p); err != nil || match != metadb.SCIMMatchUserName {
				t.Fatalf("storedMatch = %q, %v; want the live userName", match, err)
			}
			if err := s.f.hd.matchWaiting(p); err != nil {
				t.Fatalf("matchWaiting = %v, want none waiting", err)
			}
		})
	}
}
