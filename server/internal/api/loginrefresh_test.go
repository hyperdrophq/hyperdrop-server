package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// The daily metadata refresh: a SAML login read from a metadata address reads
// it again and follows what it names.

// readSAML is a SAML login whose details, labelled Acme SSO with extra, were
// read from the fake's metadata address and adopted straight in the store
// with the server's redirect address.
func (s samlFixture) readSAML(t *testing.T, extra map[string]any) string {
	t.Helper()
	id := s.createKind(t, "saml")
	if rec := s.credentials(t, id, jsonBody(t, s.byAddress(extra), true)); rec.Code != http.StatusOK {
		t.Fatalf("details = %d %s", rec.Code, rec.Body)
	}
	redirect, err := s.f.hd.redirectURL(id)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := s.f.db.PendingCredentials(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.AdoptPendingCredentials(id, metadb.Adoption{Proven: pc, RedirectURL: redirect}, time.Now()); err != nil {
		t.Fatal(err)
	}
	return id
}

// refreshableSAML is readSAML, on, with u-1 bound to alice.
func (s samlFixture) refreshableSAML(t *testing.T, extra map[string]any) string {
	t.Helper()
	id := s.readSAML(t, extra)
	if _, err := s.f.db.SetProviderEnabled(id, true, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: "u-1", Username: "alice"}, false, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	return id
}

// fetchedAt is when the login id's metadata was last read well.
func (s samlFixture) fetchedAt(t *testing.T, id string) time.Time {
	t.Helper()
	p := s.stored(t, id)
	if p.Settings.SAML == nil || p.Settings.SAML.FetchedAt == 0 {
		t.Fatalf("the login holds no read of its metadata: %+v", p.Settings.SAML)
	}
	return time.Unix(p.Settings.SAML.FetchedAt, 0)
}

// refreshAt runs one refresh pass at now and answers how many logins it
// changed.
func (s samlFixture) refreshAt(now time.Time) int {
	return s.f.hd.refreshDue(context.Background(), now)
}

// memberSignsIn fails unless alice signs in through the login id.
func (s samlFixture) memberSignsIn(t *testing.T, what, id string) {
	t.Helper()
	landsSignedIn(t, what, samlSignInRec(t, s.f, s.idp, id, false))
}

// storedCertificates are the login id's live certificates, base64 DER.
func (s samlFixture) storedCertificates(t *testing.T, id string) []string {
	t.Helper()
	return s.stored(t, id).Settings.SAML.Certificates
}

// fingerprints are the SHA-256 fingerprints, hex, of certs (base64 DER).
func fingerprints(t *testing.T, certs []string) []string {
	t.Helper()
	var out []string
	for _, c := range certs {
		der, err := base64.StdEncoding.DecodeString(c)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(der)
		out = append(out, hex.EncodeToString(sum[:]))
	}
	return out
}

// samlRecord is the saml details GET /api/login-providers/{id} answers.
type samlRecord struct {
	FailingSince *time.Time `json:"failingSince"`
	Failure      string     `json:"failure"`
	FetchedAt    *time.Time `json:"fetchedAt"`
	SCIMMatch    string     `json:"scimMatch"`
}

// samlOn answers the live saml details of the login id as the admin's GET
// reads them.
func (s samlFixture) samlOn(t *testing.T, id string) samlRecord {
	t.Helper()
	rec := s.admin(t, "GET", providerPath(id, ""), "")
	var out struct {
		Provider struct {
			SAML *samlRecord `json:"saml"`
		} `json:"provider"`
		SAML *samlRecord `json:"saml"`
	}
	unmarshal(t, rec, &out)
	switch {
	case out.SAML != nil:
		return *out.SAML
	case out.Provider.SAML != nil:
		return *out.Provider.SAML
	}
	t.Fatalf("GET answers no saml details: %s", rec.Body)
	return samlRecord{}
}

// metadataEntries are the login-setting entries of field metadata among got.
func metadataEntries(got []auditlog.Entry) []auditlog.Entry {
	var out []auditlog.Entry
	for _, e := range got {
		if d, ok := e.Detail.(auditlog.FieldChanged); ok && e.Action == auditlog.ActLoginSetting && d.Field == "metadata" {
			out = append(out, e)
		}
	}
	return out
}

func TestARolloverIsFollowed(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	a := s.auditOnFor(t)
	id := s.refreshableSAML(t, nil)
	s.memberSignsIn(t, "before the rollover", id)
	sso := s.stored(t, id).Settings.SAML.SSOURL
	old := s.storedCertificates(t, id)
	base := s.fetchedAt(t, id)

	s.idp.RotateKeys(true)
	if n := s.refreshAt(base.Add(24*time.Hour + time.Second)); n != 1 {
		t.Fatalf("the first pass changed %d logins, want 1", n)
	}
	both := s.storedCertificates(t, id)
	if want := s.idpCertificates(t); len(both) != 2 || !slices.Equal(both, want) {
		t.Fatalf("after the rollover began: %d certificates, want the metadata's two", len(both))
	}
	s.memberSignsIn(t, "signed by the new key", id)
	got := metadataEntries(a.waitFor(t, auditlog.ActLoginSetting))
	if len(got) != 1 {
		t.Fatalf("%d metadata entries after the first pass, want 1", len(got))
	}

	// A pass that changes nothing writes no entry.
	if n := s.refreshAt(base.Add(48*time.Hour + 2*time.Second)); n != 0 {
		t.Fatalf("a pass reading the same metadata changed %d logins", n)
	}

	s.idp.RotateKeys(false)
	if n := s.refreshAt(base.Add(72*time.Hour + 3*time.Second)); n != 1 {
		t.Fatalf("the last pass changed %d logins, want 1", n)
	}
	// RotateKeys(false) signs with a key of its own again and lists it alone.
	only := s.storedCertificates(t, id)
	if want := s.idpCertificates(t); len(only) != 1 || !slices.Equal(only, want) || slices.Contains(both, only[0]) {
		t.Fatalf("after the rollover ended: %d certificates, want the newest one alone", len(only))
	}
	s.memberSignsIn(t, "after the old key went", id)

	a.waitForCount(t, auditlog.ActLoginSetting, 2)
	got = metadataEntries(a.entries(t))
	if len(got) != 2 {
		t.Fatalf("%d metadata entries, want 2: %+v", len(got), got)
	}
	steps := [][2][]string{{old, both}, {both, only}}
	for i, e := range got {
		d := e.Detail.(auditlog.FieldChanged)
		if e.ActorKind != auditlog.KindSystem || e.Target != "Acme SSO" || e.Result != "ok" || e.Address != "" {
			t.Errorf("entry %d = %+v", i, e)
		}
		wantOld := strings.Join(fingerprints(t, steps[i][0]), ",") + " " + sso
		wantNew := strings.Join(fingerprints(t, steps[i][1]), ",") + " " + sso
		if d.Old != wantOld || d.New != wantNew {
			t.Errorf("entry %d: old %q new %q, want %q and %q", i, d.Old, d.New, wantOld, wantNew)
		}
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range slices.Concat(old, both) {
			if bytes.Contains(raw, []byte(c[:40])) {
				t.Fatalf("entry %d carries certificate bytes: %s", i, raw)
			}
		}
	}
}

func TestARefreshKeepsTheMatchAndTheAttribute(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.refreshableSAML(t, map[string]any{"requiredClaim": "groups", "requiredValue": "staff",
		"scimMatch": "userName", "emailAttribute": "mail"})
	before := s.stored(t, id)
	s.idp.RotateKeys(true)
	if n := s.refreshAt(s.fetchedAt(t, id).Add(24*time.Hour + time.Second)); n != 1 {
		t.Fatalf("the pass changed %d logins, want 1", n)
	}
	after := s.stored(t, id)
	if len(after.Settings.SAML.Certificates) != 2 {
		t.Fatalf("the rollover was not followed: %+v", after.Settings.SAML)
	}
	if after.Settings.RequiredClaim != "groups" || after.Settings.RequiredValue != "staff" ||
		after.Settings.SCIMMatch != metadb.SCIMMatchUserName || after.Settings.SAML.EmailAttribute != "mail" ||
		after.Settings.SAML.MetadataURL != before.Settings.SAML.MetadataURL || after.Label != before.Label {
		t.Fatalf("the refresh changed the login's settings: %+v (saml %+v), was %+v", after.Settings, after.Settings.SAML, before.Settings)
	}
}

func TestAFailingRefreshKeepsTheLastGood(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	a := s.auditOnFor(t)
	id := s.refreshableSAML(t, nil)
	certs := s.storedCertificates(t, id)
	base := s.fetchedAt(t, id)
	reads := s.idp.MetadataReads()

	s.idp.Down(true)
	first := base.Add(24*time.Hour + time.Second)
	if n := s.refreshAt(first); n != 0 {
		t.Fatalf("a failing pass changed %d logins", n)
	}
	if got := s.idp.MetadataReads(); got != reads+1 {
		t.Fatalf("the failing pass read the metadata %d times, want 1", got-reads)
	}
	if got := s.storedCertificates(t, id); !slices.Equal(got, certs) {
		t.Fatal("a failing read changed the certificates")
	}
	rec := s.samlOn(t, id)
	if rec.FailingSince == nil || !rec.FailingSince.Equal(first.Truncate(time.Second)) || rec.Failure == "" {
		t.Fatalf("the login's record after a failure = %+v", rec)
	}
	s.memberSignsIn(t, "while its metadata address is down", id)

	// No read before an hour has passed since the failure.
	s.refreshAt(first.Add(time.Hour - time.Second))
	if s.idp.MetadataReads() != reads+1 {
		t.Fatal("the metadata was read again within the hour after a failure")
	}
	// A second failure keeps the first's moment.
	second := first.Add(time.Hour + time.Second)
	s.refreshAt(second)
	if s.idp.MetadataReads() != reads+2 {
		t.Fatal("the metadata was not read again an hour after a failure")
	}
	if rec := s.samlOn(t, id); rec.FailingSince == nil || !rec.FailingSince.Equal(first.Truncate(time.Second)) {
		t.Fatalf("after a second failure = %+v, want failingSince the first's", rec)
	}

	s.idp.Down(false)
	if n := s.refreshAt(second.Add(time.Hour + time.Second)); n != 0 {
		t.Fatalf("a good read of the same metadata changed %d logins", n)
	}
	rec = s.samlOn(t, id)
	if rec.FailingSince != nil || rec.Failure != "" || rec.FetchedAt == nil || !rec.FetchedAt.After(base) {
		t.Fatalf("after a good read = %+v, want the failure gone", rec)
	}
	// A change after them writes the one metadata entry: once it is in the
	// file, any entry the reads before it wrote would be too.
	s.idp.RotateKeys(true)
	if n := s.refreshAt(second.Add(26*time.Hour + 2*time.Second)); n != 1 {
		t.Fatalf("a rollover after the failures changed %d logins, want 1", n)
	}
	waitUntil(t, "the rollover's entry", func() bool { return len(metadataEntries(a.entries(t))) > 0 })
	got := metadataEntries(a.entries(t))
	want := strings.Join(fingerprints(t, s.storedCertificates(t, id)), ",")
	if len(got) != 1 || !strings.HasPrefix(got[0].Detail.(auditlog.FieldChanged).New, want+" ") {
		t.Fatalf("failing and unchanged reads wrote metadata entries: %+v", got)
	}
}

func TestARefreshRefusesAnotherEntity(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.refreshableSAML(t, nil)
	certs := s.storedCertificates(t, id)
	s.idp.RotateKeys(false)
	other := "https://other.example.test/idp"
	doc := bytes.Replace(s.idp.Metadata(), []byte(`entityID="`+s.idp.EntityID()+`"`), []byte(`entityID="`+other+`"`), 1)
	s.idp.ServeMetadata(doc)
	if n := s.refreshAt(s.fetchedAt(t, id).Add(24*time.Hour + time.Second)); n != 0 {
		t.Fatalf("a read of another provider changed %d logins", n)
	}
	if got := s.storedCertificates(t, id); !slices.Equal(got, certs) {
		t.Fatal("another provider's certificates were taken")
	}
	if p := s.stored(t, id); p.Issuer != s.idp.EntityID() {
		t.Fatalf("the issuer became %q", p.Issuer)
	}
	rec := s.samlOn(t, id)
	if rec.FailingSince == nil || rec.Failure != samlOtherProvider || strings.Contains(rec.Failure, "other.example") {
		t.Fatalf("the failure %+v, want %q quoting nothing", rec, samlOtherProvider)
	}
}

// The same certificates listed in another order are no change: the pass
// writes no other certificates, keeps the built provider and writes no
// entry.
func TestAReorderedListIsNoChange(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	a := s.auditOnFor(t)
	id := s.refreshableSAML(t, nil)
	base := s.fetchedAt(t, id)
	s.idp.RotateKeys(true)
	if n := s.refreshAt(base.Add(24*time.Hour + time.Second)); n != 1 {
		t.Fatalf("the rollover changed %d logins, want 1", n)
	}
	a.waitForCount(t, auditlog.ActLoginSetting, 1)
	both := s.storedCertificates(t, id)

	doc := string(s.idp.Metadata())
	first := strings.Index(doc, "    <md:KeyDescriptor")
	second := strings.Index(doc[first+1:], "    <md:KeyDescriptor") + first + 1
	end := strings.Index(doc[second:], "</md:KeyDescriptor>\n") + second + len("</md:KeyDescriptor>\n")
	swapped := doc[:first] + doc[second:end] + doc[first:second] + doc[end:]
	if swapped == doc || len(swapped) != len(doc) {
		t.Fatal("the certificates were not swapped")
	}
	s.idp.ServeMetadata([]byte(swapped))
	if n := s.refreshAt(base.Add(48*time.Hour + 2*time.Second)); n != 0 {
		t.Fatalf("a reordered list changed %d logins", n)
	}
	if got := s.storedCertificates(t, id); !slices.Equal(got, both) {
		t.Fatal("a reordered list was written")
	}

	// The next change's entry follows the rollover's: the reordered read
	// wrote none.
	s.idp.ServeMetadata(nil)
	s.idp.RotateKeys(false)
	if n := s.refreshAt(base.Add(72*time.Hour + 3*time.Second)); n != 1 {
		t.Fatalf("the last pass changed %d logins, want 1", n)
	}
	a.waitForCount(t, auditlog.ActLoginSetting, 2)
	got := metadataEntries(a.entries(t))
	if len(got) != 2 || got[1].Detail.(auditlog.FieldChanged).Old != got[0].Detail.(auditlog.FieldChanged).New {
		t.Fatalf("the entries = %+v, want the rollover's and the last change's", got)
	}
}

// The log line of a refresh that took new details names the login, the new
// certificates by their SHA-256 fingerprints and whether the sign-in address
// changed, and nothing of the document.
func TestTheRefreshLineNamesWhatChanged(t *testing.T) {
	t.Parallel()
	certs := []string{base64.StdEncoding.EncodeToString([]byte("certificate one")),
		base64.StdEncoding.EncodeToString([]byte("certificate two"))}
	before := &metadb.SAMLSettings{SSOURL: "https://idp.example/sso", Certificates: certs[:1]}
	after := &metadb.SAMLSettings{SSOURL: "https://idp.example/sso", Certificates: certs}
	line := metadataChangeLine("login-1", before, after)
	fps := fingerprints(t, certs)
	if !strings.Contains(line, "login-1") || !strings.Contains(line, fps[0]) || !strings.Contains(line, fps[1]) ||
		strings.Contains(line, "sign-in address") || strings.Contains(line, "idp.example") ||
		strings.Contains(line, certs[0]) || strings.Contains(line, certs[1]) {
		t.Fatalf("the line %q", line)
	}
	moved := &metadb.SAMLSettings{SSOURL: "https://idp.example/elsewhere", Certificates: certs}
	line = metadataChangeLine("login-1", before, moved)
	if !strings.Contains(line, "sign-in address changed") || strings.Contains(line, "idp.example") || !strings.Contains(line, fps[1]) {
		t.Fatalf("the line %q", line)
	}
}

func TestARefreshDoesNotOverwriteAnAdoption(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.readSAML(t, nil)
	s.idp.RotateKeys(true)
	hooked := 0
	s.f.hd.metadataReadHook = func(string) {
		hooked++
		// Between the read and the write, a test sign-in adopts new
		// details, pasted as a document of the new key alone.
		s.idp.RotateKeys(false)
		s.pendingSAML(t, id, map[string]any{"label": "Adopted"})
		landsOn(t, s.samlTest(t, id), "/app/admin/teams/logins?tested="+id)
	}
	if n := s.refreshAt(s.fetchedAt(t, id).Add(24*time.Hour + time.Second)); n != 0 || hooked != 1 {
		t.Fatalf("the pass changed %d logins, hooked %d times", n, hooked)
	}
	p := s.stored(t, id)
	want := s.idpCertificates(t)
	if p.Label != "Adopted" || p.HasPending || p.Settings.SAML == nil || p.Settings.SAML.MetadataURL != "" ||
		p.Settings.SAML.FetchedAt != 0 || p.Settings.SAML.Failure != "" || !slices.Equal(p.Settings.SAML.Certificates, want) {
		t.Fatalf("after the pass = %+v (saml %+v), want the adopted details", p, p.Settings.SAML)
	}
}

func TestPastedMetadataIsNotRefreshed(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	s.adoptSAML(t, id)
	before := s.stored(t, id)
	s.idp.RotateKeys(false)
	for _, d := range []time.Duration{25 * time.Hour, 49 * time.Hour, 30 * 24 * time.Hour} {
		if n := s.refreshAt(time.Now().Add(d)); n != 0 {
			t.Fatalf("a pass %s on changed %d logins", d, n)
		}
	}
	if n := s.idp.MetadataReads(); n != 0 {
		t.Fatalf("pasted metadata was fetched %d times", n)
	}
	if after := s.stored(t, id); !slices.Equal(after.Settings.SAML.Certificates, before.Settings.SAML.Certificates) {
		t.Fatal("pasted metadata's certificates changed")
	}
}

func TestRefreshIsDaily(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.refreshableSAML(t, nil)
	base := s.fetchedAt(t, id)
	reads := s.idp.MetadataReads()
	for _, at := range []time.Duration{time.Hour, 23 * time.Hour, metadataRefreshAge - time.Second, metadataRefreshAge} {
		s.refreshAt(base.Add(at))
		if got := s.idp.MetadataReads(); got != reads {
			t.Fatalf("a pass %s after the last read fetched the metadata", at)
		}
	}
	s.refreshAt(base.Add(metadataRefreshAge + time.Second))
	if got := s.idp.MetadataReads(); got != reads+1 {
		t.Fatalf("a pass a day after the last read fetched %d times, want 1", got-reads)
	}
	next := s.fetchedAt(t, id)
	if !next.Equal(base.Add(metadataRefreshAge + time.Second)) {
		t.Fatalf("the read is recorded at %s, want the pass's time", next)
	}
	s.refreshAt(next.Add(metadataRefreshAge - time.Second))
	if got := s.idp.MetadataReads(); got != reads+1 {
		t.Fatal("a pass within a day of the last read fetched the metadata")
	}
}

// A failure holds only a bounded sentence the server composed: never the
// document's bytes, however the address answers, whether the marker sits in
// text, an attribute, a comment, a declaration, a certificate, the sign-in
// address, an element's or an entity's name, or the root element's.
func TestARefreshFailureQuotesNoDocument(t *testing.T) {
	t.Parallel()
	const marker = "HOSTILE-MARKER-7f3a"
	s := newSAMLFixture(t)
	id := s.refreshableSAML(t, nil)
	good := string(s.idp.Metadata())
	certTag := "<ds:X509Certificate>"
	at := s.fetchedAt(t, id)
	for _, c := range []struct {
		what string
		doc  string
	}{
		{"an HTML page", "<html><body><script>" + strings.Repeat(marker, 1000) + "</script></body></html>"},
		{"text that is not XML", strings.Repeat(marker+"\x00\x1b[31m ", 50000)},
		{"text after the root", good + strings.Repeat(marker, 100)},
		{"a broken document", good[:len(good)/2] + marker},
		{"a certificate that is not base64", strings.Replace(good, certTag, certTag+marker, 1)},
		{"a hostile sign-in address", strings.Replace(strings.Replace(good, "<md:IDPSSODescriptor ",
			"<!-- "+marker+" --><md:IDPSSODescriptor data-x=\""+marker+"\" ", 1),
			`Location="`+strings.TrimSuffix(s.idp.EntityID(), "/metadata")+`/sso"`, `Location="javascript:`+marker+`"`, 1)},
		{"a declaration", `<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "` + marker + `">]>` + good[strings.Index(good, "<md:"):]},
		{"a long other entity id", strings.Replace(good, `entityID="`+s.idp.EntityID()+`"`,
			`entityID="https://`+strings.Repeat("x", 480)+marker+`"`, 1)},
		{"an element named by the marker", strings.Replace(good, "<md:IDPSSODescriptor ", "<"+marker+"><md:IDPSSODescriptor ", 1)},
		{"an entity named by the marker", strings.Replace(good, certTag, certTag+"&"+marker+";", 1)},
		{"a root named by the marker", "<" + marker + "/>"},
		{"a certificate the parser quotes", withCertificate(good, certQuoting(t, marker))},
	} {
		s.idp.ServeMetadata([]byte(c.doc))
		at = at.Add(metadataRefreshAge + time.Second)
		s.refreshAt(at)
		rec := s.samlOn(t, id)
		if rec.Failure == "" || rec.FailingSince == nil {
			t.Fatalf("%s: no failure recorded: %+v", c.what, rec)
		}
		if strings.Contains(rec.Failure, marker) || len(rec.Failure) > 300 ||
			strings.IndexFunc(rec.Failure, unicode.IsControl) >= 0 {
			t.Fatalf("%s: the failure %q quotes the document or is unbounded", c.what, rec.Failure)
		}
		if p := s.stored(t, id); p.Settings.SAML.Failure != rec.Failure {
			t.Fatalf("%s: stored %q, answered %q", c.what, p.Settings.SAML.Failure, rec.Failure)
		}
	}
}

// certQuoting is a certificate, base64 DER, whose URI names marker in a
// host the certificate parser refuses, quoting it.
func certQuoting(t *testing.T, marker string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{{Scheme: "https", Host: "x.." + marker}}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParseCertificate(der); err == nil || !strings.Contains(err.Error(), marker) {
		t.Fatalf("the certificate parses, or its refusal does not quote it: %v", err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// withCertificate is the metadata doc with its first certificate replaced by
// cert, base64 DER.
func withCertificate(doc, cert string) string {
	const open, end = "<ds:X509Certificate>", "</ds:X509Certificate>"
	i := strings.Index(doc, open) + len(open)
	j := i + strings.Index(doc[i:], end)
	return doc[:i] + cert + doc[j:]
}

// Under Deployment.RosterRecheckEvery the loop runs at that interval and a
// read is due that long after the last one, so an end to end sees a
// rollover followed within seconds.
func TestTheRefreshLoopRunsAtTheRecheckInterval(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.refreshableSAML(t, nil)
	s.f.hd.dep.RosterRecheckEvery = 50 * time.Millisecond
	s.idp.RotateKeys(true)
	s.f.hd.startSetupRefreshes()
	defer s.f.hd.stopSetupRefreshes()
	waitUntil(t, "the loop following the rollover", func() bool { return len(s.storedCertificates(t, id)) == 2 })
	s.memberSignsIn(t, "after the loop followed the rollover", id)
}
