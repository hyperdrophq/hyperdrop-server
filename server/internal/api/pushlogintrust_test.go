package api

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/core/loginnotice"
	"hyperdrop/server/internal/metadb"
)

// The daily metadata read taking up other certificates or another sign-in
// address tells every administrator, once per change.

// trustRig is a samlFixture with push on: the seeded admin's device
// registered as entry-a, alice's as entry-1.
func trustRig(t *testing.T) (*pushRig, samlFixture) {
	t.Helper()
	s := newSAMLFixture(t)
	s.f.hd.push = newPusher(s.f.db, nil, testRelay, nil)
	r := &pushRig{t: t, hd: s.f.hd, relay: &fakeRelay{}, tok: s.f.aliceDevice}
	r.adopt(s.f.hd.push)
	r.phone, _ = phoneKey(t)
	r.register(s.f.aliceDevice, "entry-1")
	r.register(testToken, "entry-a")
	return r, s
}

const trustBody = "HyperDrop took up the change from the provider's metadata. If you didn't expect it, check the login's page in Team Settings."

func TestANewCertificateIsPushedToAdminsOnce(t *testing.T) {
	t.Parallel()
	r, s := trustRig(t)
	id := s.refreshableSAML(t, nil)
	base := s.fetchedAt(t, id)
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("a login set up pushed %d", len(sent))
	}
	// The first read after the set-up, of the same metadata, is no change.
	if n := s.refreshAt(base.Add(24*time.Hour + time.Second)); n != 0 {
		t.Fatalf("the first read changed %d logins", n)
	}
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("the first read of the same metadata pushed %d", len(sent))
	}

	s.idp.RotateKeys(true)
	if n := s.refreshAt(base.Add(48*time.Hour + 2*time.Second)); n != 1 {
		t.Fatalf("the rollover changed %d logins, want 1", n)
	}
	sent := ofKind(r, r.pass(), pushKindLoginTrust)
	if len(sent) != 1 || r.open(sent[0]).Tag != "entry-a" {
		t.Fatalf("pushed %d, want one to the admin's device alone", len(sent))
	}
	m := r.open(sent[0])
	if m.Title != "Acme SSO's sign-in certificate changed" || m.Body != trustBody || m.Thread != "company-login" {
		t.Fatalf("message %+v", m)
	}
	if again := r.pass(); len(again) != 0 {
		t.Fatalf("the change was pushed again: %d", len(again))
	}

	// The same set read again is no change and pushes nothing.
	if n := s.refreshAt(base.Add(72*time.Hour + 3*time.Second)); n != 0 {
		t.Fatalf("a read of the same set changed %d logins", n)
	}
	if again := r.pass(); len(again) != 0 {
		t.Fatalf("a read of the same set pushed %d", len(again))
	}

	// A failing read keeps the last good details and pushes nothing new.
	s.idp.Down(true)
	if n := s.refreshAt(base.Add(96*time.Hour + 4*time.Second)); n != 0 {
		t.Fatalf("a failing read changed %d logins", n)
	}
	if again := r.pass(); len(again) != 0 {
		t.Fatalf("a failing read pushed %d", len(again))
	}
	if list, err := s.f.db.LoginTrustChanges(base.Add(96 * time.Hour)); err != nil || len(list) != 1 {
		t.Fatalf("trust changes after a failing read = %+v, %v; want the one", list, err)
	}

	// A new pusher (a restart within the absence limit) remembers it.
	r.ahead.Store(0)
	if again := r.passOf(r.restart()); len(ofKind(r, again, pushKindLoginTrust)) != 0 {
		t.Fatalf("a restart pushed the change again: %d", len(again))
	}
}

// Only the sign-in address moving is worded as an address change.
func TestAMovedSignInAddressIsPushed(t *testing.T) {
	t.Parallel()
	r, s := trustRig(t)
	id := s.refreshableSAML(t, nil)
	r.pass()
	sso := s.stored(t, id).Settings.SAML.SSOURL
	moved := strings.TrimSuffix(sso, "/") + "/moved"
	doc := strings.Replace(string(s.idp.Metadata()), `Location="`+sso+`"`, `Location="`+moved+`"`, 1)
	if !strings.Contains(doc, moved) {
		t.Fatalf("the metadata names no sign-in address %q", sso)
	}
	s.idp.ServeMetadata([]byte(doc))
	if n := s.refreshAt(s.fetchedAt(t, id).Add(24*time.Hour + time.Second)); n != 1 {
		t.Fatalf("the move changed %d logins, want 1", n)
	}
	sent := ofKind(r, r.pass(), pushKindLoginTrust)
	if len(sent) != 1 {
		t.Fatalf("pushed %d, want one", len(sent))
	}
	if m := r.open(sent[0]); m.Title != "Acme SSO's sign-in address changed" || m.Body != trustBody {
		t.Fatalf("message %+v", m)
	}
}

// An administrator's settings carry the last week's trust changes for the
// computers to post, worded by core/loginnotice; a deleted login's are left
// out.
func TestTheSettingsCarryTheTrustChanges(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.readSAML(t, nil)
	settings := func() []loginnotice.TrustNotice {
		t.Helper()
		rec := s.admin(t, "GET", "/api/server/settings", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("settings = %d %s", rec.Code, rec.Body)
		}
		var out struct {
			LoginTrustNotices []loginnotice.TrustNotice `json:"loginTrustNotices"`
		}
		unmarshal(t, rec, &out)
		if len(out.LoginTrustNotices) == 0 && strings.Contains(rec.Body.String(), "loginTrustNotices") {
			t.Fatalf("an empty list is not left out: %s", rec.Body)
		}
		return out.LoginTrustNotices
	}
	if got := settings(); len(got) != 0 {
		t.Fatalf("before any change: %+v", got)
	}
	s.idp.RotateKeys(true)
	at := s.fetchedAt(t, id).Add(24*time.Hour + time.Second)
	if n := s.refreshAt(at); n != 1 {
		t.Fatalf("the rollover changed %d logins, want 1", n)
	}
	got := settings()
	list, err := s.f.db.LoginTrustChanges(at)
	if err != nil || len(list) != 1 {
		t.Fatalf("recorded %+v, %v", list, err)
	}
	digest := loginnotice.TrustDigest(fingerprints(t, s.storedCertificates(t, id)), s.stored(t, id).Settings.SAML.SSOURL)
	if c := list[0]; c.Login != id || !c.Certificates || c.Digest != digest {
		t.Fatalf("recorded %+v, want login %s, certificates, digest %s", c, id, digest)
	}
	want := loginnotice.TrustChanged(list[0], "Acme SSO")
	if len(got) != 1 || got[0].Key != want.Key || got[0].Title != "Acme SSO's sign-in certificate changed" ||
		got[0].Body != trustBody || !got[0].At.Equal(at.Truncate(time.Second)) {
		t.Fatalf("settings carry %+v, want %+v", got, want)
	}
	if !strings.HasPrefix(got[0].Key, "trust:"+id+":") {
		t.Fatalf("the key %q does not name the login", got[0].Key)
	}
	if rec := s.admin(t, "DELETE", providerPath(id, ""), `{"currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`); rec.Code != http.StatusNoContent {
		t.Fatalf("deleting the login = %d %s", rec.Code, rec.Body)
	}
	if got := settings(); len(got) != 0 {
		t.Fatalf("a deleted login's change is still carried: %+v", got)
	}
}

// An administrator re-entering the metadata is not a change: the daily read
// that follows compares with what the re-entry stored and pushes nothing,
// though the certificates differ from the ones held before the re-entry.
func TestAReEntryThenADailyReadPushesNothing(t *testing.T) {
	t.Parallel()
	r, s := trustRig(t)
	id := s.refreshableSAML(t, nil)
	r.pass()
	before := s.storedCertificates(t, id)

	s.idp.RotateKeys(false)
	if rec := s.credentials(t, id, jsonBody(t, s.byAddress(nil), true)); rec.Code != http.StatusOK {
		t.Fatalf("re-entering the details = %d %s", rec.Code, rec.Body)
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
	if after := s.storedCertificates(t, id); slices.Equal(after, before) {
		t.Fatal("the re-entry did not take the new certificates")
	}
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("the re-entry pushed %d", len(sent))
	}
	if n := s.refreshAt(s.fetchedAt(t, id).Add(24*time.Hour + time.Second)); n != 0 {
		t.Fatalf("the daily read after the re-entry changed %d logins", n)
	}
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("the daily read after the re-entry pushed %d", len(sent))
	}
	if list, err := s.f.db.LoginTrustChanges(time.Now()); err != nil || len(list) != 0 {
		t.Fatalf("trust changes recorded: %+v, %v", list, err)
	}
}
