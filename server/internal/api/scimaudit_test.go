package api

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// scimEntries is the entries the SCIM endpoint wrote (via scim).
func scimEntries(got []auditlog.Entry) []auditlog.Entry {
	var out []auditlog.Entry
	for _, e := range got {
		if e.Via == auditlog.ViaSCIM {
			out = append(out, e)
		}
	}
	return out
}

// With the directory active, each push that changes an account or a group
// writes its entry as the directory: actor kind directory, the login's
// name, via scim, the provider's address. The leaver holds no sign-in: a
// member leaves whether or not a sign-in ended. While the directory is
// connecting none is written, and no entry carries the token.
func TestSCIMWritesItsEntries(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	auditOn(t, f.hd)
	x := scimFixOn(t, f.h, f.hd, f.db, "example.com")

	ann := x.create(t, "ann@example.com", "s-ann")
	wantSCIM(t, "a group while connecting", x.req(t, "POST", "/scim/v2/Groups", groupBody("Connecting", ann)), 201)
	wantSCIM(t, "a deactivation while connecting", x.req(t, "PATCH", "/scim/v2/Users/"+ann, patchBody("replace", "active", false)), 200)
	if got := scimEntries(f.entries(t)); len(got) != 0 {
		t.Fatalf("entries while connecting: %+v", got)
	}

	x.active(t)
	p, err := f.db.LoginProvider(x.id)
	if err != nil {
		t.Fatal(err)
	}
	created := wantSCIM(t, "a create", x.req(t, "POST", "/scim/v2/Users", userBody("dana@example.com", "s-dana", "Dana Scully", true)), 201)
	dana := created["id"].(string)
	got := f.waitFor(t, auditlog.ActAccountProvisioned)
	var account string
	for _, e := range scimEntries(got) {
		if e.Action == auditlog.ActAccountProvisioned {
			account = e.Target
		}
	}
	if account != "dana-scully" {
		t.Fatalf("the account made: %q in %+v", account, got)
	}
	wantSCIM(t, "a deactivation", x.req(t, "PATCH", "/scim/v2/Users/"+dana, patchBody("replace", "", map[string]any{"active": "False"})), 200)
	f.waitFor(t, auditlog.ActMemberLeft)
	wantSCIM(t, "a reactivation", x.req(t, "PATCH", "/scim/v2/Users/"+dana, patchBody("replace", "active", true)), 200)
	f.waitFor(t, auditlog.ActMemberReturned)
	group := wantSCIM(t, "a group", x.req(t, "POST", "/scim/v2/Groups", groupBody("Design", dana)), 201)["id"].(string)
	f.waitFor(t, auditlog.ActGroupSynced)
	wantSCIM(t, "a rename", x.req(t, "PATCH", "/scim/v2/Groups/"+group, patchBody("replace", "displayName", "Design Team")), 200)
	f.waitFor(t, auditlog.ActGroupRenamed)
	wantSCIM(t, "a group deleted", x.req(t, "DELETE", "/scim/v2/Groups/"+group, ""), 204)
	all := f.waitFor(t, auditlog.ActGroupDeleted)

	type want struct {
		action, target string
		detail         auditlog.Detail
	}
	wants := []want{
		{auditlog.ActAccountProvisioned, account, nil},
		{auditlog.ActMemberLeft, account, auditlog.MemberChange{By: "scim"}},
		{auditlog.ActMemberReturned, account, auditlog.MemberChange{By: "scim"}},
		{auditlog.ActGroupCreated, "Design", nil},
		{auditlog.ActGroupSynced, "Design", auditlog.GroupSynced{Added: 1, Names: []string{account}}},
		{auditlog.ActGroupRenamed, "Design", auditlog.FieldChanged{Field: "name", Old: "Design", New: "Design Team"}},
		{auditlog.ActGroupDeleted, "Design Team", nil},
	}
	entries := scimEntries(all)
	if len(entries) != len(wants) {
		t.Fatalf("entries %+v", entries)
	}
	for i, w := range wants {
		e := entries[i]
		if e.Action != w.action || e.Target != w.target || e.ActorKind != auditlog.KindDirectory ||
			e.Actor != loginName(p) || e.Address != "192.0.2.10" || e.Agent != "Okta SCIM Client 1.0.0" || e.Result != "ok" {
			t.Errorf("entry %d = %+v, want %s %s by the directory %q", i, e, w.action, w.target, loginName(p))
		}
		if w.detail != nil {
			if gotD, _ := json.Marshal(e.Detail); string(gotD) != mustJSON(t, w.detail) {
				t.Errorf("entry %d detail %s, want %s", i, gotD, mustJSON(t, w.detail))
			}
		}
	}
	raw, err := json.Marshal(f.entries(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{x.token, scimTokenHash(x.token), scimTokenPrefix} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("an entry carries %q", secret)
		}
	}
}

// A person deleted and pushed again, as Authentik does when someone leaves
// its scope and comes back, returns under the account they had: the log
// records member-left at the DELETE and member-returned at the new create.
func TestACreateAfterADeleteIsAReturn(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	auditOn(t, f.hd)
	x := scimFixOn(t, f.h, f.hd, f.db, "example.com")
	x.active(t)
	dana := wantSCIM(t, "a create", x.req(t, "POST", "/scim/v2/Users", userBody("dana@example.com", "s-dana", "Dana Scully", true)), 201)
	f.waitFor(t, auditlog.ActAccountProvisioned)
	wantSCIM(t, "the DELETE", x.req(t, "DELETE", "/scim/v2/Users/"+dana["id"].(string), ""), 204)
	f.waitFor(t, auditlog.ActMemberLeft)
	wantSCIM(t, "the create again", x.req(t, "POST", "/scim/v2/Users", userBody("dana@example.com", "s-dana", "Dana Scully", true)), 201)
	var actions []string
	for _, e := range scimEntries(f.waitFor(t, auditlog.ActMemberReturned)) {
		actions = append(actions, e.Action+" "+e.Target)
	}
	want := []string{auditlog.ActAccountProvisioned + " dana-scully", auditlog.ActMemberLeft + " dana-scully",
		auditlog.ActMemberReturned + " dana-scully"}
	if !slices.Equal(actions, want) {
		t.Fatalf("entries %q, want %q", actions, want)
	}
}

// With the log off, the endpoint builds no entry.
func TestSCIMBuildsNoEntryWithTheLogOff(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	x := scimFixOn(t, f.h, f.hd, f.db, "example.com")
	x.active(t)
	built := 0
	f.hd.auditBuilt = func() { built++ }
	dana := x.create(t, "dana@example.com", "s-dana")
	wantSCIM(t, "a group", x.req(t, "POST", "/scim/v2/Groups", groupBody("Design", dana)), 201)
	wantSCIM(t, "a deactivation", x.req(t, "PATCH", "/scim/v2/Users/"+dana, patchBody("replace", "active", false)), 200)
	if built != 0 {
		t.Fatalf("%d entries built with the log off", built)
	}
	if u, err := f.db.SCIMBySubject(x.id, "s-dana"); err != nil || u.Username != "dana" {
		t.Fatalf("the push made no account: %+v %v", u, err)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A person pushed inactive and let in later is provisioned and never
// returns: member-returned is for a member let back in.
func TestSCIMFirstActivationIsNoReturn(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	auditOn(t, f.hd)
	x := scimFixOn(t, f.h, f.hd, f.db, "example.com")
	x.active(t)
	created := wantSCIM(t, "a create inactive", x.req(t, "POST", "/scim/v2/Users", userBody("eve@example.com", "s-eve", "Eve Moneypenny", false)), 201)
	eve := created["id"].(string)
	wantSCIM(t, "the activation", x.req(t, "PATCH", "/scim/v2/Users/"+eve, patchBody("replace", "active", true)), 200)
	wantSCIM(t, "a group", x.req(t, "POST", "/scim/v2/Groups", groupBody("Marker")), 201)
	var actions []string
	for _, e := range scimEntries(f.waitFor(t, auditlog.ActGroupCreated)) {
		actions = append(actions, e.Action+" "+e.Target)
	}
	want := []string{auditlog.ActAccountProvisioned + " eve-moneypenny", auditlog.ActGroupCreated + " Marker"}
	if !slices.Equal(actions, want) {
		t.Fatalf("entries %q, want %q", actions, want)
	}
}

// lockedWriter is a log destination safe to read while the log writes.
type lockedWriter struct {
	mu sync.Mutex
	b  strings.Builder
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *lockedWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// failingLoginStore fails every read of a company login.
type failingLoginStore struct{ scimStore }

func (failingLoginStore) LoginProvider(string) (metadb.LoginProvider, error) {
	return metadb.LoginProvider{}, errors.New("the login could not be read")
}

// A push whose login cannot be read for its entries is served and the
// failure is logged. Not parallel: it reads the process's log.
func TestSCIMLogsALoginItCannotReadForItsEntries(t *testing.T) {
	var logged lockedWriter
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f := newAuditFixture(t)
	auditOn(t, f.hd)
	x := scimFixOn(t, f.h, f.hd, f.db, "example.com")
	x.active(t)
	f.hd.scimStore = failingLoginStore{f.hd.scimStore}
	wantSCIM(t, "a create", x.req(t, "POST", "/scim/v2/Users", userBody("dana@example.com", "s-dana", "", true)), 201)
	if got := logged.String(); !strings.Contains(got, x.id) || !strings.Contains(got, "the login could not be read") {
		t.Fatalf("the log holds %q", got)
	}
}
