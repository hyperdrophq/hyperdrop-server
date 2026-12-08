package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/scim"
)

// The pushed directory as a login's roster: the rows a company's SCIM
// directory wrote answer the sign-in, the recheck and the match step in
// place of the provider's API, and the background loops leave them alone.

// scimKinds are the kinds whose login takes a SCIM directory.
var scimKinds = []string{"microsoft", "okta", "oidc", "authentik"}

// pushedFlow is a live login of one of scimKinds holding a SCIM token, its
// directory connecting, with the registry counting the reads of its pushed
// rows in reads.
type pushedFlow struct {
	k     kindFlow
	f     webFixture
	id    string
	reads *atomic.Int64
}

// newPushedFlow makes k's login live, auto-creating accounts when
// autoCreate, and gives it a SCIM token.
func newPushedFlow(t *testing.T, k kindFlow, autoCreate bool) *pushedFlow {
	t.Helper()
	k.live(t, autoCreate)
	f := k.routes().f
	reads := &atomic.Int64{}
	f.hd.logins.scimRead = func() { reads.Add(1) }
	if err := f.db.SetSCIMToken(k.loginID(), scimTokenHash(newSCIMToken(t)), time.Now()); err != nil {
		t.Fatal(err)
	}
	return &pushedFlow{k: k, f: f, id: k.loginID(), reads: reads}
}

// push stores a pushed person whose externalId is subject ("" for none),
// active or not, and answers the row.
func (p *pushedFlow) push(t *testing.T, userName, subject string, active bool) metadb.SCIMUser {
	t.Helper()
	u, _, err := p.f.db.SCIMCreateUser(p.id, metadb.SCIMUserInput{UserName: userName, ExternalID: subject,
		DisplayName: userName, Email: userName + "@example.test", Active: &active}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// conflict moves the tied row u's externalId to another value, which puts
// it in conflict.
func (p *pushedFlow) conflict(t *testing.T, u metadb.SCIMUser) {
	t.Helper()
	got, _, err := p.f.db.SCIMUpdateUser(p.id, u.ID, func(in *metadb.SCIMUserInput) error {
		in.ExternalID, in.Sent = u.ExternalID+"-moved", scim.AttrExternalID
		return nil
	}, time.Now())
	if err != nil || got.State != metadb.SCIMStateConflict {
		t.Fatalf("moving %s's externalId = %+v, %v; want a conflict", u.UserName, got, err)
	}
}

// state takes the login's directory to state.
func (p *pushedFlow) state(t *testing.T, state string) {
	t.Helper()
	if err := p.f.db.SetDirectoryState(p.id, state, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestSignInAsksThePushedDirectory(t *testing.T) {
	t.Parallel()
	eachKindIn(t, scimKinds, func(t *testing.T, k kindFlow) {
		p := newPushedFlow(t, k, true)
		bindTo(t, p.f, p.id, "alice", anna.ID)
		p.push(t, "anna", anna.ID, true)
		p.push(t, "dan", "U0DAN", false)
		p.conflict(t, p.push(t, "cara", "U0CARA", true))
		p.state(t, metadb.DirectoryActive)

		asAnna(k)
		l := k.signIn(t, true)
		landsOn(t, l.rec, "/app/")
		if got := sessionRenewAt(t, p.f, l.session); got != nil {
			t.Fatalf("a sign-in while the directory is active: renewAt %v, want none", *got)
		}
		if p.reads.Load() == 0 {
			t.Fatal("the sign-in read no pushed row")
		}

		k.person("U0DAN", "dan@example.test", "Dan")
		landsOn(t, k.signIn(t, false).rec, "/app/sign-in?login=not-a-member")

		k.person("U0CARA", "cara@example.test", "Cara")
		landsOn(t, k.signIn(t, false).rec, "/app/sign-in?login=not-a-member")

		// Auto-create is still on: assignment is the only way in all the same.
		k.person("U0ERIN", "erin@example.test", "Erin")
		rec := k.signIn(t, false).rec
		landsOn(t, rec, "/app/sign-in?login=no-access&reason=not-picked")
		if _, err := p.f.db.User("erin"); err == nil {
			t.Fatal("a person with no pushed row got an account")
		}
	})
}

func TestWhileConnectingSignInIsUnchanged(t *testing.T) {
	t.Parallel()
	eachKindIn(t, scimKinds, func(t *testing.T, k kindFlow) {
		p := newPushedFlow(t, k, true)
		p.push(t, "anna", anna.ID, true)

		asAnna(k)
		landsOn(t, k.signIn(t, true).rec, "/app/sign-in?step=choose")

		bindTo(t, p.f, p.id, "alice", "U0CARL")
		k.person("U0CARL", "carl@example.test", "Carl")
		l := k.signIn(t, true)
		landsOn(t, l.rec, "/app/")
		if sessionRenewAt(t, p.f, l.session) == nil {
			t.Fatal("a sign-in while the directory fills has no renewAt")
		}
		if n := p.reads.Load(); n != 0 {
			t.Fatalf("sign-ins while the directory fills read %d pushed rows", n)
		}

		// The login built while the directory filled is built again once it
		// is active, and the same person, with no row, is refused.
		p.state(t, metadb.DirectoryActive)
		landsOn(t, k.signIn(t, false).rec, "/app/sign-in?login=no-access&reason=not-picked")
	})
}

func TestTheLoopsSkipAPushedDirectory(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	k := newOIDCKindFlow(t, f, "microsoft")
	p := newPushedFlow(t, k, false)
	bindTo(t, f, p.id, "alice", anna.ID)
	row := p.push(t, "anna", anna.ID, true)
	p.state(t, metadb.DirectoryActive)
	pushed, _, err := f.db.SCIMCreateGroup(p.id, metadb.SCIMGroupInput{DisplayName: "Design", Members: []string{row.ID}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pushed, err = f.db.SCIMGroup(p.id, pushed.ID, false)
	if err != nil || pushed.GroupID == "" {
		t.Fatalf("the pushed group = %+v, %v; want a HyperDrop group following it", pushed, err)
	}
	group := func() metadb.Group {
		t.Helper()
		g, err := f.db.Group(pushed.GroupID)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	before := group()
	if before.Members != 1 || !metadb.IsSCIMGroup(before) {
		t.Fatalf("the pushed group = %+v, want managed with alice", before)
	}

	asAnna(k)
	l := k.signIn(t, true)
	landsOn(t, l.rec, "/app/")
	if p.reads.Load() == 0 {
		t.Fatal("the sign-in read no pushed row: the count proves nothing")
	}

	loops := func(state string) {
		t.Helper()
		p.reads.Store(0)
		later := time.Now().Add(25 * time.Hour)
		if checked, revoked := f.hd.recheckDue(context.Background(), time.Now().Add(5*time.Hour)); checked != 0 || revoked != 0 {
			t.Fatalf("%s: the recheck checked %d and revoked %d", state, checked, revoked)
		}
		f.hd.syncDuePass(context.Background(), later)
		f.hd.groupPass(context.Background(), later)
		if n := p.reads.Load(); n != 0 {
			t.Fatalf("%s: the loops read %d pushed rows", state, n)
		}
		if runs, err := f.db.SyncRuns(p.id, 10); err != nil || len(runs) != 0 {
			t.Fatalf("%s: sync runs = %+v, %v; want none", state, runs, err)
		}
		after := group()
		if after.Members != before.Members || after.SyncError != before.SyncError || !sameTime(after.SyncedAt, before.SyncedAt) {
			t.Fatalf("%s: the pushed group went from %+v to %+v", state, before, after)
		}
		if by, err := f.hd.followedByHand(p.id); err != nil || len(by) != 0 {
			t.Fatalf("%s: groups a sync reaches = %+v, %v; want none", state, by, err)
		}
	}
	loops("active")
	if rec := f.req(t, "GET", "/api/web/session", l.session, ""); rec.Code != http.StatusOK {
		t.Fatalf("anna's session after the loops = %d %s, want 200", rec.Code, rec.Body)
	}
	if err := f.db.DeactivateSCIM(p.id, time.Now()); err != nil {
		t.Fatal(err)
	}
	loops("deactivated")
	if err := f.db.RevokeSCIMToken(p.id, time.Now()); err != nil {
		t.Fatal(err)
	}
	loops("revoked")
}

// sameTime reports whether a and b are both nil or the same instant.
func sameTime(a, b *time.Time) bool {
	return a == nil && b == nil || a != nil && b != nil && a.Equal(*b)
}

func TestTheMatchStepListsPushedPeople(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	k := newOIDCKindFlow(t, f, "okta")
	p := newPushedFlow(t, k, false)
	var want []string
	for i := range scimRosterPage + 1 {
		name := "person-" + strconv.Itoa(1000+i)
		p.push(t, name, "U0P"+strconv.Itoa(i), true)
		want = append(want, "U0P"+strconv.Itoa(i))
	}
	p.push(t, "anna", anna.ID, true)
	want = append(want, anna.ID)
	p.push(t, "person-1050b", "", true)
	p.push(t, "person-1060b", "U0GONE", false)
	slices.Sort(want)

	type page struct {
		Members []struct {
			Subject, DisplayName, Email, Tenant, State string
		} `json:"members"`
		NextCursor string `json:"nextCursor"`
	}
	var got []string
	cursor, pages := "", 0
	for {
		rec := doReq(t, f.h, "GET", providerPath(p.id, "/members?cursor="+cursor), testToken, "")
		var out page
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("members = %d %s", rec.Code, rec.Body)
		}
		pages++
		for _, m := range out.Members {
			if m.State != "none" || m.Tenant != k.op.Issuer() || !strings.HasSuffix(m.Email, "@example.test") {
				t.Fatalf("a listed person = %+v", m)
			}
			got = append(got, m.Subject)
		}
		if cursor = out.NextCursor; cursor == "" {
			break
		}
	}
	slices.Sort(got)
	if pages != 2 || !slices.Equal(got, want) {
		t.Fatalf("%d pages listed %d people, want 2 pages of the %d active people with an id", pages, len(got), len(want))
	}

	link := func(subject string) string {
		return `{"provider":"` + p.id + `","subject":"` + subject + `"` + adminStepUp(t) + `}`
	}
	wantRefusal(t, "a link to a person not pushed", doReq(t, f.h, "POST", "/api/users/alice/identities", testToken, link("U0NOBODY")),
		http.StatusConflict, "provider-not-ready")
	wantRefusal(t, "a link to an inactive person", doReq(t, f.h, "POST", "/api/users/alice/identities", testToken, link("U0GONE")),
		http.StatusForbidden, "not-a-member")
	if rec := doReq(t, f.h, "POST", "/api/users/alice/identities", testToken, link(anna.ID)); rec.Code != http.StatusNoContent {
		t.Fatalf("linking alice to a pushed person = %d %s, want 204", rec.Code, rec.Body)
	}
	k.routes().boundTo(t, "alice", anna.ID)

	if err := f.db.RevokeSCIMToken(p.id, time.Now()); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, "the members with no SCIM token", doReq(t, f.h, "GET", providerPath(p.id, "/members"), testToken, ""),
		http.StatusConflict, "provider-not-ready")
}

func TestAutoCreateStaysOffWhileActive(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	k := newOIDCKindFlow(t, f, "microsoft")
	p := newPushedFlow(t, k, false)
	p.state(t, metadb.DirectoryActive)
	body := `{"autoCreate":true,"matchDone":true}`
	rec := doReq(t, f.h, "PATCH", providerPath(p.id, ""), testToken, body)
	wantRefusal(t, "auto-create while the directory is active", rec, http.StatusConflict, "conflict")
	if !strings.Contains(rec.Body.String(), "People come from "+providerLabel+"'s assignments while its directory is active.") {
		t.Fatalf("the refusal = %s", rec.Body)
	}
	if got, err := f.db.LoginProvider(p.id); err != nil || got.AutoCreate {
		t.Fatalf("auto-create after the refusal = %v, %v", got.AutoCreate, err)
	}
	if err := f.db.DeactivateSCIM(p.id, time.Now()); err != nil {
		t.Fatal(err)
	}
	if rec := doReq(t, f.h, "PATCH", providerPath(p.id, ""), testToken, body); rec.Code != http.StatusOK {
		t.Fatalf("auto-create after the deactivation = %d %s, want 200", rec.Code, rec.Body)
	}
	if got, err := f.db.LoginProvider(p.id); err != nil || !got.AutoCreate {
		t.Fatalf("auto-create after the deactivation = %v, %v", got.AutoCreate, err)
	}
}

func TestManagedGroupsRefuseHandEdits(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	k := newOIDCKindFlow(t, f, "microsoft")
	p := newPushedFlow(t, k, false)
	bindTo(t, f, p.id, "alice", anna.ID)
	row := p.push(t, "anna", anna.ID, true)
	p.state(t, metadb.DirectoryActive)
	pushed, _, err := f.db.SCIMCreateGroup(p.id, metadb.SCIMGroupInput{DisplayName: "Design", Members: []string{row.ID}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if pushed, err = f.db.SCIMGroup(p.id, pushed.ID, false); err != nil {
		t.Fatal(err)
	}
	gid := pushed.GroupID
	if _, err := f.db.CreateGroup("Other", metadb.DefaultAdminName, time.Now()); err != nil {
		t.Fatal(err)
	}
	managed := "Managed by " + providerLabel + "; change it there."
	for _, c := range []struct{ what, method, path, body string }{
		{"a rename", "PATCH", "/api/groups/" + gid, `{"name":"Renamed"}`},
		{"a follow", "PATCH", "/api/groups/" + gid, `{"follows":{"provider":"` + p.id + `","userGroup":"t/g"}}`},
		{"an unfollow", "PATCH", "/api/groups/" + gid, `{"follows":null}`},
		{"a delete", "DELETE", "/api/groups/" + gid, ""},
		{"a member added", "PUT", "/api/groups/" + gid + "/members/bob", ""},
		{"a member removed", "DELETE", "/api/groups/" + gid + "/members/alice", ""},
		{"a sync", "POST", "/api/groups/" + gid + "/sync", ""},
	} {
		rec := doReq(t, f.h, c.method, c.path, testToken, c.body)
		wantRefusal(t, c.what, rec, http.StatusConflict, "not-allowed")
		if !strings.Contains(rec.Body.String(), managed) {
			t.Fatalf("%s: the refusal = %s, want %q", c.what, rec.Body, managed)
		}
	}
	g, err := f.db.Group(gid)
	if err != nil || g.Name != "Design" || g.Members != 1 || !metadb.IsSCIMGroup(g) {
		t.Fatalf("the pushed group after the refusals = %+v, %v", g, err)
	}

	rec := doReq(t, f.h, "GET", "/api/groups/"+gid, testToken, "")
	var out struct {
		Follows map[string]any `json:"follows"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Follows["managed"] != true {
		t.Fatalf("the pushed group = %d %s, want follows.managed true", rec.Code, rec.Body)
	}
	rec = doReq(t, f.h, "GET", "/api/groups", testToken, "")
	if rec.Code != http.StatusOK || strings.Count(rec.Body.String(), `"managed":true`) != 1 {
		t.Fatalf("the groups = %d %s, want one managed", rec.Code, rec.Body)
	}

	for _, err := range []error{metadb.ErrGroupManaged, f.hd.groupRefusal(g, metadb.ErrGroupManaged),
		f.hd.groupRefusal(g, metadb.ErrGroupFollows)} {
		r := refusalOf(err)
		if r.status != http.StatusConflict || r.code != "not-allowed" {
			t.Fatalf("%v answers %d %q, want 409 not-allowed", err, r.status, r.code)
		}
	}
	if r := refusalOf(f.hd.groupRefusal(g, metadb.ErrGroupManaged)); r.msg != managed {
		t.Fatalf("a managed refusal from the store says %q, want %q", r.msg, managed)
	}
}

func TestCapabilities(t *testing.T) {
	t.Parallel()
	for kind, want := range map[string]capabilitiesOut{
		"microsoft": {SCIM: true},
		"okta":      {SCIM: true},
		"oidc":      {SCIM: true},
		"authentik": {SCIM: true},
		"keycloak":  {},
		"google":    {},
		"slack":     {Groups: true, Messages: true, Picks: true},
	} {
		k, ok := kindOf(kind)
		if !ok {
			t.Fatalf("%s is not a kind", kind)
		}
		if got := capabilitiesOf(k); got != want {
			t.Errorf("%s: capabilities = %+v, want %+v", kind, got, want)
		}
	}
}

func TestTheSCIMRosterAnswersFromTheRows(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	k := newOIDCKindFlow(t, f, "oidc")
	p := newPushedFlow(t, k, false)
	p.push(t, "anna", anna.ID, true)
	p.push(t, "dan", "U0DAN", false)
	p.conflict(t, p.push(t, "cara", "U0CARA", true))
	s := newSCIMRoster(f.db, p.id, "T1")
	var _ companylogin.Pushed = s
	var _ companylogin.People = s
	for _, c := range []struct {
		subject  string
		status   companylogin.Status
		assigned bool
	}{
		{anna.ID, companylogin.StatusMember, true},
		{"U0DAN", companylogin.StatusDeactivated, true},
		{"U0CARA", companylogin.StatusNotInTenant, true},
		{"U0NOBODY", companylogin.StatusNotInTenant, false},
	} {
		status, err := s.Check(context.Background(), companylogin.Identity{Subject: c.subject})
		if status != c.status || errors.Is(err, companylogin.ErrNotAssigned) == c.assigned {
			t.Errorf("%s = %s, %v; want %s, assigned %v", c.subject, status, err, c.status, c.assigned)
		}
	}
	m, status, err := s.Person(context.Background(), anna.ID)
	if err != nil || status != companylogin.StatusMember || m.Subject != anna.ID || m.DisplayName != "anna" ||
		m.Email != "anna@example.test" || m.Tenant != "T1" {
		t.Fatalf("anna = %+v %s %v", m, status, err)
	}
	if _, ok := any(s).(companylogin.Directory); ok {
		t.Fatal("the pushed roster reads a whole directory: the daily sync would ask it")
	}
}
