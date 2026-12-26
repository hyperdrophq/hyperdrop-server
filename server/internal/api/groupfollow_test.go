package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/slacktest"
	"hyperdrop/server/internal/metadb"
)

// Groups that follow a user group of the company login: the picker's list,
// following and unlinking, Sync now, the daily sync's step, and the hand
// edits a followed group refuses.

// The fixture's people at the fake: anna (U1) is carol's, bob (U2) bob's;
// the guest (U3) and boss (U9) have no account here.

// newFollowFix is the people fixture with its paced reads on a clock that
// never sleeps, a group Eng with no members, and the fake's user group S1
// (@eng) holding anna, bob and the guest.
func newFollowFix(t *testing.T) (*peopleFix, metadb.Group) {
	t.Helper()
	p := newPeopleFix(t)
	p.f.hd.logins.clock = slacktest.NewClock(time.Now())
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", anna.ID, bob.ID, guest.ID)
	return p, p.group(t, "Eng")
}

// followBody is the PATCH body that makes a group follow userGroup.
func (p *peopleFix) followBody(userGroup string) string {
	return `{"follows":{"provider":"` + p.login + `","userGroup":"` + userGroup + `"}}`
}

// follow makes the group id follow userGroup and fails unless that is 200.
func (p *peopleFix) follow(t *testing.T, id, userGroup string) followAnswer {
	t.Helper()
	rec := p.do(t, "PATCH", "/api/groups/"+id, "admin", p.followBody(userGroup))
	if rec.Code != http.StatusOK {
		t.Fatalf("follow %s = %d %s", userGroup, rec.Code, rec.Body)
	}
	var out followAnswer
	unmarshal(t, rec, &out)
	return out
}

// syncNow is POST /api/groups/{id}/sync as the admin.
func (p *peopleFix) syncNow(t *testing.T, id string) *httptest.ResponseRecorder {
	t.Helper()
	return p.do(t, "POST", "/api/groups/"+id+"/sync", "admin", "")
}

// membersOf is the group id's members by username.
func (p *peopleFix) membersOf(t *testing.T, id string) []string {
	t.Helper()
	_, people, err := p.f.db.GroupMembersPage(id, "", -1)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, m := range people {
		out = append(out, m.Username)
	}
	slices.Sort(out)
	return out
}

type followsJSON struct {
	Provider  string     `json:"provider"`
	UserGroup string     `json:"userGroup"`
	Label     string     `json:"label"`
	SyncedAt  *time.Time `json:"syncedAt"`
	SyncError string     `json:"syncError"`
}

type syncJSON struct {
	Added     []string `json:"added"`
	Removed   []string `json:"removed"`
	Members   int      `json:"members"`
	SyncError string   `json:"syncError"`
}

type followAnswer struct {
	ID          string       `json:"id"`
	MemberCount int          `json:"memberCount"`
	Follows     *followsJSON `json:"follows"`
	Sync        *syncJSON    `json:"sync"`
}

// readFollows is the group id's follows as GET /api/groups/{id} and the
// list each answer it.
func (p *peopleFix) readFollows(t *testing.T, id string) *followsJSON {
	t.Helper()
	var one followAnswer
	unmarshal(t, p.do(t, "GET", "/api/groups/"+id, "admin", ""), &one)
	var list struct{ Groups []followAnswer }
	unmarshal(t, p.do(t, "GET", "/api/groups", "admin", ""), &list)
	for _, g := range list.Groups {
		if g.ID == id {
			if !reflect.DeepEqual(g.Follows, one.Follows) {
				t.Fatalf("the list's follows %+v differ from the group's %+v", g.Follows, one.Follows)
			}
			return one.Follows
		}
	}
	t.Fatalf("the list lacks the group %s", id)
	return nil
}

// wantSync fails unless rec is 200 with the added and removed people.
func wantSync(t *testing.T, what string, rec *httptest.ResponseRecorder, added, removed []string, members int) syncJSON {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("%s = %d %s", what, rec.Code, rec.Body)
	}
	var out syncJSON
	unmarshal(t, rec, &out)
	if !slices.Equal(out.Added, added) || !slices.Equal(out.Removed, removed) || out.Members != members || out.SyncError != "" {
		t.Fatalf("%s = %+v, want added %v, removed %v, %d members", what, out, added, removed, members)
	}
	return out
}

func TestUserGroupsListForTheLinkPicker(t *testing.T) {
	p, _ := newFollowFix(t)
	p.fake.AddUserGroup(slacktest.Team, "S2", "design", "Design", bob.ID)
	rec := p.do(t, "GET", "/api/login-providers/"+p.login+"/usergroups", "admin", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}
	if got := rec.Body.String(); !strings.Contains(got, `"userGroups":[{"id":"T1/S2","handle":"design","name":"Design","members":1},{"id":"T1/S1","handle":"eng","name":"Engineering","members":3}]`) ||
		strings.Contains(got, "unavailable") {
		t.Fatalf("list = %s", got)
	}
	wantCode(t, "the list asked by someone else", p.do(t, "GET", "/api/login-providers/"+p.login+"/usergroups", "bob", ""), http.StatusForbidden, "")
	wantCode(t, "an unknown login's list", p.do(t, "GET", "/api/login-providers/0123456789abcdef/usergroups", "admin", ""), http.StatusNotFound, "not-found")
}

func TestAFreeWorkspaceSaysPlan(t *testing.T) {
	p, eng := newFollowFix(t)
	p.fake.SetPlan("free")
	rec := p.do(t, "GET", "/api/login-providers/"+p.login+"/usergroups", "admin", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `{"unavailable":"plan","userGroups":[]}`) {
		t.Fatalf("list on a free plan = %d %s", rec.Code, rec.Body)
	}
	rec = p.do(t, "PATCH", "/api/groups/"+eng.ID, "admin", p.followBody("T1/S1"))
	wantCode(t, "following on a free plan", rec, http.StatusConflict, "no-user-groups")
	if !strings.Contains(rec.Body.String(), `"unavailable":"plan"`) {
		t.Fatalf("the refusal = %s", rec.Body)
	}
	if p.readFollows(t, eng.ID) != nil {
		t.Fatal("a refused follow linked the group")
	}
}

func TestAnOldInstallSaysScope(t *testing.T) {
	p, eng := newFollowFix(t)
	p.fake.SetScopes("users:read", "users:read.email", "chat:write", "team:read")
	rec := p.do(t, "GET", "/api/login-providers/"+p.login+"/usergroups", "admin", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `{"unavailable":"scope","userGroups":[]}`) {
		t.Fatalf("list without the scope = %d %s", rec.Code, rec.Body)
	}
	// A group that already follows records the scope on Sync now and keeps
	// its members.
	p.fake.SetScopes(slacktest.DefaultScopes...)
	p.follow(t, eng.ID, "T1/S1")
	p.fake.SetScopes("users:read", "users:read.email", "chat:write", "team:read")
	rec = p.syncNow(t, eng.ID)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"syncError":"scope"`) {
		t.Fatalf("sync without the scope = %d %s", rec.Code, rec.Body)
	}
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "carol"}) {
		t.Fatalf("members after a refused sync = %v", got)
	}
	if f := p.readFollows(t, eng.ID); f == nil || f.SyncError != "scope" || f.SyncedAt == nil {
		t.Fatalf("follows = %+v, want the scope recorded and the last sync kept", f)
	}
}

func TestFollowingSetsTheMembersAtOnce(t *testing.T) {
	p, eng := newFollowFix(t)
	out := p.follow(t, eng.ID, "T1/S1")
	if out.Sync == nil || !slices.Equal(out.Sync.Added, []string{"bob", "carol"}) || len(out.Sync.Removed) != 0 || out.Sync.Members != 2 {
		t.Fatalf("the follow's sync = %+v", out.Sync)
	}
	if out.Follows == nil || out.Follows.Provider != p.login || out.Follows.UserGroup != "T1/S1" || out.Follows.Label != "@eng" ||
		out.Follows.SyncedAt == nil || out.Follows.SyncError != "" || out.MemberCount != 2 {
		t.Fatalf("the followed group = %+v %+v", out, out.Follows)
	}
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "carol"}) {
		t.Fatalf("members = %v", got)
	}
	if f := p.readFollows(t, eng.ID); f == nil || f.Label != "@eng" {
		t.Fatalf("the group reads follows %+v", f)
	}
}

// A group holding members added by hand may follow: they are replaced by
// the user group's at once.
func TestAGroupWithHandMembersFollowsAndTheyAreReplaced(t *testing.T) {
	p, _ := newFollowFix(t)
	p.fake.AddUserGroup(slacktest.Team, "S2", "leads", "Leads", bob.ID)
	out := p.follow(t, p.ops.ID, "T1/S2")
	if out.Sync == nil || !slices.Equal(out.Sync.Added, []string{"bob"}) || !slices.Equal(out.Sync.Removed, []string{"carol", "dave"}) {
		t.Fatalf("the follow's sync = %+v", out.Sync)
	}
	if got := p.membersOf(t, p.ops.ID); !slices.Equal(got, []string{"bob"}) {
		t.Fatalf("members = %v", got)
	}
}

func TestSyncNowAddsAndRemoves(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	if err := p.f.db.BindIdentity(metadb.Identity{ProviderID: p.login, Subject: boss.ID, Username: "dave"}, false, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", bob.ID, boss.ID)
	wantSync(t, "sync now", p.syncNow(t, eng.ID), []string{"dave"}, []string{"carol"}, 2)
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "dave"}) {
		t.Fatalf("members = %v", got)
	}
	// A sync that changes nothing answers nothing added or removed.
	before := p.readFollows(t, eng.ID).SyncedAt
	time.Sleep(2 * time.Millisecond)
	wantSync(t, "a second sync", p.syncNow(t, eng.ID), []string{}, []string{}, 2)
	if after := p.readFollows(t, eng.ID).SyncedAt; after == nil || !after.After(*before) {
		t.Fatalf("syncedAt %v after %v", after, before)
	}
	wantCode(t, "sync now asked by someone else", p.do(t, "POST", "/api/groups/"+eng.ID+"/sync", "bob", ""), http.StatusForbidden, "")
	wantCode(t, "sync now of a group following nothing", p.syncNow(t, p.design.ID), http.StatusConflict, "conflict")
	wantCode(t, "sync now of no group", p.syncNow(t, "0123456789abcdef"), http.StatusNotFound, "not-found")
}

// A user group renamed in the directory keeps its group's follow, and the
// sync takes on its new handle.
func TestASyncTakesTheUserGroupsNewHandle(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	if got := p.readFollows(t, eng.ID).Label; got != "@eng" {
		t.Fatalf("the label after following = %q, want @eng", got)
	}
	p.fake.AddUserGroup(slacktest.Team, "S1", "engineering", "Engineering", anna.ID, bob.ID, guest.ID)
	wantSync(t, "sync now after the rename", p.syncNow(t, eng.ID), []string{}, []string{}, 2)
	if got := p.readFollows(t, eng.ID).Label; got != "@engineering" {
		t.Fatalf("the label after the rename's sync = %q, want @engineering", got)
	}
}

// A sync that cannot record the user group's new handle records that it
// did not work before it answers.
func TestAFailedRelabelIsRecordedOnTheGroup(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	execRaw(t, p.f.dir, `CREATE TRIGGER no_relabel BEFORE UPDATE OF external_label ON groups
		BEGIN SELECT RAISE(ABORT, 'no relabel'); END`)
	p.fake.AddUserGroup(slacktest.Team, "S1", "engineering", "Engineering", anna.ID, bob.ID, guest.ID)
	if rec := p.syncNow(t, eng.ID); rec.Code != http.StatusInternalServerError {
		t.Fatalf("sync now with the relabel failing = %d %s, want 500", rec.Code, rec.Body)
	}
	if got := p.readFollows(t, eng.ID); got.SyncError != groupSyncUnavailable || got.Label != "@eng" {
		t.Fatalf("follows after the failed relabel = %+v, want syncError %q and the old label", got, groupSyncUnavailable)
	}
}

func TestMembersWithoutAnAccountAreLeftOut(t *testing.T) {
	p, eng := newFollowFix(t)
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", "U7", guest.ID, bob.ID, boss.ID)
	out := p.follow(t, eng.ID, "T1/S1")
	if out.Sync == nil || !slices.Equal(out.Sync.Added, []string{"bob"}) || out.Sync.Members != 1 {
		t.Fatalf("the follow's sync = %+v", out.Sync)
	}
	// A bound account whose sign-in is off, or that is suspended, is still a
	// member: membership is about who they are.
	off := true
	if _, err := p.f.db.UpdateUser("bob", metadb.Settings{Disabled: &off}); err != nil {
		t.Fatal(err)
	}
	wantSync(t, "sync with bob suspended", p.syncNow(t, eng.ID), []string{}, []string{}, 1)
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob"}) {
		t.Fatalf("members = %v", got)
	}
}

func TestHandEditsAreRefusedWhileFollowing(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	for _, c := range []struct{ method, who string }{{"PUT", "erin"}, {"DELETE", "bob"}} {
		rec := p.do(t, c.method, "/api/groups/"+eng.ID+"/members/"+c.who, "admin", "")
		wantCode(t, c.method+" on a followed group", rec, http.StatusConflict, "not-allowed")
		if want := "This group follows a user group in " + providerLabel + "; change its members there."; errMessage(t, rec.Body.String()) != want {
			t.Fatalf("%s answers %q, want %q", c.method, errMessage(t, rec.Body.String()), want)
		}
		if strings.Contains(rec.Body.String(), "Slack") {
			t.Fatalf("the refusal names Slack rather than the login: %s", rec.Body)
		}
	}
	rec := p.do(t, "PATCH", "/api/users/erin", "admin", `{"groups":["`+eng.ID+`"]}`)
	wantCode(t, "an account edit joining the followed group", rec, http.StatusConflict, "not-allowed")
	if !strings.Contains(errMessage(t, rec.Body.String()), providerLabel) {
		t.Fatalf("the account edit's refusal = %s", rec.Body)
	}
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "carol"}) {
		t.Fatalf("members after refused edits = %v", got)
	}
}

func TestUnlinkingKeepsTheMembers(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	rec := p.do(t, "PATCH", "/api/groups/"+eng.ID, "admin", `{"follows":null}`)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"follows"`) {
		t.Fatalf("unlink = %d %s", rec.Code, rec.Body)
	}
	if p.readFollows(t, eng.ID) != nil {
		t.Fatal("the group still follows")
	}
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "carol"}) {
		t.Fatalf("members after unlinking = %v", got)
	}
	if rec := p.do(t, "PUT", "/api/groups/"+eng.ID+"/members/erin", "admin", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("a hand edit after unlinking = %d %s", rec.Code, rec.Body)
	}
	for _, body := range []string{`{"follows":{"provider":"` + p.login + `"}}`, `{"follows":{"provider":"` + p.login + `","userGroup":"T1/S1","x":1}}`, `{"follows":7}`} {
		if rec := p.do(t, "PATCH", "/api/groups/"+eng.ID, "admin", body); rec.Code != http.StatusBadRequest {
			t.Fatalf("PATCH %s = %d %s", body, rec.Code, rec.Body)
		}
	}
}

func TestTheBuiltinGroupCannotFollow(t *testing.T) {
	p, _ := newFollowFix(t)
	rec := p.do(t, "PATCH", "/api/groups/"+metadb.EveryoneID, "admin", p.followBody("T1/S1"))
	wantCode(t, "Everyone following", rec, http.StatusConflict, "builtin-group")
	if p.readFollows(t, metadb.EveryoneID) != nil {
		t.Fatal("Everyone follows")
	}
}

// Following is refused for a login that is off, and for a user group the
// login's listing does not hold; nothing is written either way.
func TestFollowingNeedsALoginThatIsOnAndAListedUserGroup(t *testing.T) {
	p, eng := newFollowFix(t)
	wantCode(t, "a user group the listing lacks", p.do(t, "PATCH", "/api/groups/"+eng.ID, "admin", p.followBody("T1/S404")), http.StatusNotFound, "not-found")
	wantCode(t, "an id that cannot be a user group's", p.do(t, "PATCH", "/api/groups/"+eng.ID, "admin", p.followBody("S1")), http.StatusNotFound, "not-found")
	wantCode(t, "an unknown login", p.do(t, "PATCH", "/api/groups/"+eng.ID, "admin",
		`{"follows":{"provider":"0123456789abcdef","userGroup":"T1/S1"}}`), http.StatusNotFound, "not-found")
	if _, err := p.f.db.SetProviderEnabled(p.login, false, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "a login that is off", p.do(t, "PATCH", "/api/groups/"+eng.ID, "admin", p.followBody("T1/S1")), http.StatusConflict, "provider-not-ready")
	wantCode(t, "the list of a login that is off", p.do(t, "GET", "/api/login-providers/"+p.login+"/usergroups", "admin", ""),
		http.StatusConflict, "provider-not-ready")
	if p.readFollows(t, eng.ID) != nil || len(p.membersOf(t, eng.ID)) != 0 {
		t.Fatal("a refused follow wrote something")
	}
}

func TestAGoneUserGroupKeepsItsMembers(t *testing.T) {
	for _, c := range []struct {
		what string
		gone func(*slacktest.Fake)
	}{
		{"deleted", func(f *slacktest.Fake) { f.RemoveUserGroup("S1") }},
		{"disabled, so left out of the listing", func(f *slacktest.Fake) { f.DisableUserGroup("S1") }},
		{"refused by usergroups.users.list", func(f *slacktest.Fake) { f.Refuse("usergroups.users.list", "no_such_subteam") }},
	} {
		t.Run(c.what, func(t *testing.T) {
			p, eng := newFollowFix(t)
			p.follow(t, eng.ID, "T1/S1")
			c.gone(p.fake)
			rec := p.syncNow(t, eng.ID)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"syncError":"gone"`) {
				t.Fatalf("sync of a gone user group = %d %s", rec.Code, rec.Body)
			}
			if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "carol"}) {
				t.Fatalf("members = %v", got)
			}
			if f := p.readFollows(t, eng.ID); f == nil || f.SyncError != "gone" || f.SyncedAt == nil {
				t.Fatalf("follows = %+v", f)
			}
		})
	}
}

// A user group still listed that holds nobody is believed: its group is
// emptied.
func TestAnEmptyUserGroupStillListedIsWritten(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering")
	wantSync(t, "sync of an empty user group", p.syncNow(t, eng.ID), []string{}, []string{"bob", "carol"}, 0)
	if got := p.membersOf(t, eng.ID); len(got) != 0 {
		t.Fatalf("members = %v", got)
	}
}

// Slack unreachable or rate-limited keeps the members, records unavailable
// and answers 503, with Retry-After when Slack named one.
func TestAnUnreachableDirectoryKeepsTheMembers(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering")
	p.fake.RateLimit("usergroups.users.list", 1, 7*time.Second)
	rec := p.syncNow(t, eng.ID)
	wantCode(t, "a rate-limited sync", rec, http.StatusServiceUnavailable, "provider-unavailable")
	if rec.Header().Get("Retry-After") != "7" {
		t.Fatalf("Retry-After = %q", rec.Header().Get("Retry-After"))
	}
	p.fake.Down(true)
	rec = p.syncNow(t, eng.ID)
	wantCode(t, "a sync with the directory down", rec, http.StatusServiceUnavailable, "provider-unavailable")
	if rec.Header().Get("Retry-After") != "" {
		t.Fatalf("Retry-After = %q with none named", rec.Header().Get("Retry-After"))
	}
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "carol"}) {
		t.Fatalf("members = %v", got)
	}
	if f := p.readFollows(t, eng.ID); f == nil || f.SyncError != "unavailable" {
		t.Fatalf("follows = %+v", f)
	}
}

// The picker's list is bounded: a directory that does not answer is 503,
// not a request held open.
func TestTheUserGroupListIsBounded(t *testing.T) {
	p, eng := newFollowFix(t)
	p.f.hd.groupCallBudget = 50 * time.Millisecond
	p.fake.Slow(5 * time.Second)
	began := time.Now()
	wantCode(t, "a list from a slow directory", p.do(t, "GET", "/api/login-providers/"+p.login+"/usergroups", "admin", ""),
		http.StatusServiceUnavailable, "provider-unavailable")
	wantCode(t, "a follow through a slow directory", p.do(t, "PATCH", "/api/groups/"+eng.ID, "admin", p.followBody("T1/S1")),
		http.StatusServiceUnavailable, "provider-unavailable")
	if d := time.Since(began); d > 3*time.Second {
		t.Fatalf("the two requests took %v", d)
	}
	if p.readFollows(t, eng.ID) != nil {
		t.Fatal("a follow that could not read the listing linked the group")
	}
}

// An organisation-wide user group is listed under the first ticked
// workspace that lists it: a follow stored under one workspace still
// resolves once another lists it, and its members are asked of that one.
func TestAStoredFollowResolvesUnderAnotherWorkspace(t *testing.T) {
	s, _ := syncFlow(t)
	p := &peopleFix{f: s.f, fake: s.fake, login: s.id, tok: map[string]string{"admin": testToken}}
	eng := p.group(t, "Eng")
	p.fake.SetEnterprise("E1", "T1", "T2")
	setTenants := func(ids ...string) {
		var ts []metadb.LoginTenant
		for _, id := range ids {
			ts = append(ts, metadb.LoginTenant{ID: id, Label: id})
		}
		if err := p.f.db.SetProviderCredentials(p.login, slacktest.ClientID, providerLabel, "E1", ts,
			metadb.ProviderSecrets{ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken}, "", time.Now()); err != nil {
			t.Fatal(err)
		}
		p.f.hd.logins.forget(p.login)
	}
	setTenants("T1", "T2")
	person(t, p.f, p.login, "bob", bob.ID, false)
	person(t, p.f, p.login, "erin", "W1", false)
	p.fake.AddUserGroup("E1", "S9", "all", "Everyone at the company", bob.ID)
	out := p.follow(t, eng.ID, "T1/S9")
	if out.Follows == nil || out.Follows.UserGroup != "T1/S9" || !slices.Equal(out.Sync.Added, []string{"bob"}) {
		t.Fatalf("follow = %+v %+v", out.Follows, out.Sync)
	}
	setTenants("T2")
	p.fake.AddUserGroup("E1", "S9", "all", "Everyone at the company", bob.ID, "W1")
	wantSync(t, "sync once T2 lists it", p.syncNow(t, eng.ID), []string{"erin"}, []string{}, 2)
	if f := p.readFollows(t, eng.ID); f == nil || f.UserGroup != "T1/S9" || f.SyncError != "" {
		t.Fatalf("follows = %+v", f)
	}
	// Following it again names the stored link, not a new one, so the last
	// sync stays.
	again := p.follow(t, eng.ID, "T2/S9")
	if again.Follows == nil || again.Follows.UserGroup != "T1/S9" {
		t.Fatalf("following again = %+v", again.Follows)
	}
}

// One account deleted between the mapping and the write does not fail the
// group: the sync maps again once.
func TestAVanishedAccountDoesNotFailTheGroup(t *testing.T) {
	p, eng := newFollowFix(t)
	if err := p.f.db.BindIdentity(metadb.Identity{ProviderID: p.login, Subject: boss.ID, Username: "dave"}, false, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", bob.ID, boss.ID)
	writes := 0
	p.f.hd.groupSyncHook = func(step string) {
		if step != "write" {
			return
		}
		if writes++; writes == 1 {
			if err := p.f.db.DeleteUser("dave"); err != nil {
				t.Error(err)
			}
		}
	}
	out := p.follow(t, eng.ID, "T1/S1")
	if out.Sync == nil || !slices.Equal(out.Sync.Added, []string{"bob"}) || out.Sync.SyncError != "" || writes != 2 {
		t.Fatalf("the follow's sync = %+v after %d writes", out.Sync, writes)
	}
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob"}) {
		t.Fatalf("members = %v", got)
	}
}

func TestTheDailySyncUpdatesFollowingGroups(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", bob.ID)
	run := p.f.hd.syncProvider(context.Background(), p.login, time.Now())
	if !run.Complete || run.Error != "" {
		t.Fatalf("run = %+v", run)
	}
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob"}) {
		t.Fatalf("members after the daily sync = %v", got)
	}
	// A user group that left the listing keeps its members and is recorded
	// gone by the daily sync as well.
	p.fake.RemoveUserGroup("S1")
	run = p.f.hd.syncProvider(context.Background(), p.login, time.Now().Add(time.Hour))
	if !run.Complete || run.Error != "" {
		t.Fatalf("run = %+v", run)
	}
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob"}) {
		t.Fatalf("members after the user group went = %v", got)
	}
	if f := p.readFollows(t, eng.ID); f == nil || f.SyncError != "gone" {
		t.Fatalf("follows = %+v", f)
	}
}

func TestRemovingAMemberEndsTheirGroupAccess(t *testing.T) {
	p, eng := newFollowFix(t)
	// alice, the share's owner, is boss at the login and in the user group,
	// so she sees the group she shares with.
	if err := p.f.db.BindIdentity(metadb.Identity{ProviderID: p.login, Subject: boss.ID, Username: "alice"}, false, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", anna.ID, bob.ID, boss.ID)
	p.follow(t, eng.ID, "T1/S1")
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"group","name":"`+eng.ID+`"}]}`)); !slices.Equal(got, []string{eng.ID + " added"}) {
		t.Fatalf("grant = %v", got)
	}
	share := "/api/shares/" + p.share
	if rec := p.do(t, "GET", share, "bob", ""); rec.Code != http.StatusOK {
		t.Fatalf("bob's open through the group = %d %s", rec.Code, rec.Body)
	}
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", anna.ID, boss.ID)
	wantSync(t, "sync now", p.syncNow(t, eng.ID), []string{}, []string{"bob"}, 2)
	if rec := p.do(t, "GET", share, "bob", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("bob's open after the sync removed him = %d %s", rec.Code, rec.Body)
	}
	if rec := p.do(t, "GET", share, "carol", ""); rec.Code != http.StatusOK {
		t.Fatalf("carol's open = %d %s", rec.Code, rec.Body)
	}
}

// stubGroups is a directory's user groups as a test sets them: the people
// of every user group asked about.
type stubGroups struct{ people []string }

func (s stubGroups) UserGroups(context.Context, []string) ([]companylogin.UserGroup, error) {
	return nil, nil
}

func (s stubGroups) UserGroupMembers(context.Context, string, string) ([]string, error) {
	return s.people, nil
}

// No people for a user group the listing counts members in is doubted, not
// written; no people for one the listing counts none in is believed.
func TestAnEmptyAnswerIsBelievedOnlyWhenTheListingCountsNone(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	login, err := p.f.db.LoginProvider(p.login)
	if err != nil {
		t.Fatal(err)
	}
	g, err := p.f.db.Group(eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	listed := func(members int) []companylogin.UserGroup {
		return []companylogin.UserGroup{{ID: "S1", Tenant: slacktest.Team, Handle: "eng", Members: members}}
	}
	res := p.f.hd.syncFollowed(context.Background(), login, stubGroups{people: []string{}}, listed(3), nil, g, time.Now())
	if res.err != nil || res.out.SyncError != groupSyncUnavailable {
		t.Fatalf("an empty answer for a counted user group = %+v", res)
	}
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "carol"}) {
		t.Fatalf("members = %v", got)
	}
	if f := p.readFollows(t, eng.ID); f == nil || f.SyncError != groupSyncUnavailable {
		t.Fatalf("follows = %+v", f)
	}
	res = p.f.hd.syncFollowed(context.Background(), login, stubGroups{people: []string{}}, listed(0), nil, g, time.Now())
	if res.err != nil || res.out.SyncError != "" || !slices.Equal(res.out.Removed, []string{"bob", "carol"}) {
		t.Fatalf("an empty answer for an empty user group = %+v", res)
	}
	if got := p.membersOf(t, eng.ID); len(got) != 0 {
		t.Fatalf("members = %v", got)
	}
}

// A daily run that read part of the directory, or that a guard stopped,
// syncs no group: the members, the last sync and its error stay as they
// were.
func TestAGuardedOrIncompleteRunSyncsNoGroup(t *testing.T) {
	for _, c := range []struct {
		what, runErr string
		setUp        func(*testing.T, *peopleFix)
	}{
		{"a failed page", syncErrUnreachable, func(t *testing.T, p *peopleFix) { p.fake.FailPage("users.list", 1) }},
		{"too many leavers", syncErrTooManyLeavers, func(t *testing.T, p *peopleFix) {
			for i := range 10 {
				person(t, p.f, p.login, fmt.Sprintf("gone%d", i), fmt.Sprintf("UX%d", i), true)
			}
		}},
		{"no member listed", syncErrNoMembers, func(t *testing.T, p *peopleFix) {
			other := slacktest.New(t)
			other.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", anna.ID)
			clock := p.f.hd.logins.clock
			p.f.hd.logins = newLoginRegistry(p.f.db, other.Endpoints())
			p.f.hd.logins.clock = clock
		}},
	} {
		t.Run(c.what, func(t *testing.T) {
			p, eng := newFollowFix(t)
			p.follow(t, eng.ID, "T1/S1")
			before := p.readFollows(t, eng.ID)
			p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", anna.ID)
			c.setUp(t, p)
			run := p.f.hd.syncProvider(context.Background(), p.login, time.Now().Add(time.Hour))
			if run.Error != c.runErr {
				t.Fatalf("run = %+v, want error %q", run, c.runErr)
			}
			if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "carol"}) {
				t.Fatalf("members = %v", got)
			}
			if after := p.readFollows(t, eng.ID); !reflect.DeepEqual(after, before) {
				t.Fatalf("follows %+v became %+v", before, after)
			}
		})
	}
}

// A group listed by the daily sync and followed to another user group
// before its turn is skipped: nothing the old link's answer says is
// written on it.
func TestAStaleSnapshotWritesNothingOnARelinkedGroup(t *testing.T) {
	p, eng := newFollowFix(t)
	p.fake.AddUserGroup(slacktest.Team, "S2", "ops", "Operations", bob.ID)
	p.follow(t, eng.ID, "T1/S1")
	p.fake.RemoveUserGroup("S1")
	relinked := false
	p.f.hd.groupSyncHook = func(step string) {
		if step == "claim" && !relinked {
			relinked = true
			if err := p.f.db.FollowUserGroup(eng.ID, p.login, "T1/S2", "@ops"); err != nil {
				t.Error(err)
			}
		}
	}
	run := p.f.hd.syncProvider(context.Background(), p.login, time.Now().Add(time.Hour))
	if !run.Complete || run.Error != "" || !relinked {
		t.Fatalf("run = %+v, relinked %v", run, relinked)
	}
	if f := p.readFollows(t, eng.ID); f == nil || f.UserGroup != "T1/S2" || f.SyncError != "" || f.SyncedAt != nil {
		t.Fatalf("follows = %+v, want the new link untouched", f)
	}
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "carol"}) {
		t.Fatalf("members = %v", got)
	}
}

// A person bound at another company login under the same user id is not
// the user group's person at this one.
func TestASubjectBoundAtAnotherLoginIsNotAMember(t *testing.T) {
	p, eng := newFollowFix(t)
	raw := groupsRaw(t, p.f.dir)
	if _, err := raw.Exec(`INSERT INTO login_providers(id, kind, label, issuer, default_quota_bytes, created_at)
		VALUES('0123456789abcdef', 'slack', 'Other', 'https://slack.com', 0, 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO user_identities(provider_id, subject, username, bound_at) VALUES('0123456789abcdef', ?, 'dave', 1)`,
		guest.ID); err != nil {
		t.Fatal(err)
	}
	out := p.follow(t, eng.ID, "T1/S1")
	if out.Sync == nil || !slices.Equal(out.Sync.Added, []string{"bob", "carol"}) {
		t.Fatalf("the follow's sync = %+v", out.Sync)
	}
}

// A follow or a Sync now while a sync of the group runs is refused, and
// changes nothing.
func TestASyncAlreadyRunningIsRefused(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	p.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", bob.ID)
	if !p.f.hd.syncs.claim(groupClaim(eng.ID)) {
		t.Fatal("the group is claimed already")
	}
	rec := p.syncNow(t, eng.ID)
	wantCode(t, "sync now during a sync", rec, http.StatusConflict, "conflict")
	if errMessage(t, rec.Body.String()) != "This group is being synced right now. Try again in a moment." {
		t.Fatalf("sync now during a sync = %s", rec.Body)
	}
	wantCode(t, "a follow during a sync", p.do(t, "PATCH", "/api/groups/"+eng.ID, "admin", p.followBody("T1/S1")), http.StatusConflict, "conflict")
	if got := p.membersOf(t, eng.ID); !slices.Equal(got, []string{"bob", "carol"}) {
		t.Fatalf("members = %v", got)
	}
	p.f.hd.syncs.release(groupClaim(eng.ID))
	wantSync(t, "sync now after", p.syncNow(t, eng.ID), []string{}, []string{"carol"}, 1)
}

// A web session follows and syncs only once elevated; the list, a read,
// needs no elevation.
func TestFollowingAndSyncNowNeedAnElevatedSession(t *testing.T) {
	p, eng := newFollowFix(t)
	web := p.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	wantCode(t, "an unelevated follow", p.f.req(t, "PATCH", "/api/groups/"+eng.ID, web, p.followBody("T1/S1")),
		http.StatusForbidden, "web-elevation-required")
	if p.readFollows(t, eng.ID) != nil {
		t.Fatal("an unelevated follow linked the group")
	}
	p.follow(t, eng.ID, "T1/S1")
	wantCode(t, "an unelevated sync now", p.f.req(t, "POST", "/api/groups/"+eng.ID+"/sync", web, ""),
		http.StatusForbidden, "web-elevation-required")
	if rec := p.f.req(t, "GET", "/api/login-providers/"+p.login+"/usergroups", web, ""); rec.Code != http.StatusOK {
		t.Fatalf("the list from an unelevated session = %d %s", rec.Code, rec.Body)
	}
}
