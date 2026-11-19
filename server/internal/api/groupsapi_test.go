package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

// groupsRaw opens the volume at dir for a statement the API has no route
// for: a grant, or a group's link to a company login.
func groupsRaw(t *testing.T, dir string) *sql.DB {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(dir, metadb.FileName)+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	return raw
}

func grantGenOf(t *testing.T, dir, share string) int {
	t.Helper()
	var gen int
	if err := groupsRaw(t, dir).QueryRow(`SELECT coalesce(grant_gen, 0) FROM shares WHERE id = ?`, share).Scan(&gen); err != nil {
		t.Fatal(err)
	}
	return gen
}

// groupJSON is a group as the routes answer it; MemberCount is how many
// accounts it holds in every answer, and only the single read adds the page
// of members (groupDetailJSON).
type groupJSON struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Builtin     string `json:"builtin"`
	Enabled     bool   `json:"enabled"`
	MemberCount int    `json:"memberCount"`
	ProviderID  string `json:"providerId"`
	ExternalID  string `json:"externalId"`
}

type groupDetailJSON struct {
	groupJSON
	Members []struct {
		Username    string `json:"username"`
		DisplayName string `json:"displayName"`
	} `json:"members"`
	NextCursor string `json:"nextCursor"`
}

func (g groupDetailJSON) names() []string {
	var out []string
	for _, m := range g.Members {
		out = append(out, m.Username)
	}
	return out
}

func listGroups(t *testing.T, p *peopleFix) []groupJSON {
	t.Helper()
	rec := p.do(t, "GET", "/api/groups", "admin", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/groups = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Groups []groupJSON `json:"groups"`
	}
	unmarshal(t, rec, &out)
	return out.Groups
}

func readGroup(t *testing.T, p *peopleFix, id, query string) groupDetailJSON {
	t.Helper()
	rec := p.do(t, "GET", "/api/groups/"+id+query, "admin", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/groups/%s = %d %s", id, rec.Code, rec.Body)
	}
	var out groupDetailJSON
	unmarshal(t, rec, &out)
	return out
}

// Every group route is for an administrator: a signed-in account that is
// not one is refused on each, and an anonymous caller is not signed in.
func TestGroupsAreAdminOnly(t *testing.T) {
	p := newPeopleFix(t)
	g := p.design.ID
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/api/groups", ""},
		{"POST", "/api/groups", `{"name":"Sales"}`},
		{"GET", "/api/groups/" + g, ""},
		{"PATCH", "/api/groups/" + g, `{"name":"Sales"}`},
		{"DELETE", "/api/groups/" + g, ""},
		{"PUT", "/api/groups/" + g + "/members/carol", ""},
		{"DELETE", "/api/groups/" + g + "/members/bob", ""},
	} {
		rec := p.do(t, c.method, c.path, "bob", c.body)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "admin only") {
			t.Errorf("%s %s by a member = %d %s, want 403 admin only", c.method, c.path, rec.Code, rec.Body)
		}
		if rec := doReq(t, p.f.h, c.method, c.path, "", c.body); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s with no token = %d %s, want 401", c.method, c.path, rec.Code, rec.Body)
		}
	}
	if gs, _ := p.f.db.Groups(); len(gs) != 3 {
		t.Fatalf("a refused call changed the groups: %d groups", len(gs))
	}
	if m, _ := p.f.db.GroupMembers(g); len(m) != 4 {
		t.Fatalf("a refused call changed Design's members: %v", m)
	}
}

// On a simple server none of the group routes exists, whoever asks.
func TestGroupRoutesAreOffOnASimpleServer(t *testing.T) {
	h, b := newTestAPIBackend(t)
	alice := seedUser(t, b.DB, "alice")
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/api/groups", ""},
		{"POST", "/api/groups", `{"name":"Sales"}`},
		{"GET", "/api/groups/abcdef0123456789", ""},
		{"PATCH", "/api/groups/abcdef0123456789", `{"name":"Sales"}`},
		{"DELETE", "/api/groups/abcdef0123456789", ""},
		{"PUT", "/api/groups/everyone/members/alice", ""},
		{"DELETE", "/api/groups/everyone/members/alice", ""},
	} {
		for who, tok := range map[string]string{"an admin": testToken, "a user": alice} {
			wantCode(t, c.method+" "+c.path+" by "+who, doReq(t, h, c.method, c.path, tok, c.body), http.StatusNotFound, "teams-off")
		}
	}
}

// An administrator creates a group (a name another group holds, ignoring
// case, is refused), reads the list with member counts and one group with
// its members, renames it and deletes it; an id that cannot be a group's is
// the ordinary not-found.
func TestCreateRenameDelete(t *testing.T) {
	p := newPeopleFix(t)
	rec := p.do(t, "POST", "/api/groups", "admin", `{"name":"  Sales "}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var made groupJSON
	unmarshal(t, rec, &made)
	if made.Name != "Sales" || !made.Enabled || made.Builtin != "" || made.MemberCount != 0 || len(made.ID) != 16 {
		t.Fatalf("the created group = %+v", made)
	}
	wantCode(t, "a name held in another case", p.do(t, "POST", "/api/groups", "admin", `{"name":"sALES"}`), http.StatusConflict, "group-exists")
	wantCode(t, "the name Everyone", p.do(t, "POST", "/api/groups", "admin", `{"name":"everyone"}`), http.StatusConflict, "group-exists")
	wantCode(t, "an empty name", p.do(t, "POST", "/api/groups", "admin", `{"name":" "}`), http.StatusBadRequest, "bad-name")
	wantCode(t, "a field it does not know", p.do(t, "POST", "/api/groups", "admin", `{"name":"X","color":"red"}`), http.StatusBadRequest, "")

	var names []string
	counts := map[string]int{}
	for _, g := range listGroups(t, p) {
		names = append(names, g.Name)
		counts[g.Name] = g.MemberCount
	}
	if !slices.Equal(names, []string{"Everyone", "Design", "Ops", "Sales"}) || counts["Design"] != 4 || counts["Ops"] != 2 || counts["Sales"] != 0 {
		t.Fatalf("the list = %v counts %v", names, counts)
	}
	one := readGroup(t, p, p.ops.ID, "")
	if one.Name != "Ops" || !slices.Equal(one.names(), []string{"carol", "dave"}) || one.MemberCount != 2 {
		t.Fatalf("the single read = %+v", one)
	}
	if one.Members[0].DisplayName == "" {
		t.Fatalf("a member without a display name: %+v", one.Members)
	}

	if rec := p.do(t, "PATCH", "/api/groups/"+made.ID, "admin", `{"name":"Sales team"}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"Sales team"`) {
		t.Fatalf("rename = %d %s", rec.Code, rec.Body)
	}
	wantCode(t, "a rename to a held name", p.do(t, "PATCH", "/api/groups/"+made.ID, "admin", `{"name":"design"}`), http.StatusConflict, "group-exists")
	wantCode(t, "a rename with nothing to change", p.do(t, "PATCH", "/api/groups/"+made.ID, "admin", `{}`), http.StatusBadRequest, "invalid")
	if rec := p.do(t, "DELETE", "/api/groups/"+made.ID, "admin", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body)
	}
	wantCode(t, "a deleted group", p.do(t, "GET", "/api/groups/"+made.ID, "admin", ""), http.StatusNotFound, "not-found")
	wantCode(t, "deleting it again", p.do(t, "DELETE", "/api/groups/"+made.ID, "admin", ""), http.StatusNotFound, "not-found")
	for _, id := range []string{"nope", "ABCDEF0123456789", "abcdef012345678", "abcdef0123456789", "%2e%2e", "a%2fb"} {
		wantCode(t, "the id "+id, p.do(t, "GET", "/api/groups/"+id, "admin", ""), http.StatusNotFound, "not-found")
		wantCode(t, "the id "+id+" renamed", p.do(t, "PATCH", "/api/groups/"+id, "admin", `{"name":"x"}`), http.StatusNotFound, "not-found")
		wantCode(t, "the id "+id+" deleted", p.do(t, "DELETE", "/api/groups/"+id, "admin", ""), http.StatusNotFound, "not-found")
	}
}

// Every answer that carries a group names its member count memberCount, and
// "members" is only the page of people on the single read.
func TestEveryGroupAnswerNamesTheCountMemberCount(t *testing.T) {
	p := newPeopleFix(t)
	created := p.do(t, "POST", "/api/groups", "admin", `{"name":"Sales"}`)
	var made groupJSON
	unmarshal(t, created, &made)
	for _, c := range []struct {
		what        string
		method, url string
		body        string
		wantMembers bool
	}{
		{"the list", "GET", "/api/groups", "", false},
		{"a rename", "PATCH", "/api/groups/" + made.ID, `{"name":"Sales team"}`, false},
		{"the Everyone switch", "PATCH", "/api/groups/everyone", `{"enabled":true}`, false},
		{"the single read", "GET", "/api/groups/" + p.ops.ID, "", true},
	} {
		rec := p.do(t, c.method, c.url, "admin", c.body)
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, `"memberCount":`) || strings.Contains(body, `"members":`) != c.wantMembers {
			t.Errorf("%s = %d %s; want memberCount, and members only on the single read", c.what, rec.Code, body)
		}
	}
	if body := created.Body.String(); !strings.Contains(body, `"memberCount":0`) || strings.Contains(body, `"members"`) {
		t.Errorf("the creation = %s; want memberCount and no members", body)
	}
}

// The switch is only on Everyone, which can be neither renamed nor deleted.
func TestEveryoneSwitchOnlyOnEveryone(t *testing.T) {
	p := newPeopleFix(t)
	wantCode(t, "a switch on a made group", p.do(t, "PATCH", "/api/groups/"+p.design.ID, "admin", `{"enabled":false}`), http.StatusBadRequest, "invalid")
	if g := readGroup(t, p, p.design.ID, ""); !g.Enabled {
		t.Fatal("a refused switch turned the group off")
	}
	every := readGroup(t, p, "everyone", "")
	if every.Builtin != "everyone" || every.Name != "Everyone" || every.Enabled {
		t.Fatalf("Everyone as a Teams server without it switched on reads %+v", every.groupJSON)
	}
	if rec := p.do(t, "PATCH", "/api/groups/everyone", "admin", `{"enabled":true}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Fatalf("switching Everyone on = %d %s", rec.Code, rec.Body)
	}
	if g, _ := p.f.db.Group("everyone"); !g.Enabled {
		t.Fatal("Everyone is still off")
	}
	if rec := p.do(t, "PATCH", "/api/groups/everyone", "admin", `{"enabled":false}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("switching Everyone off = %d %s", rec.Code, rec.Body)
	}
	wantCode(t, "renaming Everyone", p.do(t, "PATCH", "/api/groups/everyone", "admin", `{"name":"All"}`), http.StatusConflict, "builtin-group")
	wantCode(t, "renaming Everyone while switching it", p.do(t, "PATCH", "/api/groups/everyone", "admin", `{"name":"All","enabled":true}`), http.StatusConflict, "builtin-group")
	if g, _ := p.f.db.Group("everyone"); g.Enabled || g.Name != "Everyone" {
		t.Fatalf("a refused rename changed Everyone: %+v", g)
	}
	wantCode(t, "deleting Everyone", p.do(t, "DELETE", "/api/groups/everyone", "admin", ""), http.StatusConflict, "builtin-group")
}

// Members are added and removed by account name; unknown accounts are
// named in an answer an administrator may read, a group that follows a
// company login's refuses manual edits, and removing a member from a group
// that holds a grant takes the access away at once (grant_gen).
func TestMembersAddAndRemove(t *testing.T) {
	p := newPeopleFix(t)
	g := p.ops.ID
	path := func(name string) string { return "/api/groups/" + g + "/members/" + name }
	if rec := p.do(t, "PUT", path("bob"), "admin", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("add = %d %s", rec.Code, rec.Body)
	}
	if rec := p.do(t, "PUT", path("bob"), "admin", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("add again = %d %s", rec.Code, rec.Body)
	}
	if one := readGroup(t, p, g, ""); !slices.Equal(one.names(), []string{"bob", "carol", "dave"}) {
		t.Fatalf("Ops after adding bob = %v", one.names())
	}
	var by string
	if err := groupsRaw(t, p.f.dir).QueryRow(`SELECT added_by FROM group_members WHERE group_id = ? AND username = 'bob'`, g).Scan(&by); err != nil || by != metadb.DefaultAdminName {
		t.Fatalf("bob was added by %q, %v; want the acting admin", by, err)
	}
	wantCode(t, "an unknown account", p.do(t, "PUT", path("nobody"), "admin", ""), http.StatusNotFound, "user-not-found")
	wantCode(t, "a name that cannot be an account", p.do(t, "PUT", path("A%2Fb"), "admin", ""), http.StatusNotFound, "user-not-found")
	wantCode(t, "removing an unknown account", p.do(t, "DELETE", path("nobody"), "admin", ""), http.StatusNotFound, "user-not-found")
	wantCode(t, "an unknown group", p.do(t, "PUT", "/api/groups/abcdef0123456789/members/bob", "admin", ""), http.StatusNotFound, "not-found")
	wantCode(t, "an unknown group on removal", p.do(t, "DELETE", "/api/groups/abcdef0123456789/members/bob", "admin", ""), http.StatusNotFound, "not-found")

	// Ops holds a grant on alice's share; carol leaves and the generation moves.
	if _, err := groupsRaw(t, p.f.dir).Exec(`INSERT INTO share_group_grants(share_id, group_id, can_add, can_edit, can_delete, can_share, granted_by, granted_at)
		VALUES(?, ?, 0, 0, 0, 0, 'alice', 1)`, p.share, g); err != nil {
		t.Fatal(err)
	}
	before := grantGenOf(t, p.f.dir, p.share)
	if rec := p.do(t, "DELETE", path("carol"), "admin", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("remove = %d %s", rec.Code, rec.Body)
	}
	if got := grantGenOf(t, p.f.dir, p.share); got != before+1 {
		t.Fatalf("grant_gen after a member left a group holding a grant = %d, want %d", got, before+1)
	}
	if rec := p.do(t, "DELETE", path("carol"), "admin", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("remove a non-member = %d %s", rec.Code, rec.Body)
	}
	if got := grantGenOf(t, p.f.dir, p.share); got != before+1 {
		t.Fatalf("grant_gen after removing a non-member = %d, want %d", got, before+1)
	}
	if one := readGroup(t, p, g, ""); !slices.Equal(one.names(), []string{"bob", "dave"}) {
		t.Fatalf("Ops after removing carol = %v", one.names())
	}
	// An administrator may leave a group: they see everyone regardless.
	if rec := p.do(t, "PUT", path(metadb.DefaultAdminName), "admin", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("an admin joining = %d %s", rec.Code, rec.Body)
	}
	if rec := p.do(t, "DELETE", path(metadb.DefaultAdminName), "admin", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("an admin leaving = %d %s", rec.Code, rec.Body)
	}

	// A group that follows a company login's refuses manual edits.
	if _, err := groupsRaw(t, p.f.dir).Exec(`UPDATE groups SET provider_id = ?, external_id = 'S1' WHERE id = ?`, p.login, g); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ method, who string }{{"PUT", "erin"}, {"DELETE", "dave"}} {
		wantCode(t, c.method+" on a followed group", p.do(t, c.method, path(c.who), "admin", ""), http.StatusConflict, "not-allowed")
	}
	if one := readGroup(t, p, g, ""); one.ProviderID != p.login || one.ExternalID != "S1" || !slices.Equal(one.names(), []string{"bob", "dave"}) {
		t.Fatalf("the followed group reads %+v %v", one.groupJSON, one.names())
	}
}

// The member list of one group is a page: limit and cursor walk it, the
// default is bounded and the count is the whole.
func TestAGroupsMembersArePaged(t *testing.T) {
	p := newPeopleFix(t)
	var all []string
	for i := range 7 {
		name := fmt.Sprintf("member%d", i)
		seedUser(t, p.f.db, name)
		if rec := p.do(t, "PUT", "/api/groups/"+p.ops.ID+"/members/"+name, "admin", ""); rec.Code != http.StatusNoContent {
			t.Fatalf("add %s = %d %s", name, rec.Code, rec.Body)
		}
		all = append(all, name)
	}
	var got []string
	cursor := ""
	pages := 0
	for {
		q := "?limit=4"
		if cursor != "" {
			q += "&after=" + cursor
		}
		one := readGroup(t, p, p.ops.ID, q)
		if one.MemberCount != 9 || len(one.Members) > 4 {
			t.Fatalf("a page = %d members of %d", len(one.Members), one.MemberCount)
		}
		got = append(got, one.names()...)
		pages++
		if cursor = one.NextCursor; cursor == "" {
			break
		}
	}
	want := append([]string{"carol", "dave"}, all...)
	if pages != 3 || !slices.Equal(got, want) {
		t.Fatalf("%d pages gave %v, want %v", pages, got, want)
	}
	wantCode(t, "a bad limit is ignored, a cursor naming no one is the start", p.do(t, "GET", "/api/groups/"+p.ops.ID+"?limit=x&after=%00", "admin", ""), http.StatusOK, "")
}

func userGroups(t *testing.T, p *peopleFix, name string) []string {
	t.Helper()
	gs, err := p.f.db.GroupsOf(name)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, g := range gs {
		ids = append(ids, g.ID)
	}
	slices.Sort(ids)
	return ids
}

// The users form picks groups: create and edit take "groups" (exactly the
// account's groups, replacing the defaults), the admin's account answers
// list them, a field naming no group is the ordinary not-found, and on a
// simple server the field is refused.
func TestAUserFormSetsGroups(t *testing.T) {
	p := newPeopleFix(t)
	rec := p.do(t, "POST", "/api/users", "admin", `{"username":"frank","quotaBytes":0,"groups":["`+p.ops.ID+`"]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var made struct {
		User struct {
			Groups []string `json:"groups"`
		} `json:"user"`
	}
	unmarshal(t, rec, &made)
	if !slices.Equal(made.User.Groups, []string{p.ops.ID}) || !slices.Equal(userGroups(t, p, "frank"), []string{p.ops.ID}) {
		t.Fatalf("frank's groups = %v in the answer, %v stored; want Ops only, not Everyone", made.User.Groups, userGroups(t, p, "frank"))
	}
	var by string
	if err := groupsRaw(t, p.f.dir).QueryRow(`SELECT added_by FROM group_members WHERE group_id = ? AND username = 'frank'`, p.ops.ID).Scan(&by); err != nil || by != metadb.DefaultAdminName {
		t.Fatalf("frank was added by %q, %v; want the acting admin", by, err)
	}

	edit := func(body string) *httptest.ResponseRecorder {
		return p.do(t, "PATCH", "/api/users/frank", "admin", body)
	}
	if rec := edit(`{"groups":["` + p.design.ID + `","` + p.design.ID + `","everyone"]}`); rec.Code != http.StatusOK {
		t.Fatalf("edit = %d %s", rec.Code, rec.Body)
	}
	if got := userGroups(t, p, "frank"); !slices.Equal(got, []string{p.design.ID, "everyone"}) && !slices.Equal(got, []string{"everyone", p.design.ID}) {
		t.Fatalf("frank's groups after the edit = %v", got)
	}
	if err := groupsRaw(t, p.f.dir).QueryRow(`SELECT added_by FROM group_members WHERE group_id = ? AND username = 'frank'`, p.design.ID).Scan(&by); err != nil || by != metadb.DefaultAdminName {
		t.Fatalf("frank's Design membership was added by %q, %v", by, err)
	}
	if rec := edit(`{"groups":[]}`); rec.Code != http.StatusOK || len(userGroups(t, p, "frank")) != 0 {
		t.Fatalf("emptying the groups = %d %s, groups %v", rec.Code, rec.Body, userGroups(t, p, "frank"))
	}
	if rec := edit(`{"noEmbed":true}`); rec.Code != http.StatusOK {
		t.Fatalf("an edit without groups = %d %s", rec.Code, rec.Body)
	}
	edit(`{"groups":["` + p.ops.ID + `"]}`)
	if rec := edit(`{"noEmbed":false}`); rec.Code != http.StatusOK || !slices.Equal(userGroups(t, p, "frank"), []string{p.ops.ID}) {
		t.Fatalf("an edit that names no groups moved them: %v", userGroups(t, p, "frank"))
	}
	var one struct {
		Groups []string `json:"groups"`
	}
	if rec := p.do(t, "GET", "/api/users/frank", "admin", ""); rec.Code != http.StatusOK {
		t.Fatalf("GET user = %d", rec.Code)
	} else {
		unmarshal(t, rec, &one)
	}
	if !slices.Equal(one.Groups, []string{p.ops.ID}) {
		t.Fatalf("GET /api/users/frank groups = %v", one.Groups)
	}
	var list struct {
		Users []struct {
			Username string   `json:"username"`
			Groups   []string `json:"groups"`
		} `json:"users"`
	}
	unmarshal(t, p.do(t, "GET", "/api/users", "admin", ""), &list)
	for _, u := range list.Users {
		if want := userGroups(t, p, u.Username); !slices.Equal(u.Groups, want) && !(len(u.Groups) == 0 && len(want) == 0) {
			t.Errorf("the list gives %s groups %v, stored %v", u.Username, u.Groups, want)
		}
	}

	for _, c := range []struct {
		what, body string
	}{
		{"an unknown group", `{"groups":["abcdef0123456789"]}`},
		{"an id that cannot be a group's", `{"groups":["x/y"]}`},
	} {
		wantCode(t, "an edit with "+c.what, edit(c.body), http.StatusNotFound, "not-found")
		wantCode(t, "a create with "+c.what, p.do(t, "POST", "/api/users", "admin", `{"username":"gina","quotaBytes":0,"groups":`+strings.TrimSuffix(strings.TrimPrefix(c.body, `{"groups":`), `}`)+`}`), http.StatusNotFound, "not-found")
	}
	if _, err := p.f.db.User("gina"); err == nil {
		t.Fatal("a refused create made the account")
	}
	if !slices.Equal(userGroups(t, p, "frank"), []string{p.ops.ID}) {
		t.Fatalf("a refused edit changed frank's groups: %v", userGroups(t, p, "frank"))
	}

	// A group that follows a company login is not edited by hand.
	if _, err := groupsRaw(t, p.f.dir).Exec(`UPDATE groups SET provider_id = ?, external_id = 'S1' WHERE id = ?`, p.login, p.ops.ID); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "an edit that leaves a followed group", edit(`{"groups":[]}`), http.StatusConflict, "not-allowed")
	wantCode(t, "an edit that joins a followed group", p.do(t, "PATCH", "/api/users/bob", "admin", `{"groups":["`+p.ops.ID+`"]}`), http.StatusConflict, "not-allowed")
	wantCode(t, "a create into a followed group", p.do(t, "POST", "/api/users", "admin", `{"username":"gina","quotaBytes":0,"groups":["`+p.ops.ID+`"]}`), http.StatusConflict, "not-allowed")
	if rec := edit(`{"groups":["` + p.ops.ID + `","` + p.design.ID + `"]}`); rec.Code != http.StatusOK {
		t.Fatalf("an edit that keeps a followed group and joins another = %d %s", rec.Code, rec.Body)
	}
}

// With Teams off the field is refused on create and edit, and the routes
// themselves stay.
func TestAUserFormRefusesGroupsOnASimpleServer(t *testing.T) {
	h, b := newTestAPIBackend(t)
	seedUser(t, b.DB, "alice")
	wantCode(t, "a create with groups", doReq(t, h, "POST", "/api/users", testToken, `{"username":"bob","quotaBytes":0,"groups":["everyone"]}`), http.StatusConflict, "teams-off")
	wantCode(t, "an edit with groups", doReq(t, h, "PATCH", "/api/users/alice", testToken, `{"groups":[]}`), http.StatusConflict, "teams-off")
	if _, err := b.DB.User("bob"); err == nil {
		t.Fatal("a refused create made the account")
	}
	if rec := doReq(t, h, "POST", "/api/users", testToken, `{"username":"bob","quotaBytes":0}`); rec.Code != http.StatusCreated || strings.Contains(rec.Body.String(), `"groups"`) {
		t.Fatalf("a create without groups = %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "GET", "/api/users", testToken, ""); strings.Contains(rec.Body.String(), `"groups"`) {
		t.Fatalf("the user list names groups on a simple server: %s", rec.Body)
	}
}

// PATCH /api/server/settings takes the default groups of an account an
// administrator creates; GET shows them on a Teams server.
func TestDefaultGroupsSetting(t *testing.T) {
	p := newPeopleFix(t)
	settings := func() []string {
		t.Helper()
		rec := p.do(t, "GET", "/api/server/settings", "admin", "")
		var out struct {
			DefaultGroups *[]string `json:"defaultGroups"`
		}
		unmarshal(t, rec, &out)
		if out.DefaultGroups == nil {
			t.Fatalf("the settings name no default groups: %s", rec.Body)
		}
		return *out.DefaultGroups
	}
	if got := settings(); !slices.Equal(got, []string{"everyone"}) {
		t.Fatalf("the default before any choice = %v", got)
	}
	wantCode(t, "a group that does not exist", p.do(t, "PATCH", "/api/server/settings", "admin", `{"defaultGroups":["abcdef0123456789"]}`), http.StatusNotFound, "not-found")
	wantCode(t, "an id that cannot be a group's", p.do(t, "PATCH", "/api/server/settings", "admin", `{"defaultGroups":["../x"]}`), http.StatusNotFound, "not-found")
	if got := settings(); !slices.Equal(got, []string{"everyone"}) {
		t.Fatalf("a refused change moved the default to %v", got)
	}
	g1 := p.design.ID
	if rec := p.do(t, "PATCH", "/api/server/settings", "admin", `{"defaultGroups":["`+g1+`"]}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"defaultGroups":["`+g1+`"]`) {
		t.Fatalf("setting the default = %d %s", rec.Code, rec.Body)
	}
	if rec := p.do(t, "POST", "/api/users", "admin", `{"username":"frank","quotaBytes":0}`); rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	if got := userGroups(t, p, "frank"); !slices.Equal(got, []string{g1}) {
		t.Fatalf("a new account joined %v, want only the default %s", got, g1)
	}
	if rec := p.do(t, "PATCH", "/api/server/settings", "admin", `{"defaultGroups":[]}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"defaultGroups":[]`) {
		t.Fatalf("setting no default = %d %s", rec.Code, rec.Body)
	}
	if got := settings(); len(got) != 0 {
		t.Fatalf("the default after none = %v", got)
	}
	if rec := p.do(t, "DELETE", "/api/groups/"+g1, "admin", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body)
	}
	if rec := p.do(t, "PATCH", "/api/server/settings", "admin", `{"defaultGroups":["`+p.ops.ID+`"]}`); rec.Code != http.StatusOK {
		t.Fatalf("setting Ops as the default = %d %s", rec.Code, rec.Body)
	}
	if got := settings(); !slices.Equal(got, []string{p.ops.ID}) {
		t.Fatalf("the default before Ops is deleted = %v", got)
	}
	if rec := p.do(t, "DELETE", "/api/groups/"+p.ops.ID, "admin", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("deleting Ops = %d %s", rec.Code, rec.Body)
	}
	if got := settings(); len(got) != 0 {
		t.Fatalf("the default after its group was deleted = %v", got)
	}
}

// On a simple server the setting is refused and not shown.
func TestDefaultGroupsSettingOnASimpleServer(t *testing.T) {
	h, _ := newTestAPIBackend(t)
	wantCode(t, "the setting", doReq(t, h, "PATCH", "/api/server/settings", testToken, `{"defaultGroups":[]}`), http.StatusConflict, "teams-off")
	if rec := doReq(t, h, "GET", "/api/server/settings", testToken, ""); strings.Contains(rec.Body.String(), "defaultGroups") {
		t.Fatalf("the settings name default groups on a simple server: %s", rec.Body)
	}
}

// A company login's own default groups: PATCH /api/login-providers/{id}
// takes them, the provider answer names them, and an account the login
// creates joins them.
func TestProviderDefaultGroups(t *testing.T) {
	p := newPeopleFix(t)
	path := "/api/login-providers/" + p.login
	read := func() []string {
		t.Helper()
		rec := p.do(t, "GET", path, "admin", "")
		var out struct {
			DefaultGroups *[]string `json:"defaultGroups"`
		}
		unmarshal(t, rec, &out)
		if out.DefaultGroups == nil {
			t.Fatalf("the provider names no default groups: %s", rec.Body)
		}
		return *out.DefaultGroups
	}
	if got := read(); !slices.Equal(got, []string{"everyone"}) {
		t.Fatalf("the default before any choice = %v", got)
	}
	wantCode(t, "a group that does not exist", p.do(t, "PATCH", path, "admin", `{"defaultGroups":["abcdef0123456789"]}`), http.StatusNotFound, "not-found")
	wantCode(t, "an id that cannot be a group's", p.do(t, "PATCH", path, "admin", `{"defaultGroups":["a b"]}`), http.StatusNotFound, "not-found")
	if rec := p.do(t, "PATCH", path, "admin", `{"defaultGroups":["`+p.design.ID+`","`+p.ops.ID+`"]}`); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"defaultGroups":["`+p.design.ID+`","`+p.ops.ID+`"]`) && !strings.Contains(rec.Body.String(), `"defaultGroups":["`+p.ops.ID+`","`+p.design.ID+`"]`) {
		t.Fatalf("setting them = %d %s", rec.Code, rec.Body)
	}
	if got := read(); len(got) != 2 {
		t.Fatalf("the provider's defaults = %v", got)
	}
	if _, err := p.f.db.PutPick(metadb.Pick{ProviderID: p.login, Subject: boss.ID, DisplayName: boss.RealName,
		QuotaBytes: 1 << 20, PickedBy: metadb.DefaultAdminName, PickedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	flow := slackFlow{f: p.f, fake: p.fake, id: p.login}
	rec, _ := flow.signIn(t, boss.ID, false)
	landsOn(t, rec, "/app/")
	made, err := p.f.db.IdentityBySubject(p.login, boss.ID)
	if err != nil {
		t.Fatalf("the account the sign-in made: %v", err)
	}
	if got := userGroups(t, p, made.Username); len(got) != 2 || !slices.Contains(got, p.design.ID) || !slices.Contains(got, p.ops.ID) {
		t.Fatalf("an account the login created joined %v, want Design and Ops", got)
	}
	wantCode(t, "a change naming nothing", p.do(t, "PATCH", path, "admin", `{}`), http.StatusBadRequest, "invalid")
	p.do(t, "DELETE", "/api/groups/"+p.ops.ID, "admin", "")
	if got := read(); !slices.Equal(got, []string{p.design.ID}) {
		t.Fatalf("the provider's defaults after Ops was deleted = %v", got)
	}
	if rec := p.do(t, "PATCH", path, "admin", `{"defaultGroups":[]}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"defaultGroups":[]`) {
		t.Fatalf("setting none = %d %s", rec.Code, rec.Body)
	}
}

// With Teams off a company login's default groups are neither shown nor
// accepted, as the server's own setting is not: the provider routes answer
// teams-off, and the provider answer and its PATCH hold the same rule
// themselves.
func TestProviderDefaultGroupsNeedTeams(t *testing.T) {
	p := newPeopleFix(t)
	if _, err := p.f.db.SetProviderEnabled(p.login, false); err != nil {
		t.Fatal(err)
	}
	if err := p.f.db.TurnTeamsOff(time.Now()); err != nil {
		t.Fatal(err)
	}
	path := "/api/login-providers/" + p.login
	wantCode(t, "the provider with Teams off", p.do(t, "GET", path, "admin", ""), http.StatusNotFound, "teams-off")
	wantCode(t, "default groups with Teams off", p.do(t, "PATCH", path, "admin", `{"defaultGroups":[]}`), http.StatusNotFound, "teams-off")

	call := func(method, body string, handle func(http.ResponseWriter, *http.Request)) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("id", p.login)
		rec := httptest.NewRecorder()
		handle(rec, req)
		return rec
	}
	if rec := call("GET", "", p.f.hd.getLoginProvider); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "defaultGroups") {
		t.Fatalf("the provider answer with Teams off = %d %s; want no defaultGroups", rec.Code, rec.Body)
	}
	wantCode(t, "the PATCH handler with Teams off", call("PATCH", `{"defaultGroups":[]}`, p.f.hd.patchLoginProvider), http.StatusConflict, "teams-off")
	if got, err := p.f.db.LoginProvider(p.login); err != nil || !slices.Equal(got.DefaultGroups, []string{metadb.EveryoneID}) {
		t.Fatalf("the refused change stored %v, %v", got.DefaultGroups, err)
	}
}
