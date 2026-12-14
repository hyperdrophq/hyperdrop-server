package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login/slacktest"
	"hyperdrop/server/internal/metadb"
)

// peopleFix is a server with a company login where people in one group see
// each other (setUpSlack): alice, bob, dave and erin share the group Design
// and carol and dave the group Ops, so alice does not see carol. bob is bound to the
// login as the fake's bob, carol as anna. alice owns the share "Q3 report".
type peopleFix struct {
	f      webFixture
	fake   *slacktest.Fake
	login  string
	tok    map[string]string
	design metadb.Group
	ops    metadb.Group
	share  string
}

func newPeopleFix(t *testing.T) *peopleFix {
	t.Helper()
	f := newWebFixture(t, true)
	fake, login := setUpSlack(t, f, false)
	p := &peopleFix{f: f, fake: fake, login: login, tok: map[string]string{"alice": f.aliceDevice, "admin": testToken}}
	for _, name := range []string{"bob", "carol", "dave", "erin"} {
		p.tok[name] = seedUser(t, f.db, name)
	}
	now := time.Now()
	p.design = p.group(t, "Design", "alice", "bob", "dave", "erin")
	p.ops = p.group(t, "Ops", "carol", "dave")
	for name, u := range map[string]slacktest.User{"bob": bob, "carol": anna} {
		if err := f.db.BindIdentity(metadb.Identity{ProviderID: login, Subject: u.ID, Username: name, DisplayName: u.RealName},
			false, nil,
			now); err != nil {
			t.Fatal(err)
		}
	}
	p.share = p.newShare(t, "alice", "Q3 report")
	return p
}

func (p *peopleFix) group(t *testing.T, name string, members ...string) metadb.Group {
	t.Helper()
	g, err := p.f.db.CreateGroup(name, metadb.DefaultAdminName, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range members {
		if err := p.f.db.AddGroupMember(g.ID, m, metadb.DefaultAdminName, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	g.Members = len(members)
	return g
}

func (p *peopleFix) newShare(t *testing.T, owner, name string) string {
	t.Helper()
	rec := p.do(t, "POST", "/api/shares", owner, `{"name":"`+name+`"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var made struct{ ID string }
	unmarshal(t, rec, &made)
	return made.ID
}

func (p *peopleFix) do(t *testing.T, method, path, who, body string) *httptest.ResponseRecorder {
	t.Helper()
	return doReq(t, p.f.h, method, path, p.tok[who], body)
}

// add is POST /api/shares/{share}/people by who with body; it fails the
// test unless the answer is 200, and answers the results.
func (p *peopleFix) add(t *testing.T, who, body string) []addedEntry {
	t.Helper()
	rec := p.do(t, "POST", "/api/shares/"+p.share+"/people", who, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("add by %s %s = %d %s", who, body, rec.Code, rec.Body)
	}
	var out struct{ Results []addedEntry }
	unmarshal(t, rec, &out)
	return out.Results
}

type addedEntry struct {
	Kind, Name, Status, Message string
}

func statuses(rs []addedEntry) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Name + " " + r.Status
		if r.Message != "" {
			out[i] += " " + r.Message
		}
	}
	return out
}

// grantRows counts the grant rows on the fixture's share.
func (p *peopleFix) grantRows(t *testing.T) int {
	t.Helper()
	gs, err := p.f.db.Grants(p.share)
	if err != nil {
		t.Fatal(err)
	}
	return len(gs)
}

// list is GET /api/shares/{share}/people as who, decoded loosely so a test
// sees exactly which fields each row carries.
func (p *peopleFix) list(t *testing.T, who string) map[string]any {
	t.Helper()
	rec := p.do(t, "GET", "/api/shares/"+p.share+"/people", who, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("people as %s = %d %s", who, rec.Code, rec.Body)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// rowOf is the people row named name in a list.
func rowOf(t *testing.T, list map[string]any, name string) map[string]any {
	t.Helper()
	rows, _ := list["people"].([]any)
	for _, r := range rows {
		if m := r.(map[string]any); m["name"] == name {
			return m
		}
	}
	t.Fatalf("no row for %s in %v", name, list)
	return nil
}

func fieldNames(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Typing a colleague's name who is in no group with the caller answers
// exactly as a name that is no account: the picker shows neither, an add
// answers both not-found with the same status and shape and writes no row,
// and the change and remove routes answer the same 404 body for both.
func TestAnUnseenPersonIsNotFoundLikeAnUnknownName(t *testing.T) {
	p := newPeopleFix(t)
	unseen := p.do(t, "GET", "/api/people?q=carol", "alice", "")
	unknown := p.do(t, "GET", "/api/people?q=zelda", "alice", "")
	if unseen.Code != http.StatusOK || unseen.Body.String() != unknown.Body.String() {
		t.Fatalf("picker: unseen %d %s, unknown %d %s", unseen.Code, unseen.Body, unknown.Code, unknown.Body)
	}
	if unseen.Body.String() != `{"people":[],"groups":[]}`+"\n" {
		t.Fatalf("picker for an unseen name = %s, want nothing", unseen.Body)
	}
	// By display name too: carol is bound as Anna Smith.
	if rec := p.do(t, "GET", "/api/people?q=anna", "alice", ""); rec.Body.String() != unknown.Body.String() {
		t.Fatalf("picker by an unseen person's display name = %s", rec.Body)
	}

	one := func(name string) *httptest.ResponseRecorder {
		return p.do(t, "POST", "/api/shares/"+p.share+"/people", "alice",
			`{"people":[{"kind":"user","name":"`+name+`","add":true}],"slack":true}`)
	}
	a, b := one("carol"), one("zelda")
	if a.Code != http.StatusOK || b.Code != http.StatusOK ||
		strings.Replace(a.Body.String(), "carol", "zelda", 1) != b.Body.String() {
		t.Fatalf("add: unseen %d %s, unknown %d %s", a.Code, a.Body, b.Code, b.Body)
	}
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"carol"},{"kind":"user","name":"zelda"}]}`)); !slices.Equal(got, []string{"carol not-found", "zelda not-found"}) {
		t.Fatalf("results = %v", got)
	}
	if n := p.grantRows(t); n != 0 {
		t.Fatalf("%d grant rows after naming only unseen and unknown people", n)
	}
	if len(p.fake.Messages()) != 0 {
		t.Fatalf("messages sent: %v", p.fake.Messages())
	}

	// A holder of Share who does not see carol, on a share whose owner
	// shared it with carol through a group: carol's grant is there, and the
	// change and remove routes still answer as for a name that is no account.
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob","share":true}]}`)
	if err := p.f.db.AddGroupMember(p.ops.ID, "alice", metadb.DefaultAdminName, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.add(t, "alice", `{"people":[{"kind":"user","name":"carol"}]}`)
	for _, who := range []string{"alice", "bob"} {
		for _, method := range []string{"PATCH", "DELETE"} {
			body := ""
			if method == "PATCH" {
				body = `{"add":false}`
			}
			// alice does not see the admin, who holds no grant; bob does not
			// see carol, who holds the grant alice made.
			name := metadb.DefaultAdminName
			if who == "bob" {
				name = "carol"
			}
			x := p.do(t, method, "/api/shares/"+p.share+"/people/user/"+name, who, body)
			y := p.do(t, method, "/api/shares/"+p.share+"/people/user/nobody-here", who, body)
			z := p.do(t, method, "/api/shares/"+p.share+"/people/user/No%2FSuch", who, body)
			if x.Code != http.StatusNotFound || x.Body.String() != y.Body.String() || y.Body.String() != z.Body.String() {
				t.Fatalf("%s by %s: %s %d %s; unknown %d %s; invalid %d %s", method, who, name, x.Code, x.Body, y.Code, y.Body, z.Code, z.Body)
			}
			wantRefusal(t, method+" of an unseen person", x, http.StatusNotFound, "not-found")
		}
	}
	if n := p.grantRows(t); n != 2 {
		t.Fatalf("%d grant rows, want bob's and carol's", n)
	}
}

// The picker answers the people the caller sees whose username or display
// name starts with what was typed, and the groups they may share with.
func TestPeopleSearchesNamesAndGroups(t *testing.T) {
	p := newPeopleFix(t)
	type answer struct {
		People []struct {
			Username, DisplayName string
			Messageable           bool
		}
		Groups []struct {
			ID, Name    string
			MemberCount int
		}
	}
	search := func(who, q string) answer {
		t.Helper()
		rec := p.do(t, "GET", "/api/people?q="+q, who, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("search %q = %d %s", q, rec.Code, rec.Body)
		}
		var out answer
		unmarshal(t, rec, &out)
		return out
	}
	got := search("alice", "bo")
	if len(got.People) != 1 || got.People[0].Username != "bob" || got.People[0].DisplayName != "Bob Jones" ||
		!got.People[0].Messageable || len(got.Groups) != 0 {
		t.Fatalf("bo = %+v", got)
	}
	if got = search("alice", "bob%20j"); len(got.People) != 1 || got.People[0].Username != "bob" {
		t.Fatalf("by display name = %+v", got)
	}
	if got = search("alice", "da"); len(got.People) != 1 || got.People[0].Username != "dave" || got.People[0].Messageable {
		t.Fatalf("da = %+v", got)
	}
	if got = search("alice", "DES"); len(got.People) != 0 || len(got.Groups) != 1 ||
		got.Groups[0].ID != p.design.ID || got.Groups[0].Name != "Design" || got.Groups[0].MemberCount != 4 {
		t.Fatalf("DES = %+v", got)
	}
	if got = search("alice", "ops"); len(got.Groups) != 0 {
		t.Fatalf("a group alice is not in = %+v", got)
	}
	// Everything alice sees, never alice herself.
	got = search("alice", "")
	var names []string
	for _, x := range got.People {
		names = append(names, x.Username)
	}
	if !slices.Equal(names, []string{"bob", "dave", "erin"}) || len(got.Groups) != 1 {
		t.Fatalf("an empty search = %v %+v", names, got.Groups)
	}
	// An administrator sees every account and every group.
	got = search("admin", "")
	if len(got.People) != 5 || len(got.Groups) != 3 {
		t.Fatalf("the admin's search = %+v", got)
	}
	// A suspended account and one whose sign-in is off are not offered.
	off := true
	if _, err := p.f.db.UpdateUser("dave", metadb.Settings{Disabled: &off}); err != nil {
		t.Fatal(err)
	}
	if err := p.f.db.SetSignInOff("erin", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	names = nil
	for _, x := range search("alice", "").People {
		names = append(names, x.Username)
	}
	if !slices.Equal(names, []string{"bob"}) {
		t.Fatalf("with dave suspended and erin's sign-in off = %v, want bob alone", names)
	}
	wantRefusal(t, "a search past its length", p.do(t, "GET", "/api/people?q="+strings.Repeat("a", 65), "alice", ""),
		http.StatusBadRequest, "invalid")
}

// Adding people needs Share with others: a person holding View alone is
// refused 403, and someone the share is not shared with gets 404 as for no
// share.
func TestAddingPeopleNeedsShareWithOthers(t *testing.T) {
	p := newPeopleFix(t)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"},{"kind":"user","name":"dave","share":true}]}`)
	body := `{"people":[{"kind":"user","name":"erin"}]}`
	wantRefusal(t, "an add by a viewer", p.do(t, "POST", "/api/shares/"+p.share+"/people", "bob", body),
		http.StatusForbidden, "not-allowed")
	wantRefusal(t, "an add by a stranger", p.do(t, "POST", "/api/shares/"+p.share+"/people", "erin", body),
		http.StatusNotFound, "not-found")
	wantRefusal(t, "an add by an admin on another account's share", p.do(t, "POST", "/api/shares/"+p.share+"/people", "admin", body),
		http.StatusNotFound, "not-found")
	// A holder of Share adds within their own switches, and no wider.
	if got := statuses(p.add(t, "dave", body)); !slices.Equal(got, []string{"erin added"}) {
		t.Fatalf("dave's add = %v", got)
	}
	wantRefusal(t, "an add wider than the granter's own", p.do(t, "POST", "/api/shares/"+p.share+"/people", "dave",
		`{"people":[{"kind":"user","name":"erin","edit":true}]}`), http.StatusForbidden, "not-allowed")
	// Adding a person again is an update.
	if got := statuses(p.add(t, "dave", body)); !slices.Equal(got, []string{"erin updated"}) {
		t.Fatalf("dave's second add = %v", got)
	}
}

// The owner and the caller are answered as such, and nothing is written.
func TestTheOwnerCannotBeAdded(t *testing.T) {
	p := newPeopleFix(t)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob","share":true}]}`)
	if got := statuses(p.add(t, "bob", `{"people":[{"kind":"user","name":"alice"},{"kind":"user","name":"bob"}]}`)); !slices.Equal(got, []string{"alice owner", "bob self"}) {
		t.Fatalf("results = %v", got)
	}
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"alice"}]}`)); !slices.Equal(got, []string{"alice owner"}) {
		t.Fatalf("the owner adding herself = %v", got)
	}
	if n := p.grantRows(t); n != 1 {
		t.Fatalf("%d grant rows, want bob's alone", n)
	}
}

// A group the caller does not belong to is not found, as a group that does
// not exist; one they belong to is added.
func TestAddingAGroupAsANonMemberIsNotFound(t *testing.T) {
	p := newPeopleFix(t)
	got := statuses(p.add(t, "alice", `{"people":[{"kind":"group","name":"`+p.ops.ID+`"},{"kind":"group","name":"0123456789abcdef"},{"kind":"group","name":"`+p.design.ID+`"}]}`))
	if !slices.Equal(got, []string{p.ops.ID + " not-found", "0123456789abcdef not-found", p.design.ID + " added"}) {
		t.Fatalf("results = %v", got)
	}
	x := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/group/"+p.ops.ID, "alice", "")
	y := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/group/0123456789abcdef", "alice", "")
	if x.Code != http.StatusNotFound || x.Body.String() != y.Body.String() {
		t.Fatalf("remove of a group with no grant = %d %s, unknown %d %s", x.Code, x.Body, y.Code, y.Body)
	}
	list := p.list(t, "alice")
	row := rowOf(t, list, p.design.ID)
	if row["kind"] != "group" || row["displayName"] != "Design" || row["memberCount"] != float64(4) {
		t.Fatalf("the group's row = %v", row)
	}
	if rec := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/group/"+p.design.ID, "alice", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("remove = %d %s", rec.Code, rec.Body)
	}
}

// A holder of Share removes and changes only the grants they added.
func TestRemovingSomeoneElsesGrantIsNotAllowed(t *testing.T) {
	p := newPeopleFix(t)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob","share":true,"add":true},{"kind":"user","name":"dave"}]}`)
	p.add(t, "bob", `{"people":[{"kind":"user","name":"erin"}]}`)
	wantRefusal(t, "bob removing alice's grant", p.do(t, "DELETE", "/api/shares/"+p.share+"/people/user/dave", "bob", ""),
		http.StatusForbidden, "not-allowed")
	wantRefusal(t, "bob changing alice's grant", p.do(t, "PATCH", "/api/shares/"+p.share+"/people/user/dave", "bob", `{"add":true}`),
		http.StatusForbidden, "not-allowed")
	wantRefusal(t, "a viewer removing", p.do(t, "DELETE", "/api/shares/"+p.share+"/people/user/erin", "dave", ""),
		http.StatusForbidden, "not-allowed")
	// bob changes his own grant within his switches, and no wider.
	rec := p.do(t, "PATCH", "/api/shares/"+p.share+"/people/user/erin", "bob", `{"add":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("bob's change = %d %s", rec.Code, rec.Body)
	}
	var row struct {
		Kind, Name       string
		Add, Edit, Share bool
		GrantedBy        string
		CanChange        bool
	}
	unmarshal(t, rec, &row)
	if row.Kind != "user" || row.Name != "erin" || !row.Add || row.Edit || row.GrantedBy != "bob" || !row.CanChange {
		t.Fatalf("bob's change answered %+v", row)
	}
	wantRefusal(t, "bob widening past his own", p.do(t, "PATCH", "/api/shares/"+p.share+"/people/user/erin", "bob", `{"edit":true}`),
		http.StatusForbidden, "not-allowed")
	if rec := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/user/erin", "bob", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("bob removing his own = %d %s", rec.Code, rec.Body)
	}
	if rec := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/user/dave", "alice", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("the owner removing any = %d %s", rec.Code, rec.Body)
	}
	// The kind is user or group, in a path and in a body.
	wantRefusal(t, "an unknown kind in the path", p.do(t, "DELETE", "/api/shares/"+p.share+"/people/team/bob", "alice", ""),
		http.StatusBadRequest, "invalid")
	wantRefusal(t, "an unknown kind in the body", p.do(t, "POST", "/api/shares/"+p.share+"/people", "alice",
		`{"people":[{"kind":"team","name":"bob"}]}`), http.StatusBadRequest, "invalid")
}

// "Also message them" sends one message to each person added who has an
// identity at the company login, with the exact text and the share's link
// in the web app; someone without one is answered no-identity, someone who
// already views the share through a group not-sent (the answer does not
// say why, since that group's grant may be one the caller is not told
// of), a group's
// members nobody; adding a person again messages nobody, and neither does
// adding them again within the minute after a removal. A login that does
// not answer, or is off, is failed, and the grant stays either way. Without
// the box no message field is answered.
func TestAlsoSendInSlackMessagesThePerson(t *testing.T) {
	p := newPeopleFix(t)
	if err := p.f.db.BindIdentity(metadb.Identity{ProviderID: p.login, Subject: boss.ID, Username: "alice", DisplayName: "Anna"},
		false, nil,
		time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := p.list(t, "alice")["messageVia"]; got != providerLabel {
		t.Fatalf("messageVia = %v, want %q", got, providerLabel)
	}
	got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"},{"kind":"user","name":"dave"},{"kind":"group","name":"`+p.design.ID+`"}],"slack":true}`))
	if !slices.Equal(got, []string{"bob added sent", "dave added no-identity", p.design.ID + " added"}) {
		t.Fatalf("results = %v", got)
	}
	want := "Anna shared `Q3 report` with you: https://" + webAppHost + "/app/shared/" + p.share
	if msgs := p.fake.Messages(); len(msgs) != 1 || msgs[0].To != bob.ID || msgs[0].Text != want {
		t.Fatalf("messages = %+v, want one to %s: %q", msgs, bob.ID, want)
	}
	// erin views the share through Design already: it is not shared with
	// her anew, and she is answered as any person not messaged.
	if err := p.f.db.BindIdentity(metadb.Identity{ProviderID: p.login, Subject: guest.ID, Username: "erin", DisplayName: guest.RealName},
		false, nil,
		time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"erin"}],"slack":true}`)); !slices.Equal(got, []string{"erin added not-sent"}) {
		t.Fatalf("someone who views it already = %v", got)
	}
	// Adding bob again updates his grant and messages nobody.
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}],"slack":true}`)); !slices.Equal(got, []string{"bob updated"}) {
		t.Fatalf("again = %v", got)
	}
	if n := len(p.fake.Messages()); n != 1 {
		t.Fatalf("%d messages, want 1", n)
	}

	// On a share no group reaches him through: removed and added again
	// within the minute, bob is not messaged twice.
	p.share = p.newShare(t, "alice", "Roadmap")
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}],"slack":true}`)
	if rec := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/user/bob", "alice", ""); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}],"slack":true}`)); !slices.Equal(got, []string{"bob added not-sent"}) {
		t.Fatalf("within the minute = %v", got)
	}
	if n := len(p.fake.Messages()); n != 2 {
		t.Fatalf("%d messages, want 2", n)
	}

	// The login down: the grant is made, the message failed.
	p.share = p.newShare(t, "alice", "Budget")
	p.fake.Down(true)
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}],"slack":true}`)); !slices.Equal(got, []string{"bob added failed"}) {
		t.Fatalf("with the login down = %v", got)
	}
	if n := p.grantRows(t); n != 1 {
		t.Fatalf("%d grant rows after a failed message, want 1", n)
	}
	p.fake.Down(false)
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"dave"}]}`)); !slices.Equal(got, []string{"dave added"}) {
		t.Fatalf("without the box = %v", got)
	}
	// With the login off there is nothing to message through.
	if _, err := p.f.db.SetProviderEnabled(p.login, false, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.list(t, "alice")["messageVia"]; ok {
		t.Fatal("messageVia answered with the login off")
	}
	p.share = p.newShare(t, "alice", "Plan")
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}],"slack":true}`)); !slices.Equal(got, []string{"bob added failed"}) {
		t.Fatalf("with the login off = %v", got)
	}
}

// The message's names are escaped as the login's markup asks, and the
// text is otherwise exactly the share's line.
func TestTheMessageEscapesItsNames(t *testing.T) {
	if got, want := messageEscape(`R&D <draft> & "notes"`), `R&amp;D &lt;draft&gt; &amp; "notes"`; got != want {
		t.Fatalf("messageEscape = %q, want %q", got, want)
	}
	p := newPeopleFix(t)
	if err := p.f.db.BindIdentity(metadb.Identity{ProviderID: p.login, Subject: boss.ID, Username: "alice", DisplayName: "A<b>&c"},
		false, nil,
		time.Now()); err != nil {
		t.Fatal(err)
	}
	p.share = p.newShare(t, "alice", "R&D <draft>")
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}],"slack":true}`)
	want := "A&lt;b&gt;&amp;c shared `R&amp;D &lt;draft&gt;` with you: https://" + webAppHost + "/app/shared/" + p.share
	if msgs := p.fake.Messages(); len(msgs) != 1 || msgs[0].Text != want {
		t.Fatalf("messages = %+v, want %q", msgs, want)
	}
}

// One add sends at most its count of messages, and one account's adds at
// most theirs in an hour; past either, the grants are stored and those
// people are answered not messaged.
func TestMessagesAreCappedPerAddAndPerHour(t *testing.T) {
	p := newPeopleFix(t)
	if err := p.f.db.BindIdentity(metadb.Identity{ProviderID: p.login, Subject: guest.ID, Username: "erin", DisplayName: guest.RealName},
		false, nil,
		time.Now()); err != nil {
		t.Fatal(err)
	}
	p.f.hd.messagesPerAdd = 1
	got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"},{"kind":"user","name":"erin"}],"slack":true}`))
	if !slices.Equal(got, []string{"bob added sent", "erin added not-sent"}) {
		t.Fatalf("past the count per add = %v", got)
	}
	p.f.hd.messagesPerAdd = 0
	p.f.hd.messagesPerHour = 2
	p.share = p.newShare(t, "alice", "Budget")
	got = statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"},{"kind":"user","name":"erin"}],"slack":true}`))
	if !slices.Equal(got, []string{"bob added sent", "erin added not-sent"}) {
		t.Fatalf("past the count per hour = %v", got)
	}
	if n := p.grantRows(t); n != 2 {
		t.Fatalf("%d grant rows, want 2", n)
	}
	if n := len(p.fake.Messages()); n != 2 {
		t.Fatalf("%d messages, want 2", n)
	}
	// The hour is the account's: another granter still sends.
	p.share = p.newShare(t, "alice", "Plan")
	p.add(t, "alice", `{"people":[{"kind":"user","name":"dave","share":true}]}`)
	if got := statuses(p.add(t, "dave", `{"people":[{"kind":"user","name":"bob"}],"slack":true}`)); !slices.Equal(got, []string{"bob added sent"}) {
		t.Fatalf("another account's hour = %v", got)
	}
}

// History is the owner's and the admins': a person the share is shared
// with is refused 403, someone it is not shared with 404, and an admin
// reads it, newest first, a page at a time.
func TestHistoryIsForTheOwnerAndAdmins(t *testing.T) {
	p := newPeopleFix(t)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob","share":true},{"kind":"user","name":"dave"}]}`)
	p.add(t, "bob", `{"people":[{"kind":"user","name":"erin"}]}`)
	wantRefusal(t, "a grantee's history", p.do(t, "GET", "/api/shares/"+p.share+"/history", "bob", ""),
		http.StatusForbidden, "not-allowed")
	wantRefusal(t, "a stranger's history", p.do(t, "GET", "/api/shares/"+p.share+"/history", "carol", ""),
		http.StatusNotFound, "not-found")
	wantRefusal(t, "an admin's history of no share", p.do(t, "GET", "/api/shares/AAAAAAAAAAAAAAAAAAAAAA/history", "admin", ""),
		http.StatusNotFound, "not-found")
	type page struct {
		Events []struct {
			At                    time.Time
			Actor, Action, Detail string
		}
		Next *int64
	}
	read := func(who, query string) page {
		t.Helper()
		rec := p.do(t, "GET", "/api/shares/"+p.share+"/history"+query, who, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("history as %s%s = %d %s", who, query, rec.Code, rec.Body)
		}
		var out page
		unmarshal(t, rec, &out)
		return out
	}
	// The admin holds no grant on alice's share and reads its history.
	for _, who := range []string{"alice", "admin"} {
		all := read(who, "")
		var lines []string
		for _, e := range all.Events {
			lines = append(lines, e.Actor+" "+e.Action+" "+e.Detail)
			if e.At.IsZero() {
				t.Fatalf("an event without its time: %+v", e)
			}
		}
		if want := []string{"bob grant erin", "alice grant dave", "alice grant bob"}; !slices.Equal(lines, want) || all.Next != nil {
			t.Fatalf("history as %s = %v next %v, want %v", who, lines, all.Next, want)
		}
	}
	first := read("alice", "?limit=2")
	if len(first.Events) != 2 || first.Next == nil {
		t.Fatalf("first page = %+v", first)
	}
	rest := read("alice", "?limit=2&before="+jsonNumber(*first.Next))
	if len(rest.Events) != 1 || rest.Events[0].Detail != "bob" || rest.Next != nil {
		t.Fatalf("second page = %+v", rest)
	}
	wantRefusal(t, "a limit past 100", p.do(t, "GET", "/api/shares/"+p.share+"/history?limit=101", "alice", ""),
		http.StatusBadRequest, "invalid")
}

func jsonNumber(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// Every body field is one the route declares.
func TestUnknownFieldsAreRefused(t *testing.T) {
	p := newPeopleFix(t)
	rec := p.do(t, "POST", "/api/shares/"+p.share+"/people", "alice", `{"people":[{"kind":"user","name":"bob"}],"rights":{}}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "rights") {
		t.Fatalf("an unknown field = %d %s, want 400 naming it", rec.Code, rec.Body)
	}
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}]}`)
	if rec := p.do(t, "PATCH", "/api/shares/"+p.share+"/people/user/bob", "alice", `{"view":false}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("an unknown switch = %d %s, want 400", rec.Code, rec.Body)
	}
	if n := p.grantRows(t); n != 1 {
		t.Fatalf("%d grant rows, want bob's alone", n)
	}
	var many []string
	for range 51 {
		many = append(many, `{"kind":"user","name":"bob"}`)
	}
	wantRefusal(t, "51 entries", p.do(t, "POST", "/api/shares/"+p.share+"/people", "alice", `{"people":[`+strings.Join(many, ",")+`]}`),
		http.StatusBadRequest, "invalid")
	wantRefusal(t, "no entries", p.do(t, "POST", "/api/shares/"+p.share+"/people", "alice", `{"people":[]}`),
		http.StatusBadRequest, "invalid")
}

// The owner is told of every grant, each whole. Anyone else is told of a
// grant only when it names them, a person they see, a group they are in, or
// was added by them, and is given a count of the others: a person outside
// their groups is named nowhere in the answer. A holder of Share sees the
// switches, who added a grant (when they may know them) and whether they
// may change it, and the other groups that reach a person only among their
// own; a viewer sees the three fields alone. No row carries an email, an
// identity or its checks.
func TestTheShareListOfPeopleShowsEachCallerItsFields(t *testing.T) {
	p := newPeopleFix(t)
	if err := p.f.db.AddGroupMember(p.ops.ID, "alice", metadb.DefaultAdminName, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob","share":true,"add":true},{"kind":"user","name":"dave"},{"kind":"user","name":"carol"},`+
		`{"kind":"group","name":"`+p.design.ID+`"},{"kind":"group","name":"`+p.ops.ID+`"}]}`)
	p.add(t, "bob", `{"people":[{"kind":"user","name":"erin"}]}`)
	named := func(list map[string]any) []string {
		var out []string
		rows, _ := list["people"].([]any)
		for _, r := range rows {
			out = append(out, r.(map[string]any)["name"].(string))
		}
		slices.Sort(out)
		return out
	}
	sorted := func(xs ...string) []string { slices.Sort(xs); return xs }
	others := func(list map[string]any) float64 { n, _ := list["others"].(float64); return n }

	owner := p.list(t, "alice")
	if o := owner["owner"].(map[string]any); o["username"] != "alice" {
		t.Fatalf("owner = %v", o)
	}
	if got := named(owner); !slices.Equal(got, sorted("bob", "dave", "carol", "erin", p.design.ID, p.ops.ID)) || others(owner) != 0 {
		t.Fatalf("the owner is told of %v and %v others", got, others(owner))
	}
	if _, ok := owner["others"]; ok {
		t.Fatal("others answered with nothing to count")
	}
	full := []string{"add", "alsoThrough", "canChange", "displayName", "edit", "grantedAt", "grantedBy", "kind", "name", "share"}
	if got := fieldNames(rowOf(t, owner, "bob")); !slices.Equal(got, full) {
		t.Fatalf("the owner's row for bob carries %v, want %v", got, full)
	}
	bobRow := rowOf(t, owner, "bob")
	if bobRow["displayName"] != "Bob Jones" || bobRow["add"] != true || bobRow["share"] != true || bobRow["grantedBy"] != "alice" ||
		bobRow["canChange"] != true || !slices.Equal(toStrings(bobRow["alsoThrough"]), []string{"Design"}) {
		t.Fatalf("the owner's row for bob = %v", bobRow)
	}
	if got := toStrings(rowOf(t, owner, "dave")["alsoThrough"]); !slices.Equal(got, []string{"Design", "Ops"}) {
		t.Fatalf("the owner's alsoThrough for dave = %v", got)
	}
	if rowOf(t, owner, "erin")["canChange"] != true {
		t.Fatal("the owner may not change a grant bob added")
	}
	if got := fieldNames(rowOf(t, owner, p.design.ID)); !slices.Equal(got, []string{"add", "canChange", "displayName", "edit", "grantedAt", "grantedBy", "kind", "memberCount", "name", "share"}) {
		t.Fatalf("the owner's group row carries %v", got)
	}

	// bob (Share, in Design) does not see carol and is not in Ops.
	holder := p.list(t, "bob")
	if got := named(holder); !slices.Equal(got, sorted("bob", "dave", "erin", p.design.ID)) || others(holder) != 2 {
		t.Fatalf("bob is told of %v and %v others", got, others(holder))
	}
	if rowOf(t, holder, "erin")["canChange"] != true || rowOf(t, holder, "dave")["canChange"] != false {
		t.Fatalf("bob's rows = %v", holder["people"])
	}
	if got := toStrings(rowOf(t, holder, "dave")["alsoThrough"]); !slices.Equal(got, []string{"Design"}) {
		t.Fatalf("bob's alsoThrough for dave = %v, want Design alone", got)
	}
	if got := fieldNames(rowOf(t, holder, "dave")); !slices.Equal(got, full) {
		t.Fatalf("bob's row for dave carries %v", got)
	}
	if holder["messageVia"] != providerLabel {
		t.Fatalf("a holder of Share is not offered the message: %v", holder["messageVia"])
	}

	// erin (View, in Design) sees bob and dave; carol and Ops are counted.
	viewer := p.list(t, "erin")
	if got := named(viewer); !slices.Equal(got, sorted("bob", "dave", "erin", p.design.ID)) || others(viewer) != 2 {
		t.Fatalf("erin is told of %v and %v others", got, others(viewer))
	}
	for _, name := range named(viewer) {
		if got := fieldNames(rowOf(t, viewer, name)); !slices.Equal(got, []string{"displayName", "kind", "name"}) {
			t.Fatalf("a viewer's row for %s carries %v", name, got)
		}
	}
	if _, ok := viewer["messageVia"]; ok {
		t.Fatal("a viewer is offered the message")
	}
	// carol (View, in Ops) sees dave alone.
	outsider := p.list(t, "carol")
	if got := named(outsider); !slices.Equal(got, sorted("carol", "dave", p.ops.ID)) || others(outsider) != 3 {
		t.Fatalf("carol is told of %v and %v others", got, others(outsider))
	}
	for who, list := range map[string]map[string]any{"erin": viewer, "carol": outsider, "bob": holder} {
		raw, _ := json.Marshal(list)
		var hidden []string
		switch who {
		case "erin", "bob":
			hidden = []string{`"carol"`, "Anna Smith", p.ops.ID, `"Ops"`}
		case "carol":
			hidden = []string{`"bob"`, "Bob Jones", `"erin"`, p.design.ID, `"Design"`}
		}
		for _, x := range hidden {
			if strings.Contains(string(raw), x) {
				t.Fatalf("%s's list names %s: %s", who, x, raw)
			}
		}
	}
	for _, list := range []map[string]any{owner, holder, viewer, outsider} {
		raw, _ := json.Marshal(list)
		for _, private := range []string{"@example.test", bob.ID, "lastCheck", "email", "subject"} {
			if strings.Contains(string(raw), private) {
				t.Fatalf("a people list carries %q: %s", private, raw)
			}
		}
	}
	wantRefusal(t, "an admin's list of another account's share", p.do(t, "GET", "/api/shares/"+p.share+"/people", "admin", ""),
		http.StatusNotFound, "not-found")
	// An administrator the share is shared with sees everyone and every group.
	if err := p.f.db.AddGroupMember(p.design.ID, metadb.DefaultAdminName, metadb.DefaultAdminName, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.add(t, "alice", `{"people":[{"kind":"user","name":"admin"}]}`)
	admin := p.list(t, "admin")
	if got := named(admin); len(got) != 7 || others(admin) != 0 {
		t.Fatalf("the admin is told of %v and %v others", got, others(admin))
	}
	// A stranger to the share is told nothing.
	p.share = p.newShare(t, "alice", "Other")
	wantRefusal(t, "a stranger's list", p.do(t, "GET", "/api/shares/"+p.share+"/people", "carol", ""), http.StatusNotFound, "not-found")
}

// A granter changes and removes the grants they added after they stop
// sharing a group with the person; a holder of Share who never saw that
// person gets not-found for them, as for a name that is no account,
// whether or not the grant exists.
func TestAGranterTakesBackWhatTheyGaveAfterLosingSight(t *testing.T) {
	p := newPeopleFix(t)
	if err := p.f.db.AddGroupMember(p.ops.ID, "alice", metadb.DefaultAdminName, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob","share":true,"add":true},{"kind":"user","name":"carol","share":true}]}`)
	p.add(t, "bob", `{"people":[{"kind":"user","name":"erin","add":true}]}`)
	if err := p.f.db.RemoveGroupMember(p.design.ID, "erin", time.Now()); err != nil {
		t.Fatal(err)
	}
	if row := rowOf(t, p.list(t, "bob"), "erin"); row["canChange"] != true {
		t.Fatalf("bob's row for erin = %v", row)
	}
	// carol never saw erin: the same body whether erin holds a grant or not.
	unknown := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/user/nobody-here", "carol", "")
	for _, method := range []string{"PATCH", "DELETE"} {
		rec := p.do(t, method, "/api/shares/"+p.share+"/people/user/erin", "carol", map[string]string{"PATCH": `{"add":false}`}[method])
		if rec.Code != http.StatusNotFound || rec.Body.String() != unknown.Body.String() {
			t.Fatalf("carol's %s of erin = %d %s, want %s", method, rec.Code, rec.Body, unknown.Body)
		}
	}
	rec := p.do(t, "PATCH", "/api/shares/"+p.share+"/people/user/erin", "bob", `{"add":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("bob's change of erin = %d %s", rec.Code, rec.Body)
	}
	if rec := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/user/erin", "bob", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("bob's removal of erin = %d %s", rec.Code, rec.Body)
	}
	if rec := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/user/erin", "carol", ""); rec.Code != http.StatusNotFound || rec.Body.String() != unknown.Body.String() {
		t.Fatalf("carol's removal of no grant = %d %s", rec.Code, rec.Body)
	}
}

// A change that only narrows a grant goes through after the granter's own
// switches were narrowed; one that widens must fit within their own.
func TestAChangeThatOnlyNarrowsIsAccepted(t *testing.T) {
	p := newPeopleFix(t)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob","share":true,"add":true,"edit":true}]}`)
	p.add(t, "bob", `{"people":[{"kind":"user","name":"erin","add":true,"edit":true}]}`)
	if rec := p.do(t, "PATCH", "/api/shares/"+p.share+"/people/user/bob", "alice", `{"add":false,"edit":false}`); rec.Code != http.StatusOK {
		t.Fatalf("narrowing bob = %d %s", rec.Code, rec.Body)
	}
	rec := p.do(t, "PATCH", "/api/shares/"+p.share+"/people/user/erin", "bob", `{"edit":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("bob narrowing erin = %d %s", rec.Code, rec.Body)
	}
	if row := rowOf(t, p.list(t, "alice"), "erin"); row["add"] != true || row["edit"] != false {
		t.Fatalf("erin = %v, want Add alone", row)
	}
	wantRefusal(t, "bob widening erin", p.do(t, "PATCH", "/api/shares/"+p.share+"/people/user/erin", "bob", `{"edit":true}`),
		http.StatusForbidden, "not-allowed")
}

func toStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, len(list))
	for i, x := range list {
		out[i], _ = x.(string)
	}
	return out
}

// A Receive Inbox takes no people, a live share is no share here, and a
// linked share stores View alone, its switches answering false.
func TestAddingPeopleWhereAShareTakesNone(t *testing.T) {
	p := newPeopleFix(t)
	rec := p.do(t, "POST", "/api/shares", "alice", `{"name":"Drop","receive":true}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("inbox = %d %s", rec.Code, rec.Body)
	}
	var inbox struct{ ID string }
	unmarshal(t, rec, &inbox)
	rec = p.do(t, "POST", "/api/shares/"+inbox.ID+"/people", "alice", `{"people":[{"kind":"user","name":"bob"}]}`)
	wantRefusal(t, "an inbox", rec, http.StatusConflict, "not-allowed")
	if !strings.Contains(rec.Body.String(), "A Receive Inbox can't be shared with people.") {
		t.Fatalf("inbox refusal = %s", rec.Body)
	}

	execRaw(t, p.f.dir, `INSERT INTO share_sources(share_id, source, position, fixed) VALUES(?, 'docs', 0, 0)`, p.share)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob","add":true,"edit":true,"share":true}]}`)
	row := rowOf(t, p.list(t, "alice"), "bob")
	for _, sw := range []string{"add", "edit", "share"} {
		if row[sw] != false {
			t.Fatalf("a linked share's %s = %v, want false", sw, row[sw])
		}
	}
	rec = p.do(t, "PATCH", "/api/shares/"+p.share+"/people/user/bob", "alice", `{"add":true,"edit":true,"share":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("a change on a linked share = %d %s", rec.Code, rec.Body)
	}
	var changed map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &changed); err != nil {
		t.Fatal(err)
	}
	for _, sw := range []string{"add", "edit", "share"} {
		if changed[sw] != false {
			t.Fatalf("a change on a linked share answered %s = %v, want false", sw, changed[sw])
		}
	}

	live := p.do(t, "POST", "/api/live-share", "alice", liveShareKeysBody)
	var made struct{ ID string }
	unmarshal(t, live, &made)
	if made.ID == "" {
		t.Fatalf("live share = %d %s", live.Code, live.Body)
	}
	wantRefusal(t, "a live share", p.do(t, "POST", "/api/shares/"+made.ID+"/people", "alice", `{"people":[{"kind":"user","name":"bob"}]}`),
		http.StatusNotFound, "not-found")
}

// Only a message that will be sent counts toward the account's hour: one
// held back as a repeat within the minute spends nothing, and a failed send
// gives its place back.
func TestOnlyASentMessageCountsTowardTheHour(t *testing.T) {
	p := newPeopleFix(t)
	if err := p.f.db.BindIdentity(metadb.Identity{ProviderID: p.login, Subject: guest.ID, Username: "erin", DisplayName: guest.RealName},
		false, nil,
		time.Now()); err != nil {
		t.Fatal(err)
	}
	p.f.hd.messagesPerHour = 2
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}],"slack":true}`)); !slices.Equal(got, []string{"bob added sent"}) {
		t.Fatalf("first = %v", got)
	}
	if rec := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/user/bob", "alice", ""); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}],"slack":true}`)); !slices.Equal(got, []string{"bob added not-sent"}) {
		t.Fatalf("a repeat within the minute = %v", got)
	}
	p.share = p.newShare(t, "alice", "Budget")
	p.fake.Down(true)
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"erin"}],"slack":true}`)); !slices.Equal(got, []string{"erin added failed"}) {
		t.Fatalf("with the login down = %v", got)
	}
	p.fake.Down(false)
	// One message counted so far: the repeat and the failure gave theirs back.
	p.share = p.newShare(t, "alice", "Plan")
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"erin"}],"slack":true}`)); !slices.Equal(got, []string{"erin added sent"}) {
		t.Fatalf("the second of the hour = %v", got)
	}
	p.share = p.newShare(t, "alice", "Notes")
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}],"slack":true}`)); !slices.Equal(got, []string{"bob added not-sent"}) {
		t.Fatalf("past the hour = %v", got)
	}
}

// The list and the change and remove routes name a person by the group
// they share with the caller, whether or not that account can sign in; the
// picker leaves out accounts that cannot. A suspended grantee is named to a
// viewer in their group and stays removable by whoever added them; a
// holder of Share in no group with them gets not-found, grant or no grant.
func TestASuspendedGranteeIsNamedToTheirGroupAndRemovable(t *testing.T) {
	p := newPeopleFix(t)
	if err := p.f.db.AddGroupMember(p.ops.ID, "alice", metadb.DefaultAdminName, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob","share":true},{"kind":"user","name":"dave"},{"kind":"user","name":"carol","share":true}]}`)
	p.add(t, "bob", `{"people":[{"kind":"user","name":"erin"}]}`)
	off := true
	if _, err := p.f.db.UpdateUser("erin", metadb.Settings{Disabled: &off}); err != nil {
		t.Fatal(err)
	}
	// dave (View, in Design with erin) is told of her; his picker is not.
	if row := rowOf(t, p.list(t, "dave"), "erin"); row["kind"] != "user" {
		t.Fatalf("dave's row for erin = %v", row)
	}
	rec := p.do(t, "GET", "/api/people?q=erin", "dave", "")
	if rec.Code != http.StatusOK || rec.Body.String() != `{"people":[],"groups":[]}`+"\n" {
		t.Fatalf("dave's picker for a suspended erin = %d %s", rec.Code, rec.Body)
	}
	// carol (Share, in Ops) shares no group with erin.
	unknown := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/user/nobody-here", "carol", "")
	if got := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/user/erin", "carol", ""); got.Code != http.StatusNotFound || got.Body.String() != unknown.Body.String() {
		t.Fatalf("carol removing erin = %d %s, want %s", got.Code, got.Body, unknown.Body)
	}
	if got := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/user/erin", "bob", ""); got.Code != http.StatusNoContent {
		t.Fatalf("bob removing the suspended erin = %d %s", got.Code, got.Body)
	}
	if got := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/user/erin", "carol", ""); got.Code != http.StatusNotFound || got.Body.String() != unknown.Body.String() {
		t.Fatalf("carol removing erin's gone grant = %d %s, want %s", got.Code, got.Body, unknown.Body)
	}
}

// shareRead is GET path as who, decoded loosely so a test sees which keys
// the answer carries.
func (p *peopleFix) shareRead(t *testing.T, path, who string) map[string]any {
	t.Helper()
	rec := p.do(t, "GET", path, who, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s as %s = %d %s", path, who, rec.Code, rec.Body)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// The owner's single-share read counts the share's people and groups, a
// suspended person's grant included, and keeps the count while sharing with
// people is paused. A grantee's read carries the same total
// (TestEveryShareRowCarriesItsPeopleCount).
func TestTheOwnersShareReadCountsItsPeople(t *testing.T) {
	p := newPeopleFix(t)
	path := "/api/shares/" + p.share
	if got, ok := p.shareRead(t, path, "alice")["people"]; ok {
		t.Fatalf("a share with nobody on it answers people = %v", got)
	}
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"},{"kind":"user","name":"erin"},{"kind":"group","name":"`+p.design.ID+`"}]}`)
	off := true
	if _, err := p.f.db.UpdateUser("erin", metadb.Settings{Disabled: &off}); err != nil {
		t.Fatal(err)
	}
	if got := p.shareRead(t, path, "alice")["people"]; got != float64(3) {
		t.Fatalf("the owner's read answers people = %v, want 3", got)
	}
	if got := p.shareRead(t, path, "bob")["people"]; got != float64(3) {
		t.Fatalf("bob's read answers people = %v, want the owner's 3", got)
	}
	if err := p.f.db.PauseSharing(time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := p.shareRead(t, path, "alice")["people"]; got != float64(3) {
		t.Fatalf("while sharing is paused the owner's read answers people = %v, want 3", got)
	}
}

// An administrator deleting an account a share is shared with moves the
// share's people count, and the owner's change feed carries the share again
// with the lower count.
func TestDeletingAGranteeBringsTheShareBackToItsOwnersFeed(t *testing.T) {
	p := newPeopleFix(t)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"},{"kind":"user","name":"erin"}]}`)
	since := ownerCursor(t, p, "alice")
	if rec := p.do(t, "DELETE", "/api/users/erin", "admin", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("deleting erin = %d %s", rec.Code, rec.Body)
	}
	feed := p.shareRead(t, "/api/shares/changes?since="+url.QueryEscape(since), "alice")["changes"].([]any)
	for _, c := range feed {
		if sh, ok := c.(map[string]any)["share"].(map[string]any); ok && sh["id"] == p.share {
			if sh["people"] != float64(1) {
				t.Fatalf("the share in alice's feed answers people = %v, want 1", sh["people"])
			}
			return
		}
	}
	t.Fatalf("alice's feed after erin was deleted = %v, want the share", feed)
}

// A people count that cannot be read fails a read, which a client retries
// without overwriting the count it keeps: the owner's listing, link search,
// change feed and single read, and Shared with me and its feed. A write that
// is stored already still answers, its row without the count.
func TestAFailingPeopleCountFailsAReadAndNeverAWrite(t *testing.T) {
	p := newPeopleFix(t)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}]}`)
	cursor := p.swmList(t, "bob", "")["cursor"].(string)
	if rec := p.do(t, "PUT", "/api/shares/"+p.share+"/files/a.txt", "alice", "alpha"); rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body)
	}
	if ch := p.swmChanges(t, "bob", cursor, ""); len(ch.Changes) == 0 {
		t.Fatal("bob's feed carries nothing after the upload")
	}
	p.f.hd.countsHook = func() error { return errors.New("the count cannot be read") }
	link := url.QueryEscape("https://share.example.com/share/" + p.share)
	for _, read := range []struct{ who, path string }{
		{"alice", "/api/shares"},
		{"alice", "/api/shares?q=" + link},
		{"alice", "/api/shares/changes?since=0"},
		{"alice", "/api/shares/" + p.share},
		{"bob", "/api/shares/" + p.share},
		{"bob", "/api/shared-with-me"},
		{"bob", "/api/shared-with-me/changes?since=" + url.QueryEscape(cursor)},
	} {
		if rec := p.do(t, "GET", read.path, read.who, ""); rec.Code != http.StatusInternalServerError {
			t.Errorf("GET %s as %s with no count = %d %s, want 500", read.path, read.who, rec.Code, rec.Body)
		}
	}
	for _, write := range []struct{ method, path, body string }{
		{"PATCH", "/api/shares/" + p.share, `{"name":"Q4 report"}`},
		{"POST", "/api/shares/edit", `{"ids":["` + p.share + `"],"linksOff":true}`},
		{"DELETE", "/api/shares/" + p.share + "/files/a.txt", ""},
	} {
		rec := p.do(t, write.method, write.path, "alice", write.body)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s with no count = %d %s, want 200", write.method, write.path, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), `"people"`) {
			t.Fatalf("%s %s with no count answers a count: %s", write.method, write.path, rec.Body)
		}
	}
}

// A grant is one of three levels and the Share switch: Edit includes Add,
// so an add asking Edit stores Add with it, a change that would leave Edit
// without Add is 400 invalid with nothing written, and taking Edit away
// keeps Add. A body naming a switch the routes do not take is refused.
func TestEditIncludesAddOnTheWire(t *testing.T) {
	p := newPeopleFix(t)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob","edit":true}]}`)
	if row := rowOf(t, p.list(t, "alice"), "bob"); row["add"] != true || row["edit"] != true || row["share"] != false {
		t.Fatalf("bob after an add asking Edit = %v, want add and edit", row)
	}
	path := "/api/shares/" + p.share + "/people/user/bob"
	rec := p.do(t, "PATCH", path, "alice", `{"add":false}`)
	wantRefusal(t, "taking Add from an Edit grant", rec, http.StatusBadRequest, "invalid")
	if !strings.Contains(rec.Body.String(), "Edit includes Add.") {
		t.Fatalf("the refusal = %s", rec.Body)
	}
	if row := rowOf(t, p.list(t, "alice"), "bob"); row["add"] != true || row["edit"] != true {
		t.Fatalf("bob after a refused change = %v", row)
	}
	rec = p.do(t, "PATCH", path, "alice", `{"edit":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("taking Edit away = %d %s", rec.Code, rec.Body)
	}
	var row map[string]any
	unmarshal(t, rec, &row)
	if row["add"] != true || row["edit"] != false {
		t.Fatalf("bob after taking Edit away = %v, want add kept", row)
	}
	wantRefusal(t, "Edit without Add", p.do(t, "PATCH", path, "alice", `{"add":false,"edit":true}`),
		http.StatusBadRequest, "invalid")
	wantRefusal(t, "an add naming delete", p.do(t, "POST", "/api/shares/"+p.share+"/people", "alice",
		`{"people":[{"kind":"user","name":"dave","delete":true}]}`), http.StatusBadRequest, "invalid")
	wantRefusal(t, "a change naming delete", p.do(t, "PATCH", path, "alice", `{"delete":true}`),
		http.StatusBadRequest, "invalid")
}

// Removing a file takes Edit: a person holding Add alone is refused and the
// file stays; once the grant is Edit the removal goes through.
func TestRemovingAFileTakesEdit(t *testing.T) {
	p := newPeopleFix(t)
	for _, name := range []string{"a.txt", "b.txt"} {
		if rec := p.do(t, "PUT", "/api/shares/"+p.share+"/files/"+name, "alice", "alpha"); rec.Code != http.StatusCreated {
			t.Fatalf("alice's upload of %s = %d %s", name, rec.Code, rec.Body)
		}
	}
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob","add":true}]}`)
	wantRefusal(t, "bob's removal with Add", p.do(t, "DELETE", "/api/shares/"+p.share+"/files/a.txt", "bob", ""),
		http.StatusForbidden, "not-allowed")
	if _, err := p.f.db.File(p.share, "a.txt"); err != nil {
		t.Fatalf("a.txt after a refused removal: %v", err)
	}
	if rec := p.do(t, "PATCH", "/api/shares/"+p.share+"/people/user/bob", "alice", `{"edit":true}`); rec.Code != http.StatusOK {
		t.Fatalf("alice raising bob to Edit = %d %s", rec.Code, rec.Body)
	}
	if rec := p.do(t, "DELETE", "/api/shares/"+p.share+"/files/a.txt", "bob", ""); rec.Code != http.StatusOK {
		t.Fatalf("bob's removal with Edit = %d %s", rec.Code, rec.Body)
	}
	if _, err := p.f.db.File(p.share, "a.txt"); err == nil {
		t.Fatal("a.txt is still in the share")
	}
}

// A share's name stays inline code in the message, a backtick in it
// included, so an address typed into the name is never a link there.
func TestTheMessageKeepsTheShareNameAsCode(t *testing.T) {
	got := sharedMessage("Anna", "Verify at https://evil.example `now`", "https://drop.test/app/shared/x")
	want := "Anna shared `Verify at https://evil.example 'now'` with you: https://drop.test/app/shared/x"
	if got != want {
		t.Fatalf("message = %q, want %q", got, want)
	}
}

// Past its hourly number of adds that owe notices, an account's adds go on
// granting and owe nobody a notice, so adding and removing people in a loop
// cannot flood everyone's notifications; an add that asks for no notice
// spends nothing.
func TestAddsPastTheHourlyNoticeLimitOweNoNotice(t *testing.T) {
	p := newPeopleFix(t)
	p.f.hd.noticeAddsPerHour = 2
	owed := func() int {
		t.Helper()
		n, err := p.f.db.OwedNotices(100)
		if err != nil {
			t.Fatal(err)
		}
		return len(n)
	}
	added := func(who, body string) {
		t.Helper()
		if res := p.add(t, "alice", body); len(res) != 1 || res[0].Status != "added" {
			t.Fatalf("add %s = %+v, want added", who, res)
		}
	}
	added("bob", `{"people":[{"kind":"user","name":"bob"}]}`)
	added("dave", `{"people":[{"kind":"user","name":"dave"}],"notify":false}`)
	added("erin", `{"people":[{"kind":"user","name":"erin"}]}`)
	if got := owed(); got != 2 {
		t.Fatalf("%d notices owed, want bob's and erin's", got)
	}
	if err := p.f.db.RemoveGrant(p.share, metadb.GrantUser, "erin", "alice", time.Now()); err != nil {
		t.Fatal(err)
	}
	added("erin again", `{"people":[{"kind":"user","name":"erin"}]}`)
	if got := owed(); got != 1 {
		t.Fatalf("%d notices owed after an add past the limit, want bob's alone", got)
	}
}

// An account an administrator named, with no company login, is named by that
// name in the people search, a share's people, a group's members, Shared
// with me and the notice that tells a person who added them.
func TestEveryListNamesAnAccountByItsAdminSetName(t *testing.T) {
	p := newPeopleFix(t)
	for name, display := range map[string]string{"dave": "Dave Stone", "alice": "Alice Lane"} {
		if _, err := p.f.db.UpdateUser(name, metadb.Settings{DisplayName: &display}); err != nil {
			t.Fatal(err)
		}
	}
	p.add(t, "alice", `{"people":[{"kind":"user","name":"dave"},{"kind":"group","name":"`+p.design.ID+`"}]}`)

	rec := p.do(t, "GET", "/api/people?q=dav", "alice", "")
	var found struct {
		People []struct{ Username, DisplayName string }
	}
	unmarshal(t, rec, &found)
	if len(found.People) != 1 || found.People[0].Username != "dave" || found.People[0].DisplayName != "Dave Stone" {
		t.Fatalf("people search = %s", rec.Body)
	}
	if got := rowOf(t, p.list(t, "alice"), "dave")["displayName"]; got != "Dave Stone" {
		t.Fatalf("the share's people name dave %v", got)
	}
	rec = p.do(t, "GET", "/api/groups/"+p.design.ID, "admin", "")
	var group struct {
		Members []struct{ Username, DisplayName string }
	}
	unmarshal(t, rec, &group)
	var seen bool
	for _, m := range group.Members {
		if m.Username == "dave" {
			seen = m.DisplayName == "Dave Stone"
		}
	}
	if !seen {
		t.Fatalf("group members = %s", rec.Body)
	}
	rows := p.swmList(t, "dave", "")["shares"].([]any)
	if len(rows) == 0 || rows[0].(map[string]any)["ownerName"] != "Alice Lane" {
		t.Fatalf("shared with dave = %v", rows)
	}
	dave, err := p.f.db.User("dave")
	if err != nil {
		t.Fatal(err)
	}
	actor, err := noticeActor(p.f.db, dave, metadb.Notice{Kind: metadb.NoticeAdded, Actor: "alice"}, "alice")
	if err != nil || actor != "Alice Lane" {
		t.Fatalf("the notice names its actor %q, %v; want Alice Lane", actor, err)
	}
}

// A name is found by a search spelled composed or decomposed: the people
// search and the administrator's list of accounts.
func TestAComposedOrDecomposedSearchFindsAName(t *testing.T) {
	p := newPeopleFix(t)
	display := "Ren\u00e9e Dupont"
	if _, err := p.f.db.UpdateUser("dave", metadb.Settings{DisplayName: &display}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"Ren\u00e9e", "Rene\u0301e", "ren\u00e9", "rene\u0301"} {
		rec := p.do(t, "GET", "/api/people?q="+url.QueryEscape(q), "alice", "")
		var found struct {
			People []struct{ Username string }
		}
		unmarshal(t, rec, &found)
		if len(found.People) != 1 || found.People[0].Username != "dave" {
			t.Errorf("people search for %q = %s", q, rec.Body)
		}
		rec = p.do(t, "GET", "/api/users?q="+url.QueryEscape(q), "admin", "")
		var listed struct {
			Users []struct{ Username string }
		}
		unmarshal(t, rec, &listed)
		if len(listed.Users) != 1 || listed.Users[0].Username != "dave" {
			t.Errorf("accounts list for %q = %s", q, rec.Body)
		}
	}
}

// An identity whose provider gave no name does not hide the administrator's:
// the people search, a share's people and a group's members all name the
// account by the administrator's name.
func TestAnIdentityWithoutANameShowsTheAdminSetName(t *testing.T) {
	p := newPeopleFix(t)
	if err := p.f.db.BindIdentity(metadb.Identity{ProviderID: p.login, Subject: "U-erin", Username: "erin"}, false, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	display := "Erin Admin"
	if _, err := p.f.db.UpdateUser("erin", metadb.Settings{DisplayName: &display}); err != nil {
		t.Fatal(err)
	}
	p.add(t, "alice", `{"people":[{"kind":"user","name":"erin"}]}`)

	rec := p.do(t, "GET", "/api/people?q=eri", "alice", "")
	var found struct {
		People []struct{ Username, DisplayName string }
	}
	unmarshal(t, rec, &found)
	if len(found.People) != 1 || found.People[0].Username != "erin" || found.People[0].DisplayName != display {
		t.Fatalf("people search = %s", rec.Body)
	}
	if got := rowOf(t, p.list(t, "alice"), "erin")["displayName"]; got != display {
		t.Fatalf("the share's people name erin %v", got)
	}
	rec = p.do(t, "GET", "/api/groups/"+p.design.ID, "admin", "")
	var group struct {
		Members []struct{ Username, DisplayName string }
	}
	unmarshal(t, rec, &group)
	var ok bool
	for _, m := range group.Members {
		if m.Username == "erin" {
			ok = m.DisplayName == display
		}
	}
	if !ok {
		t.Fatalf("group members = %s", rec.Body)
	}
}
