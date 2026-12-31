package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

// swmList is GET /api/shared-with-me as who, decoded loosely.
func (p *peopleFix) swmList(t *testing.T, who, query string) map[string]any {
	t.Helper()
	rec := p.do(t, "GET", "/api/shared-with-me"+query, who, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("shared-with-me as %s = %d %s", who, rec.Code, rec.Body)
	}
	var out map[string]any
	unmarshal(t, rec, &out)
	return out
}

type swmChanges struct {
	Reset   bool `json:"reset"`
	Changes []struct {
		Share   map[string]any `json:"share"`
		Removed string         `json:"removed"`
	} `json:"changes"`
	Cursor string `json:"cursor"`
	More   bool   `json:"more"`
}

func (p *peopleFix) swmChanges(t *testing.T, who, since string, extra string) swmChanges {
	t.Helper()
	rec := p.do(t, "GET", "/api/shared-with-me/changes?since="+url.QueryEscape(since)+extra, who, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("changes as %s = %d %s", who, rec.Code, rec.Body)
	}
	var out swmChanges
	unmarshal(t, rec, &out)
	return out
}

func idsOf(t *testing.T, list map[string]any) []string {
	t.Helper()
	var ids []string
	for _, s := range list["shares"].([]any) {
		ids = append(ids, s.(map[string]any)["id"].(string))
	}
	return ids
}

func TestSharedWithMeListsWhatWasGiven(t *testing.T) {
	p := newPeopleFix(t)
	second := p.newShare(t, "alice", "Roadmap")
	if rec := p.do(t, "PATCH", "/api/shares/"+second, "alice", `{"password":"s3cret-pw"}`); rec.Code != http.StatusOK {
		t.Fatalf("set password = %d %s", rec.Code, rec.Body)
	}
	if rec := p.do(t, "PUT", "/api/shares/"+second+"/files/a.txt", "alice", "hello"); rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body)
	}
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob","edit":true}]}`)
	if rec := p.do(t, "POST", "/api/shares/"+second+"/people", "alice", `{"people":[{"kind":"user","name":"bob"}]}`); rec.Code != http.StatusOK {
		t.Fatalf("add on the second = %d %s", rec.Code, rec.Body)
	}

	list := p.swmList(t, "bob", "")
	if ids := idsOf(t, list); !slices.Equal(ids, []string{second, p.share}) {
		t.Fatalf("ids = %v, want the newest grant first: %v", ids, []string{second, p.share})
	}
	if list["cursor"] == "" || list["nextCursor"] != nil {
		t.Fatalf("cursor %v nextCursor %v", list["cursor"], list["nextCursor"])
	}
	rows := list["shares"].([]any)
	first := rows[1].(map[string]any)
	if first["owner"] != "alice" || first["grantedBy"] != "alice" || first["grantedAt"] == nil {
		t.Fatalf("row = %v, want owner, grantedBy and grantedAt", first)
	}
	if r := first["rights"].(map[string]any); r["edit"] != true || r["add"] != true || r["share"] != false || len(r) != 3 {
		t.Fatalf("rights = %v, want edit with the add it includes", r)
	}
	for _, row := range rows {
		m := row.(map[string]any)
		for _, hidden := range []string{"password", "hasPassword", "pending", "pinnedAt", "notify", "seenAt", "incoming", "source", "sources", "linked", "visitors"} {
			if _, ok := m[hidden]; ok {
				t.Fatalf("row carries %q: %v", hidden, m)
			}
		}
	}
	raw := p.do(t, "GET", "/api/shared-with-me", "bob", "").Body.String()
	for _, hidden := range []string{"s3cret-pw", `"password"`, `"hasPassword"`, `"visitors"`, `"fileKey"`, `"key"`} {
		if strings.Contains(raw, hidden) {
			t.Fatalf("the body carries %s: %s", hidden, raw)
		}
	}
	if !strings.Contains(raw, "a.txt") {
		t.Fatalf("the second share's file is not listed: %s", raw)
	}
	if list := p.swmList(t, "erin", ""); len(idsOf(t, list)) != 0 {
		t.Fatalf("erin, granted nothing, lists %v", list["shares"])
	}
}

func TestSharedWithMePagesNewestFirst(t *testing.T) {
	p := newPeopleFix(t)
	ids := []string{p.share}
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}]}`)
	for _, name := range []string{"B", "C", "D"} {
		id := p.newShare(t, "alice", name)
		ids = append(ids, id)
		if rec := p.do(t, "POST", "/api/shares/"+id+"/people", "alice", `{"people":[{"kind":"user","name":"bob"}]}`); rec.Code != http.StatusOK {
			t.Fatalf("add = %d %s", rec.Code, rec.Body)
		}
	}
	slices.Reverse(ids)
	var got []string
	after := ""
	for pages := 0; pages < 5; pages++ {
		q := "?limit=3"
		if after != "" {
			q += "&after=" + url.QueryEscape(after)
		}
		list := p.swmList(t, "bob", q)
		got = append(got, idsOf(t, list)...)
		next, _ := list["nextCursor"].(string)
		if next == "" {
			break
		}
		after = next
	}
	if !slices.Equal(got, ids) {
		t.Fatalf("paged ids = %v, want %v", got, ids)
	}
	if rec := p.do(t, "GET", "/api/shared-with-me?after=junk", "bob", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("a bad cursor = %d %s, want 400", rec.Code, rec.Body)
	}
}

func TestSharedWithMeChangesFollowContentAndRemoval(t *testing.T) {
	p := newPeopleFix(t)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}]}`)
	cursor := p.swmList(t, "bob", "")["cursor"].(string)
	if ch := p.swmChanges(t, "bob", cursor, ""); ch.Reset || len(ch.Changes) != 0 || ch.More {
		t.Fatalf("nothing happened yet, got %+v", ch)
	}

	if rec := p.do(t, "PATCH", "/api/shares/"+p.share, "alice", `{"name":"Q3 final"}`); rec.Code != http.StatusOK {
		t.Fatalf("rename = %d %s", rec.Code, rec.Body)
	}
	ch := p.swmChanges(t, "bob", cursor, "")
	if len(ch.Changes) != 1 || ch.Changes[0].Share == nil || ch.Changes[0].Share["name"] != "Q3 final" || ch.Changes[0].Share["ownerName"] == nil && ch.Changes[0].Share["owner"] != "alice" {
		t.Fatalf("after a rename: %+v", ch)
	}
	if _, ok := ch.Changes[0].Share["password"]; ok {
		t.Fatalf("a change row carries the password: %v", ch.Changes[0].Share)
	}
	// Edits that bob cannot see leave carol and erin out of it entirely.
	if ch := p.swmChanges(t, "carol", cursor, ""); len(ch.Changes) != 0 {
		t.Fatalf("carol, granted nothing, is told of %+v", ch)
	}

	cursor = ch.Cursor
	if rec := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/user/bob", "alice", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("remove = %d %s", rec.Code, rec.Body)
	}
	ch = p.swmChanges(t, "bob", cursor, "")
	if len(ch.Changes) != 1 || ch.Changes[0].Removed != p.share || ch.Changes[0].Share != nil {
		t.Fatalf("after the grant went: %+v, want removed %s", ch, p.share)
	}
}

// A content row of a share the caller no longer views never becomes a share
// object: the batch names its id as removed.
func TestSharedWithMeChangesNeverCarryWhatTheCallerCannotView(t *testing.T) {
	p := newPeopleFix(t)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}]}`)
	cursor := p.swmList(t, "bob", "")["cursor"].(string)
	if rec := p.do(t, "PATCH", "/api/shares/"+p.share, "alice", `{"name":"after"}`); rec.Code != http.StatusOK {
		t.Fatalf("rename = %d %s", rec.Code, rec.Body)
	}
	if rec := p.do(t, "DELETE", "/api/shares/"+p.share+"/people/user/bob", "alice", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("remove = %d", rec.Code)
	}
	ch := p.swmChanges(t, "bob", cursor, "")
	for _, c := range ch.Changes {
		if c.Share != nil {
			t.Fatalf("a share object after the grant went: %+v", c.Share)
		}
	}
	if len(ch.Changes) != 1 || ch.Changes[0].Removed != p.share {
		t.Fatalf("changes = %+v, want the id removed", ch)
	}

	// An owner who is suspended takes their shares with them: the next feed
	// read names each as removed.
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}]}`)
	cursor = p.swmList(t, "bob", "")["cursor"].(string)
	disabled := true
	if _, err := p.f.db.UpdateUser("alice", metadb.Settings{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if ch := p.swmChanges(t, "bob", cursor, ""); ch.Reset || len(ch.Changes) != 1 || ch.Changes[0].Removed != p.share {
		t.Fatalf("after the owner was suspended: %+v, want the share removed", ch)
	}
	if list := p.swmList(t, "bob", ""); len(idsOf(t, list)) != 0 {
		t.Fatalf("a suspended owner's share is listed: %v", list["shares"])
	}
}

func TestSharedWithMeChangesResetForAnUnusableCursor(t *testing.T) {
	p := newPeopleFix(t)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}]}`)
	head := p.swmList(t, "bob", "")["cursor"].(string)
	n, _ := strconv.Atoi(head)
	for _, since := range []string{"", "junk", "-3", strconv.Itoa(n + 1000)} {
		ch := p.swmChanges(t, "bob", since, "")
		if !ch.Reset || ch.Cursor != head {
			t.Fatalf("since %q = %+v, want reset with cursor %s", since, ch, head)
		}
	}
}

func TestSharedWithMeChangesPage(t *testing.T) {
	p := newPeopleFix(t)
	cursor := p.swmList(t, "bob", "")["cursor"].(string)
	var ids []string
	for _, name := range []string{"B", "C", "D"} {
		id := p.newShare(t, "alice", name)
		ids = append(ids, id)
		if rec := p.do(t, "POST", "/api/shares/"+id+"/people", "alice", `{"people":[{"kind":"user","name":"bob"}]}`); rec.Code != http.StatusOK {
			t.Fatalf("add = %d %s", rec.Code, rec.Body)
		}
	}
	var got []string
	for i := 0; i < 5; i++ {
		ch := p.swmChanges(t, "bob", cursor, "&limit=2")
		if ch.Reset {
			t.Fatalf("reset mid-page")
		}
		for _, c := range ch.Changes {
			got = append(got, c.Share["id"].(string))
		}
		cursor = ch.Cursor
		if !ch.More {
			break
		}
	}
	if !slices.Equal(got, ids) {
		t.Fatalf("paged changes = %v, want %v", got, ids)
	}
}

func TestSharedWithMeOmitsInboxesAndOwnShares(t *testing.T) {
	p := newPeopleFix(t)
	own := p.newShare(t, "bob", "Bob's own")
	if rec := p.do(t, "POST", "/api/shares/"+own+"/people", "bob", `{"people":[{"kind":"group","name":"`+p.design.ID+`"}]}`); rec.Code != http.StatusOK {
		t.Fatalf("bob shares his own with Design = %d %s", rec.Code, rec.Body)
	}
	rec := p.do(t, "POST", "/api/shares", "alice", `{"name":"drop","receive":true}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("inbox = %d %s", rec.Code, rec.Body)
	}
	var made struct{ ID string }
	unmarshal(t, rec, &made)
	// The storage refuses to grant an inbox through the API or not; either
	// way it never lists.
	_, _, _, _ = p.f.db.PutGrants(made.ID, []metadb.GrantInput{{Kind: "user", Name: "bob"}}, metadb.GrantOpts{By: "alice"})
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"group","name":"`+p.design.ID+`"}]}`)); !slices.Equal(got, []string{p.design.ID + " added"}) {
		t.Fatalf("group add = %v", got)
	}

	list := p.swmList(t, "bob", "")
	if ids := idsOf(t, list); !slices.Equal(ids, []string{p.share}) {
		t.Fatalf("bob lists %v, want only alice's share %s (no inbox, not his own)", ids, p.share)
	}
	// dave is in Design too and sees bob's share and alice's.
	if ids := idsOf(t, p.swmList(t, "dave", "")); len(ids) != 2 {
		t.Fatalf("dave lists %v, want both shares", ids)
	}
	me := p.do(t, "GET", "/api/me", "bob", "")
	var out map[string]any
	unmarshal(t, me, &out)
	if out["sharedWithMe"] != float64(1) {
		t.Fatalf("/api/me sharedWithMe = %v, want 1", out["sharedWithMe"])
	}
}

func TestASoloServerSaysNoPeopleSharing(t *testing.T) {
	h, b := newTestAPIBackend(t)
	user := seedUser(t, b.DB, "alice")
	seedUser(t, b.DB, "bob")
	me := func(tok string) map[string]any {
		var out map[string]any
		unmarshal(t, doReq(t, h, "GET", "/api/me", tok, ""), &out)
		return out
	}
	// An administrator sees every account, so the server is not solo to
	// them; the account that sees nobody is told nothing.
	if out := me(testToken); out["peopleSharing"] != true {
		t.Fatalf("an administrator's /api/me = %v, want peopleSharing", out)
	}
	{
		out := me(user)
		if _, ok := out["peopleSharing"]; ok {
			t.Fatalf("a solo server's /api/me says peopleSharing: %v", out)
		}
		if _, ok := out["sharedWithMe"]; ok {
			t.Fatalf("a solo server's /api/me carries sharedWithMe: %v", out)
		}
	}
	if err := b.DB.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{user, testToken} {
		if out := me(tok); out["peopleSharing"] != true {
			t.Fatalf("with everyone seeing everyone /api/me = %v, want peopleSharing", out)
		}
	}
}

// Shared with me is served on a fresh server with nothing set: the list and
// its feed answer, and /api/me counts nothing while nothing is shared.
func TestSharedWithMeIsServedOnAFreshServer(t *testing.T) {
	h, b := newTestAPIBackend(t)
	user := seedUser(t, b.DB, "alice")
	for _, path := range []string{"/api/shared-with-me", "/api/shared-with-me/changes"} {
		if rec := doReq(t, h, "GET", path, user, ""); rec.Code != http.StatusOK {
			t.Fatalf("%s = %d %s, want 200", path, rec.Code, rec.Body)
		}
	}
	var out map[string]json.RawMessage
	unmarshal(t, doReq(t, h, "GET", "/api/me", user, ""), &out)
	for _, k := range []string{"sharedWithMe", "peopleSharing"} {
		if _, ok := out[k]; ok {
			t.Fatalf("/api/me carries %s with nothing shared and nobody seen: %v", k, out)
		}
	}
}

// The granter is named by the people list's rule: the owner, the caller, or
// someone the caller sees; a Share holder the caller shares no group with is
// not named in the list or in the feed.
func TestSharedWithMeNamesAGranterOnlyToSomeoneWhoCouldSeeThem(t *testing.T) {
	p := newPeopleFix(t)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"dave","share":true}]}`)
	cursor := p.swmList(t, "carol", "")["cursor"].(string)
	erinCursor := p.swmList(t, "erin", "")["cursor"].(string)
	body := `{"people":[{"kind":"user","name":"carol"},{"kind":"user","name":"erin"}]}`
	if got := statuses(p.add(t, "dave", body)); !slices.Equal(got, []string{"carol added", "erin added"}) {
		t.Fatalf("dave adds = %v", got)
	}
	// carol leaves Ops: she no longer shares a group with dave, and the
	// grant she holds stays.
	if err := p.f.db.RemoveGroupMember(p.ops.ID, "carol", time.Now()); err != nil {
		t.Fatal(err)
	}

	grantedBy := func(who string) (string, string) {
		rec := p.do(t, "GET", "/api/shared-with-me", who, "")
		var out struct {
			Shares []map[string]any `json:"shares"`
		}
		unmarshal(t, rec, &out)
		if len(out.Shares) != 1 {
			t.Fatalf("%s lists %s", who, rec.Body)
		}
		g, _ := out.Shares[0]["grantedBy"].(string)
		return g, rec.Body.String()
	}
	if g, raw := grantedBy("carol"); g != "" || strings.Contains(raw, "dave") {
		t.Fatalf("carol is told of an unseen granter: %s", raw)
	}
	if g, _ := grantedBy("erin"); g != "dave" {
		t.Fatalf("erin sees dave and is told he granted, got %q", g)
	}

	// The feed never names a granter either way.
	for who, since := range map[string]string{"carol": cursor, "erin": erinCursor} {
		rec := p.do(t, "GET", "/api/shared-with-me/changes?since="+url.QueryEscape(since), who, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("changes as %s = %d %s", who, rec.Code, rec.Body)
		}
		if who == "carol" && strings.Contains(rec.Body.String(), "dave") {
			t.Fatalf("carol's feed names the unseen granter: %s", rec.Body)
		}
		if strings.Contains(rec.Body.String(), "grantedBy") {
			t.Fatalf("the feed carries grantedBy: %s", rec.Body)
		}
	}
}

// An entry is a share object only when the caller views the share at the
// moment it is built: a journal row naming a share the caller cannot view,
// or one that is gone, becomes its bare id.
func TestSharedChangeEntriesJudgeAccessAtReadTime(t *testing.T) {
	p := newPeopleFix(t)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}]}`)
	bob, err := p.f.db.User("bob")
	if err != nil {
		t.Fatal(err)
	}
	carol, err := p.f.db.User("carol")
	if err != nil {
		t.Fatal(err)
	}
	gone := "ZZZZZZZZZZZZZZZZ"
	rows := []metadb.GrantChange{{ShareID: p.share}, {ShareID: gone}}

	got, err := p.f.hd.sharedChangeEntries(bob, rows)
	if err != nil || len(got) != 2 || got[0].Share == nil || got[0].Removed != "" || got[1].Removed != gone {
		t.Fatalf("for the grantee: %+v %v", got, err)
	}
	got, err = p.f.hd.sharedChangeEntries(carol, rows)
	if err != nil || len(got) != 2 || got[0].Share != nil || got[0].Removed != p.share || got[1].Removed != gone {
		t.Fatalf("for someone with no grant: %+v %v, want ids only", got, err)
	}
	// The share expired: the journal row says content, access is gone.
	past := time.Now().Add(-time.Hour)
	if _, err := p.f.db.UpdateShare(p.share, metadb.UpdateOptions{SetExpiry: true, ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	got, err = p.f.hd.sharedChangeEntries(bob, rows[:1])
	if err != nil || len(got) != 1 || got[0].Share != nil || got[0].Removed != p.share {
		t.Fatalf("for an expired share: %+v %v, want its id only", got, err)
	}
}

// rawChanges is GET /api/shared-with-me/changes as who, each entry as sent.
func (p *peopleFix) rawChanges(t *testing.T, who, since string) []map[string]any {
	t.Helper()
	rec := p.do(t, "GET", "/api/shared-with-me/changes?since="+url.QueryEscape(since), who, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("changes as %s = %d %s", who, rec.Code, rec.Body)
	}
	var out struct {
		Changes []map[string]any `json:"changes"`
	}
	unmarshal(t, rec, &out)
	return out.Changes
}

// A grant made with Notify on marks the entry it brings with notify:true
// and its journal seq, which a later change of the same share does not
// wash out; one made with Notify off carries seq and no flag.
func TestAGrantMadeWithoutNotifyCarriesNoFlag(t *testing.T) {
	p := newPeopleFix(t)
	cursor := p.swmList(t, "bob", "")["cursor"].(string)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}],"notify":true}`)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"erin"}],"notify":false}`)
	if rec := p.do(t, "PUT", "/api/shares/"+p.share+"/files/later.txt", "alice", "x"); rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body)
	}
	bob := p.rawChanges(t, "bob", cursor)
	if len(bob) != 1 || bob[0]["notify"] != true || bob[0]["share"] == nil {
		t.Fatalf("bob's entries = %v, want the share with notify", bob)
	}
	if seq, ok := bob[0]["seq"].(float64); !ok || seq <= 0 {
		t.Fatalf("bob's entry carries seq %v", bob[0]["seq"])
	}
	erin := p.rawChanges(t, "erin", cursor)
	if len(erin) != 1 || erin[0]["seq"] == nil {
		t.Fatalf("erin's entries = %v", erin)
	}
	if _, ok := erin[0]["notify"]; ok {
		t.Fatalf("a grant made without Notify carries the flag: %v", erin[0])
	}
	if later := p.rawChanges(t, "bob", strconv.FormatInt(int64(bob[0]["seq"].(float64)), 10)); len(later) != 0 {
		t.Fatalf("read from the entry's own seq, bob is told again: %v", later)
	}
}

// A notify entry carries when its grant was made, the instant the push
// judges presence at, and who made it as the push names them; an entry
// without Notify carries neither.
func TestANotifyEntryCarriesItsTimeAndActor(t *testing.T) {
	p := newPeopleFix(t)
	cursor := p.swmList(t, "bob", "")["cursor"].(string)
	before := time.Now().Add(-time.Second)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}],"notify":true}`)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"erin"}],"notify":false}`)
	bob := p.rawChanges(t, "bob", cursor)
	if len(bob) != 1 || bob[0]["actor"] != "alice" {
		t.Fatalf("bob's entry = %v, want actor alice", bob)
	}
	at, err := time.Parse(time.RFC3339Nano, fmt.Sprint(bob[0]["at"]))
	if err != nil || at.Before(before) || at.After(time.Now().Add(time.Second)) {
		t.Fatalf("bob's entry at = %v (%v)", bob[0]["at"], err)
	}
	erin := p.rawChanges(t, "erin", cursor)
	if _, ok := erin[0]["at"]; ok {
		t.Fatalf("an entry without Notify carries at: %v", erin[0])
	}
	if _, ok := erin[0]["actor"]; ok {
		t.Fatalf("an entry without Notify carries actor: %v", erin[0])
	}
}

// sharedWatch is GET /api/shares/watch as who with since and, unless it is
// "-", the Shared with me cursor shared, each answer as sent.
func (p *peopleFix) sharedWatch(t *testing.T, who, since, shared string) map[string]any {
	t.Helper()
	path := "/api/shares/watch?since=" + url.QueryEscape(since)
	if shared != "-" {
		path += "&shared=" + url.QueryEscape(shared)
	}
	rec := p.do(t, "GET", path, who, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("watch as %s = %d %s", who, rec.Code, rec.Body)
	}
	var out map[string]any
	unmarshal(t, rec, &out)
	return out
}

// A watch following Shared with me wakes when the account is given a share,
// though its own listing did not change, and answers the feed's new cursor.
func TestWatchWakesForAGrantee(t *testing.T) {
	p := newPeopleFix(t)
	p.f.hd.watch.watchTimeout = 10 * time.Second
	since := p.sharedWatch(t, "bob", "", "-")["cursor"].(string)
	shared := p.swmList(t, "bob", "")["cursor"].(string)
	done := make(chan map[string]any, 1)
	start := time.Now()
	go func() { done <- p.sharedWatch(t, "bob", since, shared) }()
	time.Sleep(200 * time.Millisecond)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}],"notify":true}`)
	select {
	case got := <-done:
		if got["changed"] != false || got["shared"] == nil || got["shared"] == shared || time.Since(start) > 5*time.Second {
			t.Fatalf("the watch answered %v after %s", got, time.Since(start))
		}
		if ch := p.rawChanges(t, "bob", shared); len(ch) != 1 || ch[0]["notify"] != true {
			t.Fatalf("the feed from the old cursor = %v", ch)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("the watch did not wake for the grant")
	}
}

// The answer names the Shared with me cursor only when it moved: a watch
// whose feed did not move and a watch that does not follow the feed answer
// without it. A watch asking with an empty cursor is answered the feed's
// head.
func TestTheWatchAnswerOmitsSharedWhenUnmoved(t *testing.T) {
	p := newPeopleFix(t)
	p.f.hd.watch.watchTimeout = 300 * time.Millisecond
	since := p.sharedWatch(t, "bob", "", "-")["cursor"].(string)
	shared := p.swmList(t, "bob", "")["cursor"].(string)
	if got := p.sharedWatch(t, "bob", since, shared); got["shared"] != nil {
		t.Fatalf("an unmoved feed answered %v", got)
	}
	if got := p.sharedWatch(t, "bob", since, "-"); got["shared"] != nil {
		t.Fatalf("a watch not following the feed answered %v", got)
	}
	if got := p.sharedWatch(t, "bob", since, ""); got["shared"] != shared {
		t.Fatalf("a watch with no cursor answered %v, want the head %s", got, shared)
	}
}

// A wake that finds nothing of the caller's in the feed moves the wait's own
// cursor to the head it judged, so the next wake of the same wait reads only
// the rows written after it; the answer still names no cursor until the
// feed moves for the caller.
func TestAQuietWakeReadsTheFeedOnFromWhereItLooked(t *testing.T) {
	p := newPeopleFix(t)
	shared := p.swmList(t, "bob", "")["cursor"].(string)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"dave"}]}`)
	g := &grantFollow{since: shared}
	if err := p.f.hd.grantsMoved(g, "bob"); err != nil {
		t.Fatal(err)
	}
	head, err := p.f.db.GrantCursor()
	if err != nil {
		t.Fatal(err)
	}
	if g.moved != "" || g.since != head || head == shared {
		t.Fatalf("after a wake with nothing of bob's: since %q, moved %q; want since at the head %q (from %q) and not moved",
			g.since, g.moved, head, shared)
	}
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}]}`)
	if err := p.f.hd.grantsMoved(g, "bob"); err != nil {
		t.Fatal(err)
	}
	if now, _ := p.f.db.GrantCursor(); g.moved != now {
		t.Fatalf("after a grant to bob: moved %q, want the head %q", g.moved, now)
	}
}

// A wait that ends with nothing of the caller's in the feed, though other
// people's rows were written, answers how far it looked as sharedSeen and
// never as shared; a watch from that cursor answers neither while the feed
// stays as it is, and the caller's own feed read from it loses nothing.
func TestAQuietWaitAnswersHowFarItLooked(t *testing.T) {
	p := newPeopleFix(t)
	p.f.hd.watch.watchTimeout = 300 * time.Millisecond
	since := p.sharedWatch(t, "bob", "", "-")["cursor"].(string)
	shared := p.swmList(t, "bob", "")["cursor"].(string)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"dave"}]}`)
	head, err := p.f.db.GrantCursor()
	if err != nil {
		t.Fatal(err)
	}
	got := p.sharedWatch(t, "bob", since, shared)
	if got["shared"] != nil || got["sharedSeen"] != head || head == shared {
		t.Fatalf("a quiet wait past other people's rows answered %v, want sharedSeen %q and no shared", got, head)
	}
	if got := p.sharedWatch(t, "bob", since, head); got["shared"] != nil || got["sharedSeen"] != nil {
		t.Fatalf("a quiet wait from the cursor it was given answered %v, want neither cursor", got)
	}
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}]}`)
	if got := p.sharedWatch(t, "bob", since, head); got["shared"] == nil || got["sharedSeen"] != nil {
		t.Fatalf("a watch after a grant to bob answered %v, want shared alone", got)
	}
	if ch := p.rawChanges(t, "bob", head); len(ch) != 1 {
		t.Fatalf("bob's feed from the cursor a quiet wait answered = %v, want his one grant", ch)
	}
}

// referenceChangeEntries builds the grantee feed's entries one share at a
// time through the single-share rules (granteeAccess, granteeRow,
// peopleOf, noticeActor): the batched sharedChangeEntries answers exactly this.
func referenceChangeEntries(t *testing.T, h *handler, u metadb.User, changes []metadb.GrantChange) []sharedChange {
	t.Helper()
	out := make([]sharedChange, 0, len(changes))
	for _, c := range changes {
		d, err := h.db.Share(c.ShareID)
		if c.Removed || err != nil {
			out = append(out, sharedChange{Removed: c.ShareID, Seq: c.Seq})
			continue
		}
		a, err := h.granteeAccess(viewOf(d), u.Username)
		if err != nil {
			out = append(out, sharedChange{Removed: c.ShareID, Seq: c.Seq})
			continue
		}
		so := h.granteeRow(h.viewFrom(d), shareAccess{Access: a, Caller: u})
		if so.People, err = h.peopleOf(d.ID); err != nil {
			t.Fatal(err)
		}
		entry := sharedChange{Share: &so, Seq: c.Seq, Notify: c.Notify}
		if c.Notify {
			at := c.At
			entry.At = &at
			if entry.Actor, err = noticeActor(h.db, u, metadb.Notice{Kind: metadb.NoticeAdded, Actor: c.Actor}, d.Owner); err != nil {
				t.Fatal(err)
			}
		}
		out = append(out, entry)
	}
	return out
}

// A feed page of several shares from the same owners, given by people the
// caller sees and by one they do not, a share they no longer view among
// them, answers what each entry answers built on its own.
func TestSharedChangeEntriesOfOneOwnerMatchEachBuiltAlone(t *testing.T) {
	p := newPeopleFix(t)
	cursor := p.swmList(t, "bob", "")["cursor"].(string)
	// Everyone lets carol, alice, bob and erin grant to one another; once it
	// is off again, bob and erin no longer see carol.
	if err := p.f.db.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	grant := func(who, id, body string) {
		t.Helper()
		rec := p.do(t, "POST", "/api/shares/"+id+"/people", who, body)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "not-found") {
			t.Fatalf("grant by %s on %s = %d %s", who, id, rec.Code, rec.Body)
		}
	}
	var carols []string
	for _, name := range []string{"C1", "C2", "C3"} {
		id := p.newShare(t, "carol", name)
		carols = append(carols, id)
		grant("carol", id, `{"people":[{"kind":"user","name":"bob","edit":true}],"notify":true}`)
	}
	grant("carol", carols[2], `{"people":[{"kind":"user","name":"dave","share":true}]}`)
	grant("dave", carols[2], `{"people":[{"kind":"user","name":"erin"}],"notify":true}`)
	daves := p.newShare(t, "dave", "D1")
	grant("dave", daves, `{"people":[{"kind":"user","name":"carol","share":true}]}`)
	grant("carol", daves, `{"people":[{"kind":"user","name":"erin"},{"kind":"user","name":"bob"}],"notify":true}`)
	grant("alice", p.share, `{"people":[{"kind":"user","name":"bob"}],"notify":true}`)
	if rec := p.do(t, "DELETE", "/api/shares/"+carols[1]+"/people/user/bob", "carol", ""); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("remove bob = %d %s", rec.Code, rec.Body)
	}
	if err := p.f.db.SetWhoSeesWhom(metadb.WhoGroup, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, who := range []string{"bob", "erin"} {
		u, err := p.f.db.User(who)
		if err != nil {
			t.Fatal(err)
		}
		batch, err := p.f.db.GrantSince(cursor, who, changesMaxLimit)
		if err != nil {
			t.Fatal(err)
		}
		if len(batch.Changes) < 2 {
			t.Fatalf("%s's feed holds %d changes", who, len(batch.Changes))
		}
		got, err := p.f.hd.sharedChangeEntries(u, batch.Changes)
		if err != nil {
			t.Fatal(err)
		}
		gotJSON, _ := json.Marshal(got)
		wantJSON, _ := json.Marshal(referenceChangeEntries(t, p.f.hd, u, batch.Changes))
		if string(gotJSON) != string(wantJSON) {
			t.Fatalf("%s's entries\n got %s\nwant %s", who, gotJSON, wantJSON)
		}
		if who == "bob" && (strings.Count(string(gotJSON), `"ownerName":"Anna Smith"`) != 2 ||
			strings.Count(string(gotJSON), `"actor":"Anna Smith"`) != 2 || !strings.Contains(string(gotJSON), `"removed":"`+carols[1]+`"`)) {
			t.Fatalf("bob's entries do not name carol on her two shares or keep the one he lost: %s", gotJSON)
		}
	}
}

// /api/me counts what is shared with the caller no further than
// metadb.SharedCountCap, and says so with sharedWithMeCapped when the list
// holds more; up to the cap the count is exact and the field absent.
func TestMeSaysWhenTheSharedCountIsCapped(t *testing.T) {
	h, b := newTestAPIBackend(t)
	seedUser(t, b.DB, "alice")
	bob := seedUser(t, b.DB, "bob")
	if err := b.DB.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	share := func(n int) {
		t.Helper()
		for range n {
			d, err := b.DB.CreateShare(metadb.CreateOptions{Name: "x", Owner: "alice"})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := b.DB.PutGrants(d.ID, []metadb.GrantInput{{Kind: metadb.GrantUser, Name: "bob"}}, metadb.GrantOpts{By: "alice"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	me := func() map[string]any {
		var out map[string]any
		unmarshal(t, doReq(t, h, "GET", "/api/me", bob, ""), &out)
		return out
	}
	share(metadb.SharedCountCap)
	out := me()
	if _, capped := out["sharedWithMeCapped"]; capped || out["sharedWithMe"] != float64(metadb.SharedCountCap) {
		t.Fatalf("at the cap /api/me says sharedWithMe %v, sharedWithMeCapped %v", out["sharedWithMe"], out["sharedWithMeCapped"])
	}
	share(2)
	if out := me(); out["sharedWithMe"] != float64(metadb.SharedCountCap) || out["sharedWithMeCapped"] != true {
		t.Fatalf("past the cap /api/me says sharedWithMe %v, sharedWithMeCapped %v", out["sharedWithMe"], out["sharedWithMeCapped"])
	}
}
