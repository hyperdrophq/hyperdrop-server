package api

import (
	"database/sql"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

// ownerStatsExact fails the test unless every account's owner_stats row in
// the volume at dir (none reads as zeros) equals a recount of its shares.
func ownerStatsExact(t *testing.T, dir string) {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(dir, metadb.FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	rows, err := raw.Query(`SELECT username FROM users UNION SELECT owner FROM owner_stats ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	rows.Close()
	for _, n := range names {
		var kept, counted [3]int64
		if err := raw.QueryRow(`SELECT coalesce((SELECT shares FROM owner_stats WHERE owner = ?1), 0),
			coalesce((SELECT bytes FROM owner_stats WHERE owner = ?1), 0),
			coalesce((SELECT committed FROM owner_stats WHERE owner = ?1), 0)`, n).Scan(&kept[0], &kept[1], &kept[2]); err != nil {
			t.Fatal(err)
		}
		if err := raw.QueryRow(`SELECT count(*), coalesce(sum(bytes), 0), coalesce(sum(committed), 0) FROM shares WHERE owner = ?`, n).
			Scan(&counted[0], &counted[1], &counted[2]); err != nil {
			t.Fatal(err)
		}
		if kept != counted {
			t.Fatalf("owner_stats of %s = %v (shares, bytes, committed), a recount gives %v", n, kept, counted)
		}
	}
}

// giveTo is POST /api/shares/{id}/owner by who, naming username.
func (p *peopleFix) giveTo(t *testing.T, who, id, username string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": username})
	rec := p.do(t, "POST", "/api/shares/"+id+"/owner", who, string(body))
	ownerStatsExact(t, p.f.dir)
	return rec
}

func ownerIs(t *testing.T, db *metadb.DB, id, want string) {
	t.Helper()
	d, err := db.ShareCapped(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	if d.Owner != want {
		t.Fatalf("share %s is owned by %s, want %s", id, d.Owner, want)
	}
}

func wantCode(t *testing.T, what string, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status || errCode(t, rec.Body.String()) != code {
		t.Fatalf("%s = %d %s, want %d %s", what, rec.Code, rec.Body, status, code)
	}
}

// Review focus: the owner has a resumable upload half done. The change is
// refused share-busy while the part is staged, and once the upload finishes
// it goes through with both accounts' counts exact.
func TestChangeOwnerWaitsForAnOpenUpload(t *testing.T) {
	p := newPeopleFix(t)
	data := rangedBytes(3000)
	rec := putRange(t, p.f.h, p.tok["alice"], p.share, "big.bin", "sess-1", 0, 1000, 3000, data[:1000])
	if rec.Code != 202 {
		t.Fatalf("first chunk = %d %s", rec.Code, rec.Body)
	}
	wantCode(t, "a change while the upload is half done", p.giveTo(t, "alice", p.share, "bob"), http.StatusConflict, "share-busy")
	ownerIs(t, p.f.db, p.share, "alice")
	// The admin is told the same.
	wantCode(t, "an admin's change while the upload is half done", p.giveTo(t, "admin", p.share, "bob"), http.StatusConflict, "share-busy")

	rec = putRange(t, p.f.h, p.tok["alice"], p.share, "big.bin", "sess-1", 1000, 3000, 3000, data[1000:])
	if rec.Code != 201 {
		t.Fatalf("last chunk = %d %s", rec.Code, rec.Body)
	}
	ownerStatsExact(t, p.f.dir)
	rec = p.giveTo(t, "alice", p.share, "bob")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"owner":"bob"`) {
		t.Fatalf("the change once the upload is in = %d %s", rec.Code, rec.Body)
	}
	ownerIs(t, p.f.db, p.share, "bob")
	if u, err := p.f.db.Usage("bob"); err != nil || u.Bytes != 3000 || u.Committed != 1 || u.Shares != 1 {
		t.Fatalf("bob's usage = %+v, %v", u, err)
	}
	if u, err := p.f.db.Usage("alice"); err != nil || u != (metadb.OwnerUsage{}) {
		t.Fatalf("alice's usage = %+v, %v", u, err)
	}
	// The old owner views the share and writes nothing into it, until the
	// new owner lets them add; what they then write is charged to bob.
	if rec := doReq(t, p.f.h, "PUT", "/api/shares/"+p.share+"/files/more.txt", p.tok["alice"], "abc"); rec.Code != 403 {
		t.Fatalf("the old owner's upload after the change = %d %s, want it refused", rec.Code, rec.Body)
	}
	if rec := p.do(t, "PATCH", "/api/shares/"+p.share+"/people/user/alice", "bob", `{"add":true}`); rec.Code != 200 {
		t.Fatalf("bob letting alice add = %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, p.f.h, "PUT", "/api/shares/"+p.share+"/files/more.txt", p.tok["alice"], "abc"); rec.Code != 201 {
		t.Fatalf("the old owner's upload once she may add = %d %s", rec.Code, rec.Body)
	}
	ownerStatsExact(t, p.f.dir)
	if u, _ := p.f.db.Usage("bob"); u.Bytes != 3003 {
		t.Fatalf("bob's usage after alice's upload = %+v", u)
	}
}

// An administrator changes the owner of anyone's share, and from a web
// session only once it is elevated; a device token needs no elevation.
func TestAnAdminChangesOwnerWithElevation(t *testing.T) {
	p := newPeopleFix(t)
	raw := p.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	// A refusal the request gets anyway comes before the elevation.
	for _, c := range []struct {
		what, id, body, code string
		status               int
	}{
		{"an id of the wrong length", "abcdefghjkmn", `{"username":"carol"}`, "not-found", http.StatusNotFound},
		{"a well-formed id that names no share", shareid.NewID(), `{"username":"carol"}`, "not-found", http.StatusNotFound},
		{"the current owner named", p.share, `{"username":"alice"}`, "invalid", http.StatusBadRequest},
		{"a new owner that is no account", p.share, `{"username":"nobody"}`, "not-found", http.StatusNotFound},
	} {
		wantCode(t, "an unelevated admin session, "+c.what, p.f.req(t, "POST", "/api/shares/"+c.id+"/owner", raw, c.body), c.status, c.code)
	}
	body := `{"username":"carol"}`
	rec := p.f.req(t, "POST", "/api/shares/"+p.share+"/owner", raw, body)
	wantCode(t, "an unelevated admin session", rec, http.StatusForbidden, "web-elevation-required")
	ownerIs(t, p.f.db, p.share, "alice")
	if rec := p.f.req(t, "POST", "/api/web/session/elevate", raw, `{"currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`); rec.Code != 200 {
		t.Fatalf("elevate: %d %s", rec.Code, rec.Body)
	}
	if rec := p.f.req(t, "POST", "/api/shares/"+p.share+"/owner", raw, body); rec.Code != http.StatusOK {
		t.Fatalf("an elevated admin session = %d %s", rec.Code, rec.Body)
	}
	ownerStatsExact(t, p.f.dir)
	ownerIs(t, p.f.db, p.share, "carol")
	// The admin sees every account, carol's colleagues and strangers alike.
	if rec := p.giveTo(t, "admin", p.share, "erin"); rec.Code != http.StatusOK {
		t.Fatalf("an admin's device token = %d %s", rec.Code, rec.Body)
	}
	ownerIs(t, p.f.db, p.share, "erin")
	// A share that does not exist is the plain 404, for an admin too.
	wantCode(t, "a share that does not exist", p.giveTo(t, "admin", "abcdefghjkmn", "bob"), http.StatusNotFound, "not-found")
	// The history names the admin who made each change.
	evs, err := p.f.db.ShareEvents(p.share, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, e := range evs {
		lines = append(lines, e.Actor+" "+e.Action+" "+e.Detail)
	}
	if want := []string{"admin owner carol → erin", "admin owner alice → carol"}; !slices.Equal(lines, want) {
		t.Fatalf("history = %v, want %v", lines, want)
	}
}

// Someone a share is shared with cannot change its owner, whatever their
// switches; someone it is not shared with is told it does not exist.
func TestAGranteeCannotChangeOwner(t *testing.T) {
	p := newPeopleFix(t)
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob","add":true,"edit":true,"share":true}]}`)
	wantCode(t, "a grantee holding every switch", p.giveTo(t, "bob", p.share, "dave"), http.StatusForbidden, "not-allowed")
	wantCode(t, "a grantee giving it to themselves", p.giveTo(t, "bob", p.share, "bob"), http.StatusForbidden, "not-allowed")
	wantCode(t, "someone it is not shared with", p.giveTo(t, "carol", p.share, "dave"), http.StatusNotFound, "not-found")
	ownerIs(t, p.f.db, p.share, "alice")
	// The owner naming themselves is refused as it stands.
	wantCode(t, "the owner naming themselves", p.giveTo(t, "alice", p.share, "alice"), http.StatusBadRequest, "invalid")
	// A body with anything but the username is refused.
	rec := p.do(t, "POST", "/api/shares/"+p.share+"/owner", "alice", `{"username":"bob","notify":false}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("an unknown field = %d %s", rec.Code, rec.Body)
	}
	ownerIs(t, p.f.db, p.share, "alice")
}

// A new owner the caller does not see answers exactly as a name that is no
// account, and the new owner must be able to sign in.
func TestAnUnseenNewOwnerIsNotFoundLikeAnUnknownName(t *testing.T) {
	p := newPeopleFix(t)
	unseen := p.giveTo(t, "alice", p.share, "carol")
	unknown := p.giveTo(t, "alice", p.share, "nobody")
	if unseen.Code != http.StatusNotFound || unseen.Body.String() != unknown.Body.String() || unseen.Code != unknown.Code {
		t.Fatalf("unseen = %d %s, unknown = %d %s", unseen.Code, unseen.Body, unknown.Code, unknown.Body)
	}
	if err := p.f.db.SetSignInOff("bob", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	off := p.giveTo(t, "alice", p.share, "bob")
	if off.Code != http.StatusNotFound || off.Body.String() != unknown.Body.String() {
		t.Fatalf("an account whose sign-in is off = %d %s", off.Code, off.Body)
	}
	ownerIs(t, p.f.db, p.share, "alice")
}

// The new owner is owed a notification; the old owner's feed reads the share
// deleted and their Shared with me lists it, with every switch; the new
// owner's feed reads it added and their Shared with me no longer lists it.
func TestTheNewOwnerIsToldAndTheOldFeedSaysDeleted(t *testing.T) {
	p := newPeopleFix(t)
	commitFile(t, Backend{DB: p.f.db, FS: p.f.hd.fs}, p.share, "q3.txt", "numbers")
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}]}`)
	swmCursor := p.swmChanges(t, "bob", "0", "").Cursor
	aliceCursor := ownerCursor(t, p, "alice")
	bobCursor := ownerCursor(t, p, "bob")

	if rec := p.giveTo(t, "alice", p.share, "bob"); rec.Code != http.StatusOK {
		t.Fatalf("change = %d %s", rec.Code, rec.Body)
	}
	notices, err := p.f.db.OwedNotices(10)
	if err != nil {
		t.Fatal(err)
	}
	var owed []string
	for _, n := range notices {
		owed = append(owed, n.Username+" "+n.Kind+" by "+n.Actor)
	}
	if !slices.Contains(owed, "bob owner by alice") || slices.Contains(owed, "bob added by alice") {
		t.Fatalf("owed notices = %v", owed)
	}
	if got := ownerFeed(t, p, "alice", aliceCursor); !slices.Equal(got, []string{p.share + " deleted"}) {
		t.Fatalf("alice's feed = %v", got)
	}
	if got := ownerFeed(t, p, "bob", bobCursor); !slices.Equal(got, []string{p.share}) {
		t.Fatalf("bob's feed = %v", got)
	}
	if ids := idsOf(t, p.swmList(t, "alice", "")); !slices.Equal(ids, []string{p.share}) {
		t.Fatalf("alice's Shared with me = %v", ids)
	}
	row := p.swmList(t, "alice", "")["shares"].([]any)[0].(map[string]any)
	if rights, _ := row["rights"].(map[string]any); rights["add"] != false || rights["edit"] != false || rights["share"] != false {
		t.Fatalf("alice's switches = %v, want View alone", row["rights"])
	}
	if row["grantedBy"] != "bob" {
		t.Fatalf("alice's Shared with me names the granter %v, want the new owner", row["grantedBy"])
	}
	if ids := idsOf(t, p.swmList(t, "bob", "")); len(ids) != 0 {
		t.Fatalf("bob's Shared with me = %v", ids)
	}
	ch := p.swmChanges(t, "bob", swmCursor, "")
	if len(ch.Changes) != 1 || ch.Changes[0].Removed != p.share {
		t.Fatalf("bob's Shared with me feed = %+v", ch)
	}
	// The new owner reads the share as theirs.
	if rec := p.do(t, "GET", "/api/shares/"+p.share, "bob", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"name":"Q3 report"`) {
		t.Fatalf("bob reads the share = %d %s", rec.Code, rec.Body)
	}
}

func ownerCursor(t *testing.T, p *peopleFix, who string) string {
	t.Helper()
	rec := p.do(t, "GET", "/api/shares/changes?since=x", who, "")
	var out struct{ Cursor string }
	unmarshal(t, rec, &out)
	return out.Cursor
}

func ownerFeed(t *testing.T, p *peopleFix, who, since string) []string {
	t.Helper()
	rec := p.do(t, "GET", "/api/shares/changes?since="+url.QueryEscape(since), who, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("feed of %s = %d %s", who, rec.Code, rec.Body)
	}
	var out struct {
		Changes []struct {
			Share   *struct{ ID string } `json:"share"`
			Deleted string               `json:"deleted"`
		}
	}
	unmarshal(t, rec, &out)
	var lines []string
	for _, c := range out.Changes {
		if c.Deleted != "" {
			lines = append(lines, c.Deleted+" deleted")
		} else {
			lines = append(lines, c.Share.ID)
		}
	}
	return lines
}

// A Receive Inbox changes owner, its arrivals charged to the new owner from
// then on, and the old owner keeps no grant: an inbox is never shared with
// people.
func TestAnInboxChangesOwnerWithoutAGrant(t *testing.T) {
	p := newPeopleFix(t)
	rec := p.do(t, "POST", "/api/shares", "alice", `{"name":"Drop","receive":true}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("inbox = %d %s", rec.Code, rec.Body)
	}
	var inbox struct{ ID string }
	unmarshal(t, rec, &inbox)
	if rec := p.giveTo(t, "alice", inbox.ID, "bob"); rec.Code != http.StatusOK {
		t.Fatalf("change = %d %s", rec.Code, rec.Body)
	}
	ownerIs(t, p.f.db, inbox.ID, "bob")
	gs, err := p.f.db.Grants(inbox.ID)
	if err != nil || len(gs) != 0 {
		t.Fatalf("grants on the inbox = %+v, %v", gs, err)
	}
	if a, err := p.f.db.AccessOf(inbox.ID, "alice"); err != nil || a.View {
		t.Fatalf("alice's access to the inbox = %+v, %v", a, err)
	}
	req := httptest.NewRequest("PUT", "/receive/"+inbox.ID+"/files/note.txt", strings.NewReader("hello"))
	req.Host = p.f.host()
	up := httptest.NewRecorder()
	p.f.h.ServeHTTP(up, req)
	if up.Code != http.StatusCreated {
		t.Fatalf("an arrival = %d %s", up.Code, up.Body)
	}
	ownerStatsExact(t, p.f.dir)
	if u, _ := p.f.db.Usage("bob"); u.Bytes != 5 {
		t.Fatalf("bob's usage after an arrival = %+v", u)
	}
}

// A share showing a server folder goes only to someone whose folder
// allowlist covers it. A folder taken away from the owner never comes back
// through a change of owner: its owner may not hand the share over at all,
// and when an administrator does, the folder stays withheld until an
// administrator edits the new owner's allowlist.
func TestALinkedShareNeedsTheNewOwnersFolders(t *testing.T) {
	h, b, _ := linkedTestAPI(t)
	tok := map[string]string{"admin": testToken}
	for _, n := range []string{"bob", "carol", "dave"} {
		tok[n] = seedUser(t, b.DB, n)
	}
	photo := []string{"photo"}
	for _, n := range []string{"carol", "dave"} {
		if _, err := b.DB.UpdateUser(n, metadb.Settings{SourceRoots: &photo}); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.DB.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	id := linkedShare(t, b, "photo/2024")
	slug := linkedEntry(t, h, id, "a.jpg").Slug
	give := func(who, to string) *httptest.ResponseRecorder {
		rec := doReq(t, h, "POST", "/api/shares/"+id+"/owner", tok[who], `{"username":"`+to+`"}`)
		ownerStatsExact(t, b.FS.DataDir())
		return rec
	}
	withheld := func(what string) {
		t.Helper()
		rec := doReq(t, h, "GET", "/download/"+id+"/"+slug, "", "")
		if rec.Body.String() == "AAAA" || !(rec.Code == 404 || strings.Contains(rec.Body.String(), "not available on this server")) {
			t.Fatalf("%s: the withheld folder serves %d %q", what, rec.Code, rec.Body.String())
		}
	}
	rec := give("admin", "bob")
	wantCode(t, "to someone whose allowlist does not cover the folder", rec, http.StatusConflict, "not-allowed")
	if !strings.Contains(rec.Body.String(), "bob can't use the server folder this share shows.") {
		t.Fatalf("the refusal says %s", rec.Body)
	}
	ownerIs(t, b.DB, id, metadb.DefaultAdminName)
	if rec := give("admin", "dave"); rec.Code != http.StatusOK {
		t.Fatalf("to dave = %d %s", rec.Code, rec.Body)
	}
	// dave loses the folder: the source is revoked and serves nothing.
	none := []string{}
	if _, err := b.DB.UpdateUserAccess("dave", metadb.Settings{SourceRoots: &none},
		[]metadb.SourceAccess{{ShareID: id, Source: "photo/2024", Revoke: true}}, false); err != nil {
		t.Fatal(err)
	}
	withheld("after the revoke")
	rec = give("dave", "carol")
	wantCode(t, "dave handing over a folder taken from him", rec, http.StatusConflict, "not-allowed")
	if !strings.Contains(rec.Body.String(), "This share points at a server folder that was taken away from you. Ask an admin to hand it over.") {
		t.Fatalf("the refusal says %s", rec.Body)
	}
	ownerIs(t, b.DB, id, "dave")
	withheld("after dave's refused change")

	// An administrator hands it over; the folder stays withheld.
	if rec := give("admin", "carol"); rec.Code != http.StatusOK {
		t.Fatalf("the admin to carol = %d %s", rec.Code, rec.Body)
	}
	d, err := b.DB.ShareCapped(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	if d.Owner != "carol" || len(d.Sources) != 1 || !d.Sources[0].Revoked() {
		t.Fatalf("the share after the change = owner %s, sources %+v; want carol's with the source still revoked", d.Owner, d.Sources)
	}
	withheld("after the change")
	if rec := doReq(t, h, "GET", "/download/"+id+"/"+slug, tok["carol"], ""); rec.Code != http.StatusNotFound {
		t.Fatalf("the new owner's bearer fetch of the withheld folder = %d", rec.Code)
	}
	if rec := doReq(t, h, "GET", "/download/"+id+"/"+slug, tok["dave"], ""); rec.Code != http.StatusNotFound {
		t.Fatalf("the old owner's bearer fetch of the withheld folder = %d", rec.Code)
	}
	// dave keeps a grant, View only on a linked share.
	if a, err := b.DB.AccessOf(id, "dave"); err != nil || !a.View || a.Rights != (metadb.Rights{}) {
		t.Fatalf("dave's access = %+v, %v", a, err)
	}
	// An administrator's edit of carol's allowlist is what brings it back.
	if rec := doReq(t, h, "PATCH", "/api/users/carol", testToken, `{"sourceRoots":["photo"]}`); rec.Code != http.StatusOK {
		t.Fatalf("the allowlist edit = %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "GET", "/download/"+id+"/"+slug, "", ""); rec.Code != http.StatusOK || rec.Body.String() != "AAAA" {
		t.Fatalf("after the allowlist edit = %d %q", rec.Code, rec.Body.String())
	}
}

// The new owner must have room for the share; the refusal names none of
// their numbers.
func TestChangeOwnerRefusesWithoutRoomForTheNewOwner(t *testing.T) {
	p := newPeopleFix(t)
	commitFile(t, Backend{DB: p.f.db, FS: p.f.hd.fs}, p.share, "q3.txt", "0123456789")
	quota := int64(9)
	if _, err := p.f.db.UpdateUser("bob", metadb.Settings{QuotaBytes: &quota}); err != nil {
		t.Fatal(err)
	}
	rec := p.giveTo(t, "alice", p.share, "bob")
	wantCode(t, "past bob's quota", rec, http.StatusInsufficientStorage, "quota")
	if strings.ContainsAny(rec.Body.String(), "0123456789") {
		t.Fatalf("the refusal names numbers: %s", rec.Body)
	}
	ownerIs(t, p.f.db, p.share, "alice")
}

// The change's own transaction counts every charge the advisory check
// counts: bytes the new owner's uploads come to hold after that check, and
// before the change commits, still refuse a share they leave no room for.
func TestChangeOwnerCountsChargesMadeAfterTheAdvisoryCheck(t *testing.T) {
	p := newPeopleFix(t)
	commitFile(t, Backend{DB: p.f.db, FS: p.f.hd.fs}, p.share, "q3.txt", "0123456789")
	quota := int64(20)
	if _, err := p.f.db.UpdateUser("bob", metadb.Settings{QuotaBytes: &quota}); err != nil {
		t.Fatal(err)
	}
	bobs := p.newShare(t, "bob", "Bob's")
	p.f.hd.ownerHeld = func(string) {
		if err := p.f.hd.fs.ChargePart(bobs, "big.bin", "bob", 15); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { p.f.hd.ownerHeld = nil })
	wantCode(t, "past bob's quota with his upload", p.giveTo(t, "alice", p.share, "bob"), http.StatusInsufficientStorage, "quota")
	ownerIs(t, p.f.db, p.share, "alice")
}

// Changing an owner is served on every server: on a fresh one with nothing
// set, the owner hands a share to another account, and the admin lists that
// account's shares.
func TestChangeOwnerIsServedOnAFreshServer(t *testing.T) {
	h, b := newTestAPIBackend(t)
	seedUser(t, b.DB, "bob")
	id := createShare(t, h, "mine")
	if rec := doReq(t, h, "POST", "/api/shares/"+id+"/owner", testToken, `{"username":"bob"}`); rec.Code != http.StatusOK {
		t.Fatalf("change on a fresh server = %d %s", rec.Code, rec.Body)
	}
	ownerIs(t, b.DB, id, "bob")
	rec := doReq(t, h, "GET", "/api/users/bob/shares", testToken, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), id) {
		t.Fatalf("bob's shares on a fresh server = %d %s", rec.Code, rec.Body)
	}
}

// An administrator lists an account's shares, inboxes included, newest
// first and page by page, to hand them to someone else; nobody else may.
func TestUsersSharesListsAnAccountsShares(t *testing.T) {
	p := newPeopleFix(t)
	commitFile(t, Backend{DB: p.f.db, FS: p.f.hd.fs}, p.share, "q3.txt", "numbers")
	time.Sleep(time.Millisecond)
	rec := p.do(t, "POST", "/api/shares", "alice", `{"name":"Drop","receive":true}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("inbox = %d %s", rec.Code, rec.Body)
	}
	var inbox struct{ ID string }
	unmarshal(t, rec, &inbox)
	p.newShare(t, "bob", "not alice's")

	type row struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Bytes   int64  `json:"bytes"`
		Receive bool   `json:"receive"`
		Linked  bool   `json:"linked"`
	}
	var out struct {
		Shares     []row  `json:"shares"`
		NextCursor string `json:"nextCursor"`
	}
	rec = p.do(t, "GET", "/api/users/alice/shares", "admin", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}
	unmarshal(t, rec, &out)
	want := []row{{ID: inbox.ID, Name: "Drop", Receive: true}, {ID: p.share, Name: "Q3 report", Bytes: 7}}
	if !slices.Equal(out.Shares, want) || out.NextCursor != "" {
		t.Fatalf("alice's shares = %+v next %q, want %+v", out.Shares, out.NextCursor, want)
	}
	var fields map[string]any
	var whole struct{ Shares []map[string]any }
	unmarshal(t, rec, &whole)
	fields = whole.Shares[1]
	if got := fieldNames(fields); !slices.Equal(got, []string{"bytes", "id", "linked", "name", "receive"}) {
		t.Fatalf("a row's fields = %v", got)
	}

	// A page of one, then the next.
	rec = p.do(t, "GET", "/api/users/alice/shares?limit=1", "admin", "")
	out.Shares, out.NextCursor = nil, ""
	unmarshal(t, rec, &out)
	if len(out.Shares) != 1 || out.Shares[0].ID != inbox.ID || out.NextCursor == "" {
		t.Fatalf("first page = %+v", out)
	}
	rec = p.do(t, "GET", "/api/users/alice/shares?limit=1&after="+url.QueryEscape(out.NextCursor), "admin", "")
	out.Shares, out.NextCursor = nil, ""
	unmarshal(t, rec, &out)
	if len(out.Shares) != 1 || out.Shares[0].ID != p.share {
		t.Fatalf("second page = %+v", out)
	}
	if rec := p.do(t, "GET", "/api/users/alice/shares?after=nonsense", "admin", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("a bad cursor = %d %s", rec.Code, rec.Body)
	}

	if rec := p.do(t, "GET", "/api/users/nobody/shares", "admin", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("an unknown account = %d %s", rec.Code, rec.Body)
	}
	if rec := p.do(t, "GET", "/api/users/alice/shares", "bob", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("a non-admin = %d %s", rec.Code, rec.Body)
	}
	if rec := p.do(t, "GET", "/api/users/alice/shares", "alice", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("the account itself = %d %s", rec.Code, rec.Body)
	}
}

// A live share has no row: it cannot change owner, for its owner or an
// administrator, and both are told it does not exist.
func TestALiveShareCannotChangeOwner(t *testing.T) {
	p := newPeopleFix(t)
	rec := p.do(t, "POST", "/api/live-share", "alice", liveShareKeysBody)
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("live share = %d %s", rec.Code, rec.Body)
	}
	var live struct{ ID string }
	unmarshal(t, rec, &live)
	wantCode(t, "the owner of a live share", p.giveTo(t, "alice", live.ID, "bob"), http.StatusNotFound, "not-found")
	wantCode(t, "an admin on a live share", p.giveTo(t, "admin", live.ID, "bob"), http.StatusNotFound, "not-found")
}

// A change of owner refused because the share is busy holds up nothing:
// the parallel chunks of the upload that makes it busy all land while
// changes keep being refused, its last chunk commits it, and the change goes
// through once it has.
func TestARefusedChangeOfOwnerHoldsUpNoUpload(t *testing.T) {
	p := newPeopleFix(t)
	const chunk, chunks = 1000, 12
	data := rangedBytes(chunk * chunks)
	if rec := putRange(t, p.f.h, p.tok["alice"], p.share, "big.bin", "sess-1", 0, chunk, len(data), data[:chunk]); rec.Code != 202 {
		t.Fatalf("first chunk = %d %s", rec.Code, rec.Body)
	}
	var wg sync.WaitGroup
	codes := make(chan string, 1000)
	stop := make(chan struct{})
	for _, who := range []string{"alice", "admin"} {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				rec := doReq(t, p.f.h, "POST", "/api/shares/"+p.share+"/owner", p.tok[who], `{"username":"bob"}`)
				if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"share-busy"`) {
					codes <- "a change while the upload runs = " + rec.Body.String()
				}
			}
		})
	}
	var chunksWG sync.WaitGroup
	for i := 1; i < chunks-1; i++ {
		chunksWG.Go(func() {
			start := i * chunk
			rec := putRange(t, p.f.h, p.tok["alice"], p.share, "big.bin", "sess-1", start, start+chunk, len(data), data[start:start+chunk])
			if rec.Code != 202 && rec.Code != 201 {
				codes <- "a chunk = " + rec.Body.String()
			}
		})
	}
	chunksWG.Wait()
	close(stop)
	wg.Wait()
	close(codes)
	for c := range codes {
		t.Fatal(c)
	}
	last := (chunks - 1) * chunk
	if rec := putRange(t, p.f.h, p.tok["alice"], p.share, "big.bin", "sess-1", last, len(data), len(data), data[last:]); rec.Code != 201 {
		t.Fatalf("last chunk = %d %s", rec.Code, rec.Body)
	}
	if f, err := p.f.db.File(p.share, "big.bin"); err != nil || f.Pending || f.Size != int64(len(data)) {
		t.Fatalf("the upload after the refused changes = %+v, %v", f, err)
	}
	ownerStatsExact(t, p.f.dir)
	if rec := p.giveTo(t, "alice", p.share, "bob"); rec.Code != http.StatusOK {
		t.Fatalf("the change once the upload is in = %d %s", rec.Code, rec.Body)
	}
}

// A change refused inside its transaction, after the share's idle hold was
// taken, refuses writes only while it holds; once it answers, writes go on.
func TestAChangeRefusedAfterItsHoldLeavesTheShareOpen(t *testing.T) {
	p := newPeopleFix(t)
	held := false
	p.f.hd.ownerHeld = func(id string) {
		held = true
		rec := doReq(t, p.f.h, "PUT", "/api/shares/"+id+"/files/during.txt", p.tok["alice"], "abc")
		wantCode(t, "a write while the change holds the share", rec, http.StatusConflict, "share-busy")
		if !strings.Contains(rec.Body.String(), "This share is busy right now. Try again in a moment.") {
			t.Fatalf("the busy refusal says %s", rec.Body)
		}
		// bob loses sign-in before the transaction reads him.
		if err := p.f.db.SetSignInOff("bob", true, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	wantCode(t, "a change whose new owner lost sign-in", p.giveTo(t, "alice", p.share, "bob"), http.StatusNotFound, "not-found")
	if !held {
		t.Fatal("the change never held the share")
	}
	ownerIs(t, p.f.db, p.share, "alice")
	p.f.hd.ownerHeld = nil
	if rec := doReq(t, p.f.h, "PUT", "/api/shares/"+p.share+"/files/after.txt", p.tok["alice"], "abc"); rec.Code != http.StatusCreated {
		t.Fatalf("a write after the refused change = %d %s", rec.Code, rec.Body)
	}
	if rec := p.giveTo(t, "alice", p.share, "dave"); rec.Code != http.StatusOK {
		t.Fatalf("the next change = %d %s", rec.Code, rec.Body)
	}
}

// A panic between taking the share's idle hold and releasing it still gives
// the share back: the server answers 500 and a write to the share succeeds.
func TestAPanicInAChangeReleasesTheHold(t *testing.T) {
	p := newPeopleFix(t)
	p.f.hd.ownerHeld = func(string) { panic("a change that dies while it holds the share") }
	prev := log.Writer()
	t.Cleanup(func() { log.SetOutput(prev) })
	log.SetOutput(io.Discard)
	rec := p.giveTo(t, "alice", p.share, "dave")
	log.SetOutput(prev)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("the change that panicked = %d %s", rec.Code, rec.Body)
	}
	p.f.hd.ownerHeld = nil
	if rec := doReq(t, p.f.h, "PUT", "/api/shares/"+p.share+"/files/after.txt", p.tok["alice"], "abc"); rec.Code != http.StatusCreated {
		t.Fatalf("a write after the panicked change = %d %s", rec.Code, rec.Body)
	}
	ownerIs(t, p.f.db, p.share, "alice")
}

// A source added to the share after the change read it, and before the
// change committed, is judged against the new owner's allowlist: the folder
// the new owner may not use is revoked, the one they may use is not.
func TestASourceAddedDuringAChangeIsJudged(t *testing.T) {
	vol := seedLinkedVolume(t)
	roots, err := linked.NewRoots(nil, []string{vol}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := testBackendWithRoots(t, roots)
	hd := newHandler(b, "2.0.0", testDomain(t), nil, Deployment{})
	h := hd.routes()
	tok := map[string]string{"admin": testToken, "dave": seedUser(t, b.DB, "dave")}
	photo := []string{"photo"}
	if _, err := b.DB.UpdateUser("dave", metadb.Settings{SourceRoots: &photo}); err != nil {
		t.Fatal(err)
	}
	if err := b.DB.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	id := linkedShare(t, b, "photo/2024")
	hd.ownerHeld = func(id string) {
		if _, _, err := b.DB.SetSources(id, []string{"photo/2024", "public-share"}, nil, nil); err != nil {
			t.Error(err)
		}
	}
	if rec := doReq(t, h, "POST", "/api/shares/"+id+"/owner", tok["admin"], `{"username":"dave"}`); rec.Code != http.StatusOK {
		t.Fatalf("the change = %d %s", rec.Code, rec.Body)
	}
	d, err := b.DB.ShareCapped(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	revoked := map[string]bool{}
	for _, s := range d.Sources {
		revoked[s.Path] = s.Revoked()
	}
	if len(revoked) != 2 || revoked["photo/2024"] || !revoked["public-share"] {
		t.Fatalf("the sources after the change (path: revoked) = %v; want public-share revoked and photo/2024 not", revoked)
	}
}

// A share whose owner changes between the change feed's journal read and
// its read of the shares is answered to the old owner as deleted, never as
// a row of theirs: the share is no longer theirs.
func TestAChangeOfOwnerDuringTheFeedAnswersDeleted(t *testing.T) {
	p := newPeopleFix(t)
	since := ownerCursor(t, p, "alice")
	commitFile(t, Backend{DB: p.f.db, FS: p.f.hd.fs}, p.share, "q3.txt", "numbers")
	p.f.hd.changesHook = func() {
		p.f.hd.changesHook = nil
		if err := p.f.db.ChangeOwner(metadb.OwnerChange{ShareID: p.share, From: "alice", To: "bob", By: "alice"}); err != nil {
			t.Error(err)
		}
	}
	if got := ownerFeed(t, p, "alice", since); !slices.Equal(got, []string{p.share + " deleted"}) {
		t.Fatalf("alice's feed across the change = %v, want the share deleted", got)
	}
}

// An owner held to a storage limit does not give a share to an account with
// none: an administrator does, and an owner with no limit of their own may.
func TestAnOwnerWithALimitGivesNoShareToAnAccountWithNone(t *testing.T) {
	p := newPeopleFix(t)
	limit := int64(1 << 20)
	if _, err := p.f.db.UpdateUser("alice", metadb.Settings{QuotaBytes: &limit}); err != nil {
		t.Fatal(err)
	}
	rec := p.giveTo(t, "alice", p.share, "bob")
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), `"not-allowed"`) || !strings.Contains(rec.Body.String(), "Only an admin") {
		t.Fatalf("an owner with a limit giving to an account with none = %d %s", rec.Code, rec.Body)
	}
	ownerIs(t, p.f.db, p.share, "alice")
	if _, err := p.f.db.UpdateUser("bob", metadb.Settings{QuotaBytes: &limit}); err != nil {
		t.Fatal(err)
	}
	if rec := p.giveTo(t, "alice", p.share, "bob"); rec.Code != 200 {
		t.Fatalf("giving to an account with a limit and room = %d %s", rec.Code, rec.Body)
	}
	ownerIs(t, p.f.db, p.share, "bob")
}
