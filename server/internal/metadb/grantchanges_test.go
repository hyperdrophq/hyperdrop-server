package metadb

import (
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"
)

// grantSince runs GrantSince and fails the test on an error.
func grantSince(t *testing.T, db *DB, cursor, grantee string) GrantBatch {
	t.Helper()
	b, err := db.GrantSince(cursor, grantee, 100)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// grantCursor runs GrantCursor and fails the test on an error.
func grantCursor(t *testing.T, db *DB) string {
	t.Helper()
	c, err := db.GrantCursor()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// feedLines is a batch's changes as "<share>", "<share> removed" or "reset".
func feedLines(b GrantBatch) []string {
	var out []string
	for _, c := range b.Changes {
		switch {
		case c.Reset:
			out = append(out, "reset")
		case c.Removed:
			out = append(out, c.ShareID+" removed")
		default:
			out = append(out, c.ShareID)
		}
	}
	return out
}

// sharedIDs is the ids of a Shared with me page, in order.
func sharedIDs(rows []SharedRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.Share.ID
	}
	return out
}

func sharedWith(t *testing.T, db *DB, q SharedQuery) ([]SharedRow, string) {
	t.Helper()
	rows, next, err := db.SharedWithMe(q)
	if err != nil {
		t.Fatal(err)
	}
	return rows, next
}

func sharedCount(t *testing.T, db *DB, grantee string) int {
	t.Helper()
	n, err := db.SharedCount(grantee)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAGranteeSeesContentChangesOfItsShares(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{}))
	cursor := grantCursor(t, db)
	commit(t, db, s.ID, "notes.txt", 1)
	if got, want := feedLines(grantSince(t, db, cursor, "bob")), []string{s.ID}; !slices.Equal(got, want) {
		t.Fatalf("bob's feed = %v, want %v", got, want)
	}
	// carol is in Everyone with bob, but nothing reaches her.
	if got := grantSince(t, db, cursor, "carol"); len(got.Changes) != 0 {
		t.Fatalf("a stranger's feed = %v, want nothing", feedLines(got))
	}
	if got := grantSince(t, db, cursor, "alice"); len(got.Changes) != 0 {
		t.Fatalf("the owner's feed = %v, want nothing", feedLines(got))
	}
	// A share nobody is shared with writes no grantee row.
	plain := mustShare(t, db, CreateOptions{Name: "plain", Owner: "alice"})
	head := journalHead(t, db)
	commit(t, db, plain.ID, "x.txt", 1)
	if got := journal(t, db, head); len(got) != 0 {
		t.Fatalf("journal of an unshared share's upload = %v, want nothing", got)
	}
	// A burst of content changes is one row.
	head = journalHead(t, db)
	commit(t, db, s.ID, "a.txt", 1)
	commit(t, db, s.ID, "b.txt", 1)
	if got, want := journal(t, db, head), []string{"* " + s.ID + " content"}; !slices.Equal(got, want) {
		t.Fatalf("journal of a burst = %v, want %v", got, want)
	}
}

func TestARemovedGrantReadsRemoved(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{}), person("carol", Rights{}))
	cursor := grantCursor(t, db)
	if err := db.RemoveGrant(s.ID, GrantUser, "bob", "alice", at); err != nil {
		t.Fatal(err)
	}
	commit(t, db, s.ID, "notes.txt", 1) // a later content row, carol's, which bob no longer reads
	if got, want := feedLines(grantSince(t, db, cursor, "bob")), []string{s.ID + " removed"}; !slices.Equal(got, want) {
		t.Fatalf("bob's feed = %v, want %v", got, want)
	}

	// A share bob no longer views reads Removed whatever its row says.
	put(t, db, s.ID, by("alice"), person("bob", Rights{}))
	cursor = grantCursor(t, db)
	if _, err := db.UpdateGrant(s.ID, GrantUser, "bob", Rights{Add: true}, "alice", at); err != nil {
		t.Fatal(err)
	}
	execRaw(t, db, `DELETE FROM share_user_grants WHERE share_id = ? AND username = 'bob'`, s.ID)
	if got, want := feedLines(grantSince(t, db, cursor, "bob")), []string{s.ID + " removed"}; !slices.Equal(got, want) {
		t.Fatalf("bob's feed after his grant went without a row = %v, want %v", got, want)
	}

	// A deleted share reads Removed to everyone it was shared with.
	put(t, db, s.ID, by("alice"), person("bob", Rights{}), toGroup(EveryoneID, Rights{}))
	cursor = grantCursor(t, db)
	if err := db.DeleteShare(s.ID); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bob", "carol", "root"} {
		if got, want := feedLines(grantSince(t, db, cursor, name)), []string{s.ID + " removed"}; !slices.Equal(got, want) {
			t.Fatalf("%s's feed after the delete = %v, want %v", name, got, want)
		}
	}
	if got := grantSince(t, db, cursor, "alice"); len(got.Changes) != 0 {
		t.Fatalf("the owner's feed after the delete = %v, want nothing", feedLines(got))
	}
}

func TestJoiningAGroupResetsTheFeed(t *testing.T) {
	db := teamsServer(t, false)
	s := mustShare(t, db, CreateOptions{Name: "plans", Owner: "alice"})
	g := mustGroup(t, db, "Design", "alice")
	put(t, db, s.ID, by("alice"), toGroup(g.ID, Rights{Add: true}))
	cursor := grantCursor(t, db)
	if err := db.AddGroupMember(g.ID, "bob", "root", at); err != nil {
		t.Fatal(err)
	}
	b := grantSince(t, db, cursor, "bob")
	if got, want := feedLines(b), []string{s.ID}; !slices.Equal(got, want) {
		t.Fatalf("bob's feed after joining = %v, want %v", got, want)
	}
	if rows, _ := sharedWith(t, db, SharedQuery{Grantee: "bob"}); !slices.Equal(sharedIDs(rows), []string{s.ID}) {
		t.Fatalf("bob's Shared with me after joining = %v", sharedIDs(rows))
	}
	if err := db.RemoveGroupMember(g.ID, "bob", at); err != nil {
		t.Fatal(err)
	}
	if got, want := feedLines(grantSince(t, db, b.Next, "bob")), []string{"reset"}; !slices.Equal(got, want) {
		t.Fatalf("bob's feed after leaving = %v, want %v", got, want)
	}
	if rows, _ := sharedWith(t, db, SharedQuery{Grantee: "bob"}); len(rows) != 0 {
		t.Fatalf("bob's Shared with me after leaving = %v", sharedIDs(rows))
	}
}

func TestAPrunedGrantCursorResets(t *testing.T) {
	db, s := sharingServer(t)
	for _, bad := range []string{"", "x", "inst:12", "-1"} {
		b, err := db.GrantSince(bad, "bob", 10)
		if err != nil || !b.Reset || b.Next == "" || len(b.Changes) != 0 {
			t.Fatalf("%q: %+v, %v", bad, b, err)
		}
	}
	early := grantCursor(t, db)
	put(t, db, s.ID, GrantOpts{By: "alice", Now: at}, person("bob", Rights{}))
	mid := grantCursor(t, db)
	later := mustShare(t, db, CreateOptions{Name: "later", Owner: "alice"})
	put(t, db, later.ID, GrantOpts{By: "alice", Now: at.Add(2 * time.Hour)}, person("bob", Rights{}))
	n, err := db.PruneChanges(at.Add(time.Hour))
	if err != nil || n < 1 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	if b := grantSince(t, db, early, "bob"); !b.Reset || len(b.Changes) != 0 {
		t.Fatalf("a cursor below the pruned watermark: %+v, want Reset", b)
	}
	b := grantSince(t, db, mid, "bob")
	if b.Reset || !slices.Equal(feedLines(b), []string{later.ID}) {
		t.Fatalf("a cursor at the watermark continues: %+v", b)
	}
	head, err := strconv.ParseInt(grantCursor(t, db), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if b := grantSince(t, db, strconv.FormatInt(head+5, 10), "bob"); !b.Reset || b.Next != strconv.FormatInt(head, 10) {
		t.Fatalf("a cursor past the head: %+v, want Reset to the head", b)
	}
	// The share journal keeps its own watermark.
	if c, _ := db.Cursor(); c == "" {
		t.Fatal("no share cursor")
	} else if b, err := db.Since(c, "alice", 10); err != nil || b.Reset {
		t.Fatalf("the share journal after a grant prune: %+v, %v", b, err)
	}
}

func TestAGrantCursorPagesWithMore(t *testing.T) {
	db := teamsServer(t, true)
	cursor := grantCursor(t, db)
	var ids []string
	for i := 0; i < 5; i++ {
		s := mustShare(t, db, CreateOptions{Name: "d", Owner: "alice"})
		put(t, db, s.ID, by("alice"), person("bob", Rights{}))
		ids = append(ids, s.ID)
	}
	var seen []string
	for {
		b, err := db.GrantSince(cursor, "bob", 2)
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, feedLines(b)...)
		cursor = b.Next
		if !b.More {
			break
		}
	}
	if !slices.Equal(seen, ids) {
		t.Fatalf("pages = %v, want %v", seen, ids)
	}
}

func TestSharedWithMeIsNewestGrantFirst(t *testing.T) {
	db, s1 := sharingServer(t)
	s2 := mustShare(t, db, CreateOptions{Name: "plans", Owner: "alice"})
	s3 := mustShare(t, db, CreateOptions{Name: "mine", Owner: "carol"})
	own := mustShare(t, db, CreateOptions{Name: "bobs", Owner: "bob"})
	inbox := mustShare(t, db, CreateOptions{Name: "in", Owner: "alice", Inbox: true})
	past := time.Now().Add(-time.Hour)
	gone := mustShare(t, db, CreateOptions{Name: "gone", Owner: "alice", ExpiresAt: &past})
	design := mustGroup(t, db, "Design", "alice", "bob")
	t1, t2, t3 := at, at.Add(time.Minute), at.Add(2*time.Minute)
	put(t, db, s1.ID, GrantOpts{By: "alice", Now: t1}, person("bob", Rights{Edit: true}))
	put(t, db, s2.ID, GrantOpts{By: "alice", Now: t2}, toGroup(design.ID, Rights{Add: true}))
	put(t, db, s3.ID, GrantOpts{By: "carol", Now: t3}, person("bob", Rights{Delete: true}))
	put(t, db, own.ID, GrantOpts{By: "bob", Now: t3}, toGroup(EveryoneID, Rights{}))
	put(t, db, gone.ID, GrantOpts{By: "alice", Now: t3}, person("bob", Rights{}))
	// An inbox takes no grant; one stored by hand is still never listed.
	execRaw(t, db, `INSERT INTO share_user_grants(share_id, username, can_add, can_edit, can_delete, can_share, granted_by, granted_at)
		VALUES(?, 'bob', 0, 0, 0, 0, 'alice', ?)`, inbox.ID, toNS(t3))
	// A later grant reaching bob moves s1 up: Everyone, by alice, at t3 + 1m.
	t4 := at.Add(3 * time.Minute)
	put(t, db, s1.ID, GrantOpts{By: "alice", Now: t4}, toGroup(EveryoneID, Rights{Share: true}))

	first, next := sharedWith(t, db, SharedQuery{Grantee: "bob", Limit: 2})
	if got, want := sharedIDs(first), []string{s1.ID, s3.ID}; !slices.Equal(got, want) {
		t.Fatalf("first page = %v, want %v", got, want)
	}
	if next == "" {
		t.Fatal("a full page names no next cursor")
	}
	r := first[0]
	if r.GrantedBy != "alice" || !r.GrantedAt.Equal(t4) || r.Access != (Access{View: true, Rights: Rights{Edit: true, Share: true}}) || r.Share.Owner != "alice" {
		t.Fatalf("s1's row = %+v", r)
	}
	if r := first[1]; r.GrantedBy != "carol" || !r.GrantedAt.Equal(t3) || r.Access != (Access{View: true, Rights: Rights{Delete: true}}) {
		t.Fatalf("s3's row = %+v", r)
	}
	second, last := sharedWith(t, db, SharedQuery{Grantee: "bob", Limit: 2, After: next})
	if got, want := sharedIDs(second), []string{s2.ID}; !slices.Equal(got, want) || last != "" {
		t.Fatalf("second page = %v, next %q; want %v and none", got, last, want)
	}
	if r := second[0]; r.GrantedBy != "alice" || !r.GrantedAt.Equal(t2) || r.Access != (Access{View: true, Rights: Rights{Add: true}}) {
		t.Fatalf("s2's row = %+v", r)
	}
	if n := sharedCount(t, db, "bob"); n != 3 {
		t.Fatalf("SharedCount = %d, want 3", n)
	}
	if _, _, err := db.SharedWithMe(SharedQuery{Grantee: "bob", After: "nonsense"}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("a bad cursor: %v, want ErrBadRequest", err)
	}
}

func TestSharedWithMeHidesASuspendedOwnersShares(t *testing.T) {
	db := teamsServer(t, true)
	s := mustShare(t, db, CreateOptions{Name: "mine", Owner: "carol"})
	put(t, db, s.ID, by("carol"), person("bob", Rights{}))
	if rows, _ := sharedWith(t, db, SharedQuery{Grantee: "bob"}); !slices.Equal(sharedIDs(rows), []string{s.ID}) {
		t.Fatalf("before = %v", sharedIDs(rows))
	}
	cursor := grantCursor(t, db)
	yes, no := true, false
	if _, err := db.UpdateUser("carol", Settings{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	if rows, _ := sharedWith(t, db, SharedQuery{Grantee: "bob"}); len(rows) != 0 || sharedCount(t, db, "bob") != 0 {
		t.Fatalf("a suspended owner's share is listed: %v", sharedIDs(rows))
	}
	// A row about it now reads Removed, as the list no longer holds it.
	if _, err := db.UpdateGrant(s.ID, GrantUser, "bob", Rights{Add: true}, "carol", at); err != nil {
		t.Fatal(err)
	}
	if got, want := feedLines(grantSince(t, db, cursor, "bob")), []string{s.ID + " removed"}; !slices.Equal(got, want) {
		t.Fatalf("bob's feed = %v, want %v", got, want)
	}
	if _, err := db.UpdateUser("carol", Settings{Disabled: &no}); err != nil {
		t.Fatal(err)
	}
	if n := sharedCount(t, db, "bob"); n != 1 {
		t.Fatalf("SharedCount after the owner came back = %d, want 1", n)
	}
	past := time.Now().Add(-time.Hour)
	if _, err := db.UpdateUser("carol", Settings{AccountExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	if rows, _ := sharedWith(t, db, SharedQuery{Grantee: "bob"}); len(rows) != 0 {
		t.Fatalf("an expired owner's share is listed: %v", sharedIDs(rows))
	}
}

func TestWithTeamsOffNothingIsSharedWithAnyone(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{}))
	cursor := grantCursor(t, db)
	commit(t, db, s.ID, "notes.txt", 1)
	if err := db.TurnTeamsOff(at); err != nil {
		t.Fatal(err)
	}
	if rows, _ := sharedWith(t, db, SharedQuery{Grantee: "bob"}); len(rows) != 0 {
		t.Fatalf("Shared with me with Teams off = %v", sharedIDs(rows))
	}
	if n := sharedCount(t, db, "bob"); n != 0 {
		t.Fatalf("SharedCount with Teams off = %d", n)
	}
	for _, c := range []string{cursor, "garbage"} {
		if b := grantSince(t, db, c, "bob"); len(b.Changes) != 0 || b.Reset || b.More || b.Next == "" {
			t.Fatalf("GrantSince(%q) with Teams off = %+v, want an empty batch", c, b)
		}
	}
}

func TestARestoreInvalidatesEveryOldGrantCursor(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{}))
	late := grantCursor(t, db)
	if err := db.forgetJournal(time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{late, "0"} {
		if b := grantSince(t, db, c, "bob"); !b.Reset {
			t.Fatalf("grant cursor %s after a restore: %+v", c, b)
		}
	}
	head := grantCursor(t, db)
	commit(t, db, s.ID, "notes.txt", 1)
	if b := grantSince(t, db, head, "bob"); b.Reset || !slices.Equal(feedLines(b), []string{s.ID}) {
		t.Fatalf("since the restored head: %+v", b)
	}
}
