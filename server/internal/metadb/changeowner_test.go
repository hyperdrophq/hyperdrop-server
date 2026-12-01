package metadb

import (
	"errors"
	"slices"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb/prevrelease"
	"hyperdrop/server/internal/shareid"
)

// statsExact fails the test unless every account's owner_stats row (none
// reads as zeros) equals a recount of its shares rows, and no row names an
// account that holds no share and is no account.
func statsExact(t *testing.T, db *DB) {
	t.Helper()
	rows, err := db.w.Query(`SELECT username FROM users UNION SELECT owner FROM owner_stats ORDER BY 1`)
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
		if err := db.w.QueryRow(`SELECT coalesce((SELECT shares FROM owner_stats WHERE owner = ?1), 0),
			coalesce((SELECT bytes FROM owner_stats WHERE owner = ?1), 0),
			coalesce((SELECT committed FROM owner_stats WHERE owner = ?1), 0)`, n).Scan(&kept[0], &kept[1], &kept[2]); err != nil {
			t.Fatal(err)
		}
		if err := db.w.QueryRow(`SELECT count(*), coalesce(sum(bytes), 0), coalesce(sum(committed), 0) FROM shares WHERE owner = ?`, n).
			Scan(&counted[0], &counted[1], &counted[2]); err != nil {
			t.Fatal(err)
		}
		if kept != counted {
			t.Fatalf("owner_stats of %s = %v (shares, bytes, committed), a recount gives %v", n, kept, counted)
		}
	}
}

// storedShare is a share of owner holding one committed file of each size.
func storedShare(t *testing.T, db *DB, owner, name string, sizes ...int64) Share {
	t.Helper()
	var files []PendingFile
	for i, size := range sizes {
		files = append(files, PendingFile{Path: name + "-" + string(rune('a'+i)) + ".bin", Size: size})
	}
	d := mustShare(t, db, CreateOptions{Name: name, Owner: owner, Files: files})
	for _, f := range files {
		if _, err := db.CommitFile(CommitInput{ShareID: d.ID, Path: f.Path, Size: f.Size}); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func ownerOf(t *testing.T, db *DB, id string) string {
	t.Helper()
	var o string
	if err := db.w.QueryRow(`SELECT owner FROM shares WHERE id = ?`, id).Scan(&o); err != nil {
		t.Fatal(err)
	}
	return o
}

func changeOwner(t *testing.T, db *DB, c OwnerChange) {
	t.Helper()
	if c.Now.IsZero() {
		c.Now = at
	}
	if err := db.ChangeOwner(c); err != nil {
		t.Fatalf("ChangeOwner %s → %s: %v", c.From, c.To, err)
	}
	statsExact(t, db)
}

// feedOf is the owner's change feed after cursor, as "id" or "id deleted".
func feedOf(t *testing.T, db *DB, cursor, owner string) []string {
	t.Helper()
	b, err := db.Since(cursor, owner, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range b.Changes {
		line := c.ShareID
		if c.Deleted {
			line += " deleted"
		}
		out = append(out, line)
	}
	return out
}

// A change of owner moves the share, its committed bytes and its committed
// files from one owner_stats row to the other, exactly, through any number
// of changes back and forth and of refused ones; the old owner's feed reads
// the share deleted and the new owner's reads it added.
func TestChangeOwnerMovesTheCounts(t *testing.T) {
	db, _ := sharingServer(t)
	s := storedShare(t, db, "alice", "photos", 10, 20)
	storedShare(t, db, "bob", "bobs", 5)
	statsExact(t, db)
	cursor, err := db.Cursor()
	if err != nil {
		t.Fatal(err)
	}
	gen := grantGen(t, db, s.ID)

	changeOwner(t, db, OwnerChange{ShareID: s.ID, From: "alice", To: "bob", By: "alice", KeepGrant: true, Notify: true})
	if o := ownerOf(t, db, s.ID); o != "bob" {
		t.Fatalf("owner = %s", o)
	}
	for name, want := range map[string]OwnerUsage{"alice": {Shares: 1}, "bob": {Shares: 2, Bytes: 35, Committed: 3}} {
		u, err := db.Usage(name)
		if err != nil {
			t.Fatal(err)
		}
		if u != want {
			t.Fatalf("usage of %s = %+v, want %+v", name, u, want)
		}
	}
	if got := feedOf(t, db, cursor, "alice"); !slices.Equal(got, []string{s.ID + " deleted"}) {
		t.Fatalf("alice's feed = %v", got)
	}
	if got := feedOf(t, db, cursor, "bob"); !slices.Equal(got, []string{s.ID}) {
		t.Fatalf("bob's feed = %v", got)
	}
	if g := grantGen(t, db, s.ID); g != gen+1 {
		t.Fatalf("grant_gen = %d, want %d", g, gen+1)
	}
	if got, want := eventLines(t, db, s.ID), []string{"alice owner alice → bob"}; !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	if got, want := noticeLines(t, db), []string{"bob owner by alice on photos"}; !slices.Equal(got, want) {
		t.Fatalf("notices = %v, want %v", got, want)
	}

	// Refused changes leave everything as it was.
	cursor, err = db.Cursor()
	if err != nil {
		t.Fatal(err)
	}
	refused := []struct {
		c    OwnerChange
		want error
	}{
		{OwnerChange{ShareID: s.ID, From: "alice", To: "carol", By: "alice"}, ErrNotFound},
		{OwnerChange{ShareID: "abcdefghjk", From: "bob", To: "carol", By: "bob"}, ErrNotFound},
		{OwnerChange{ShareID: s.ID, From: "bob", To: "nobody", By: "bob"}, ErrUserNotFound},
		{OwnerChange{ShareID: s.ID, From: "bob", To: "bob", By: "bob"}, ErrBadRequest},
	}
	for _, r := range refused {
		r.c.Now = at
		if err := db.ChangeOwner(r.c); !errors.Is(err, r.want) {
			t.Fatalf("%+v: %v, want %v", r.c, err, r.want)
		}
		statsExact(t, db)
	}
	if err := db.SetSignInOff("carol", true, at); err != nil {
		t.Fatal(err)
	}
	if err := db.ChangeOwner(OwnerChange{ShareID: s.ID, From: "bob", To: "carol", By: "bob", Now: at}); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("to an account whose sign-in is off: %v", err)
	}
	statsExact(t, db)
	if got := feedOf(t, db, cursor, "bob"); len(got) != 0 {
		t.Fatalf("refused changes wrote the feed: %v", got)
	}
	if o := ownerOf(t, db, s.ID); o != "bob" {
		t.Fatalf("owner after the refusals = %s", o)
	}

	// Back, and on again.
	changeOwner(t, db, OwnerChange{ShareID: s.ID, From: "bob", To: "alice", By: "root", KeepGrant: true})
	changeOwner(t, db, OwnerChange{ShareID: s.ID, From: "alice", To: "root", By: "root", KeepGrant: true})
	if u, _ := db.Usage("root"); u != (OwnerUsage{Shares: 1, Bytes: 30, Committed: 2}) {
		t.Fatalf("usage of root = %+v", u)
	}
	if got := feedOf(t, db, cursor, "alice"); !slices.Equal(got, []string{s.ID + " deleted"}) {
		t.Fatalf("alice's feed after the round trip = %v", got)
	}
}

// A share still uploading or a copy still being made does not change owner.
func TestChangeOwnerRefusesAShareStillWriting(t *testing.T) {
	db, _ := sharingServer(t)
	s := storedShare(t, db, "alice", "photos", 10)
	pending := mustShare(t, db, CreateOptions{Name: "half", Owner: "alice", Files: []PendingFile{{Path: "x.bin", Size: 9}}})
	copied := storedShare(t, db, "alice", "copied", 4)
	execRaw(t, db, `UPDATE shares SET copying_from = ? WHERE id = ?`, s.ID, copied.ID)
	for _, id := range []string{pending.ID, copied.ID} {
		err := db.ChangeOwner(OwnerChange{ShareID: id, From: "alice", To: "bob", By: "alice", KeepGrant: true, Now: at})
		if !errors.Is(err, ErrShareBusy) {
			t.Fatalf("%s: %v, want ErrShareBusy", id, err)
		}
		statsExact(t, db)
		if o := ownerOf(t, db, id); o != "alice" {
			t.Fatalf("owner = %s", o)
		}
	}
}

// The new owner must have room for the share's committed bytes and files
// under their quota; a refusal writes nothing.
func TestChangeOwnerRefusesWithoutRoom(t *testing.T) {
	db, _ := sharingServer(t)
	s := storedShare(t, db, "alice", "photos", 10, 20)
	storedShare(t, db, "bob", "bobs", 5)
	head := journalHead(t, db)
	quota := int64(34)
	if _, err := db.UpdateUser("bob", Settings{QuotaBytes: &quota}); err != nil {
		t.Fatal(err)
	}
	if err := db.ChangeOwner(OwnerChange{ShareID: s.ID, From: "alice", To: "bob", By: "alice", KeepGrant: true, Notify: true, Now: at}); !errors.Is(err, ErrQuota) {
		t.Fatalf("past the bytes: %v, want ErrQuota", err)
	}
	statsExact(t, db)
	if o := ownerOf(t, db, s.ID); o != "alice" {
		t.Fatalf("owner = %s", o)
	}
	if len(eventLines(t, db, s.ID)) != 0 || len(noticeLines(t, db)) != 0 || len(journal(t, db, head)) != 0 || grantCount(t, db, s.ID) != 0 {
		t.Fatal("a refused change wrote")
	}

	// The bytes fit; the files do not: bob already holds the most his quota
	// allows.
	quota = 4096 * 1000
	if _, err := db.UpdateUser("bob", Settings{QuotaBytes: &quota}); err != nil {
		t.Fatal(err)
	}
	full := mustShare(t, db, CreateOptions{Name: "many", Owner: "bob"})
	execRaw(t, db, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 999)
		INSERT INTO files(share_id, path, slug, size, pending, committed_at, added_at)
		SELECT ?, 'f' || i, 'slug-' || i, 0, 0, 1, 1 FROM n`, full.ID)
	statsExact(t, db)
	if err := db.ChangeOwner(OwnerChange{ShareID: s.ID, From: "alice", To: "bob", By: "alice", KeepGrant: true, Now: at}); !errors.Is(err, ErrQuota) {
		t.Fatalf("past the files: %v, want ErrQuota", err)
	}
	statsExact(t, db)

	// With room the change goes through.
	quota = 0
	if _, err := db.UpdateUser("bob", Settings{QuotaBytes: &quota}); err != nil {
		t.Fatal(err)
	}
	changeOwner(t, db, OwnerChange{ShareID: s.ID, From: "alice", To: "bob", By: "alice", KeepGrant: true})
}

// The old owner keeps a grant of their own of View alone, recorded as added
// by the new owner whoever made the change; the new owner's grant
// goes, since the share is now theirs; everyone else's grants stay. The
// grantee feed tells the old owner the share is shared with them, the new
// owner it no longer is, and every other person who views it that it
// changed.
func TestTheOldOwnerKeepsViewAlone(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true}), person("carol", Rights{}))
	head := journalHead(t, db)

	changeOwner(t, db, OwnerChange{ShareID: s.ID, From: "alice", To: "bob", By: "root", KeepGrant: true, Notify: true})
	gs, err := db.Grants(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, g := range gs {
		lines = append(lines, g.Name+" by "+g.GrantedBy)
		if g.Name == "alice" && g.Rights != (Rights{}) {
			t.Fatalf("alice's grant = %+v, want View alone", g.Rights)
		}
	}
	slices.Sort(lines)
	if want := []string{"alice by bob", "carol by alice"}; !slices.Equal(lines, want) {
		t.Fatalf("grants = %v, want %v", lines, want)
	}
	if a := accessOf(t, db, s.ID, "alice"); a.Owner || !a.View || a.Rights.Add || a.Rights.Edit || a.Rights.Share {
		t.Fatalf("alice's access = %+v, want View alone", a)
	}
	if a := accessOf(t, db, s.ID, "bob"); !a.Owner {
		t.Fatalf("bob's access = %+v", a)
	}
	got := journal(t, db, head)
	slices.Sort(got)
	want := []string{"* " + s.ID + " content", "alice " + s.ID + " grant", "bob " + s.ID + " remove", "carol " + s.ID + " grant"}
	if !slices.Equal(got, want) {
		t.Fatalf("journal = %v, want %v", got, want)
	}
	if b := grantSince(t, db, "0", "bob"); !slices.Contains(feedLines(b), s.ID+" removed") {
		t.Fatalf("bob's grantee feed = %v", feedLines(b))
	}
	if got, want := eventLines(t, db, s.ID), []string{"alice grant bob", "alice grant carol", "root owner alice → bob"}; !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	if got, want := noticeLines(t, db), []string{"bob owner by root on report"}; !slices.Equal(got, want) {
		t.Fatalf("notices = %v, want %v", got, want)
	}

	// Back to alice: her grant goes and bob keeps one; no grant row is left
	// for an owner.
	changeOwner(t, db, OwnerChange{ShareID: s.ID, From: "bob", To: "alice", By: "bob", KeepGrant: true})
	if n := countRows(t, db, `SELECT count(*) FROM share_user_grants g JOIN shares s ON s.id = g.share_id AND s.owner = g.username`); n != 0 {
		t.Fatalf("%d grant rows name their share's owner", n)
	}
	if a := accessOf(t, db, s.ID, "bob"); a.Owner || !a.View || a.Rights.Add || a.Rights.Edit || a.Rights.Share {
		t.Fatalf("bob's access after the change back = %+v, want View alone", a)
	}
	if gs, err := db.Grants(s.ID); err != nil || !slices.ContainsFunc(gs, func(g Grant) bool { return g.Name == "bob" && g.GrantedBy == "alice" }) {
		t.Fatalf("bob's kept grant after he gave the share back = %+v, %v; want one added by alice", gs, err)
	}

	// Without KeepGrant the old owner keeps nothing.
	changeOwner(t, db, OwnerChange{ShareID: s.ID, From: "alice", To: "carol", By: "alice"})
	if a := accessOf(t, db, s.ID, "alice"); a.View {
		t.Fatalf("alice kept access without KeepGrant: %+v", a)
	}
}

// A previous release opens a volume where a share changed owner: it lists
// the share under its new owner and not the old one, and reads both
// owner_stats rows as a recount gives them; its own writes after that keep
// them exact.
func TestAPreviousReleaseReadsAChangedOwner(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"alice", "bob"} {
		if _, _, err := db.CreateUser(n, "pw-"+n, RoleUser, Settings{}); err != nil {
			t.Fatal(err)
		}
	}
	s := storedShare(t, db, "alice", "photos", 10, 20)
	if err := db.ChangeOwner(OwnerChange{ShareID: s.ID, From: "alice", To: "bob", By: "alice", KeepGrant: true, Notify: true, Now: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	prev, err := prevrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", prevrelease.Version, err)
	}
	if page, err := prev.List(prevrelease.ListQuery{Owner: "bob"}); err != nil || len(page.Shares) != 1 || page.Shares[0].ID != s.ID || page.TotalBytes != 30 {
		t.Fatalf("server %s lists for the new owner %+v: %v", prevrelease.Version, page, err)
	}
	if page, err := prev.List(prevrelease.ListQuery{Owner: "alice"}); err != nil || len(page.Shares) != 0 || page.Total != 0 {
		t.Fatalf("server %s lists for the old owner %+v: %v", prevrelease.Version, page, err)
	}
	for name, want := range map[string]prevrelease.OwnerUsage{"alice": {}, "bob": {Shares: 1, Bytes: 30, Committed: 2}} {
		if u, err := prev.Usage(name); err != nil || u != want {
			t.Fatalf("server %s reads the usage of %s as %+v: %v, want %+v", prevrelease.Version, name, u, err, want)
		}
	}
	if _, err := prev.CreateShare(prevrelease.CreateOptions{Name: "after", Owner: "bob",
		Files: []prevrelease.PendingFile{{Path: "a.bin", Size: 3}}}); err != nil {
		t.Fatalf("server %s creates a share: %v", prevrelease.Version, err)
	}
	if err := prev.DeleteShare(s.ID); err != nil {
		t.Fatalf("server %s deletes the changed share: %v", prevrelease.Version, err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	statsExact(t, db)
	if u, _ := db.Usage("bob"); u != (OwnerUsage{Shares: 1}) {
		t.Fatalf("bob's usage after the previous release's writes = %+v", u)
	}
}

// A copy asked for by the share's owner as the caller read them is refused
// once the share belongs to someone else, so nobody is handed a copy they
// did not ask for.
func TestADuplicateOfAShareThatChangedOwnerIsRefused(t *testing.T) {
	db, _ := sharingServer(t)
	s := storedShare(t, db, "alice", "photos", 10)
	changeOwner(t, db, OwnerChange{ShareID: s.ID, From: "alice", To: "bob", By: "alice", KeepGrant: true})
	if _, err := db.DuplicateShare(s.ID, DuplicateOptions{NewID: shareid.NewID(), Owner: "alice"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a copy in the former owner's name: %v, want ErrNotFound", err)
	}
	statsExact(t, db)
	if _, err := db.DuplicateShare(s.ID, DuplicateOptions{NewID: shareid.NewID(), Owner: "bob"}); err != nil {
		t.Fatalf("a copy in the new owner's name: %v", err)
	}
	statsExact(t, db)
}

// A group grant the old owner made goes on reaching its members after a
// change of owner, the old owner included: it is restamped as made by the
// new owner, so the old owner's own group lets them in once their kept
// grant goes, or when none is kept.
func TestTheOldOwnersGroupGrantsPassToTheNewOwner(t *testing.T) {
	db, s := sharingServer(t)
	design := mustGroup(t, db, "Design", "alice", "carol")
	put(t, db, s.ID, by("alice"), toGroup(design.ID, Rights{Edit: true}))

	changeOwner(t, db, OwnerChange{ShareID: s.ID, From: "alice", To: "bob", By: "alice"})
	gs, err := db.Grants(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(gs) != 1 || gs[0].GrantedBy != "bob" {
		t.Fatalf("grants after the change = %+v, want Design's, made by bob", gs)
	}
	if a := accessOf(t, db, s.ID, "alice"); a.Owner || !a.View || a.Rights != (Rights{Add: true, Edit: true}) {
		t.Fatalf("alice's access through Design = %+v, want View and Edit", a)
	}
	if a := accessOf(t, db, s.ID, "carol"); !a.View || a.Rights != (Rights{Add: true, Edit: true}) {
		t.Fatalf("carol's access through Design = %+v", a)
	}
}

// A folder the new owner may not use is revoked in the transaction that
// moves the share, from the new owner's roots as stored then; a folder they
// may use, and one already revoked, are left as they are.
func TestChangeOwnerRevokesTheFoldersTheNewOwnerMayNotUse(t *testing.T) {
	db := teamsServer(t, true)
	s := mustShare(t, db, CreateOptions{Name: "nas", Owner: "alice", Sources: []string{"photos", "docs", "old"}})
	execRaw(t, db, `UPDATE share_sources SET revoked_at = 7 WHERE share_id = ? AND source = 'old'`, s.ID)
	roots := []string{"photos"}
	if _, err := db.UpdateUser("bob", Settings{SourceRoots: &roots}); err != nil {
		t.Fatal(err)
	}
	under := func(isAdmin bool, roots []string, source string) bool {
		return isAdmin || slices.Contains(roots, source)
	}
	changeOwner(t, db, OwnerChange{ShareID: s.ID, From: "alice", To: "bob", By: "root", KeepGrant: true, MayUse: under})
	got := map[string]bool{}
	rows, err := db.r.Query(`SELECT source, revoked_at IS NOT NULL FROM share_sources WHERE share_id = ?`, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var src string
		var revoked bool
		if err := rows.Scan(&src, &revoked); err != nil {
			t.Fatal(err)
		}
		got[src] = revoked
	}
	if len(got) != 3 || got["photos"] || !got["docs"] || !got["old"] {
		t.Fatalf("sources after the change (source: revoked) = %v; want docs and old revoked, photos not", got)
	}
	if sh, _ := db.Share(s.ID); sh.Owner != "bob" {
		t.Fatalf("the share's owner = %s, want bob", sh.Owner)
	}
}
