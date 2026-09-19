package metadb

import (
	"database/sql"
	"errors"
	"testing"
)

func commit(t *testing.T, db *DB, id, path string, size int64) File {
	t.Helper()
	f, err := db.CommitFile(CommitInput{DropID: id, Path: path, Size: size, SHA256: "abc", Mime: "text/plain"})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestCommitFileUpsertsAndKeepsTheSlugOfAPendingEntry(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustDrop(t, db, CreateOptions{Name: "x", Owner: "alice", Files: []PendingFile{{Path: "a.txt", Size: 5}}})
	pending := d.Files[0]
	f := commit(t, db, d.ID, "a.txt", 7)
	if f.Slug != pending.Slug || f.Pending || f.Size != 7 || f.SHA256 != "abc" || f.Mime != "text/plain" || f.CommittedAt == nil || f.AddedAt == nil {
		t.Fatalf("committed: %+v (pending slug %s)", f, pending.Slug)
	}
	got, _ := db.Drop(d.ID)
	if got.Committed != 1 || got.Bytes != 7 || got.FileCount != 1 || got.ModifiedAt == nil {
		t.Fatalf("counters: %+v", got)
	}
	late := commit(t, db, d.ID, "new.txt", 3)
	if late.Slug == "" || late.Slug == f.Slug {
		t.Fatal("a late add mints its own slug")
	}
	again := commit(t, db, d.ID, "a.txt", 9)
	if again.Slug != f.Slug || !again.AddedAt.Equal(*f.AddedAt) {
		t.Fatal("a re-upload keeps slug and addedAt")
	}
	got, _ = db.Drop(d.ID)
	if got.Committed != 2 || got.Bytes != 12 {
		t.Fatalf("after re-upload: committed=%d bytes=%d", got.Committed, got.Bytes)
	}
	if r, err := db.ResolveSlug(d.ID, f.Slug); err != nil || r.Path != "a.txt" {
		t.Fatalf("ResolveSlug: %+v, %v", r, err)
	}
	if _, err := db.ResolveSlug(d.ID, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatal("unknown slug must be ErrNotFound")
	}
	if _, err := db.CommitFile(CommitInput{DropID: d.ID, Path: "../x", Size: 1}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("bad path: %v", err)
	}
}

func TestCommitFileEnforcesOwnerLimitsInsideTheTransaction(t *testing.T) {
	db := openTest(t)
	if _, err := db.CreateUser("alice", "pw", RoleUser, Settings{QuotaBytes: ptr(int64(100)), MaxDropBytes: ptr(int64(60))}); err != nil {
		t.Fatal(err)
	}
	a := mustDrop(t, db, CreateOptions{Name: "a", Owner: "alice"})
	b := mustDrop(t, db, CreateOptions{Name: "b", Owner: "alice"})
	commit(t, db, a.ID, "one", 50)
	if _, err := db.CommitFile(CommitInput{DropID: a.ID, Path: "two", Size: 11}); !errors.Is(err, ErrDropTooBig) {
		t.Fatalf("per-drop cap: %v", err)
	}
	commit(t, db, b.ID, "one", 45)
	if _, err := db.CommitFile(CommitInput{DropID: b.ID, Path: "two", Size: 6}); !errors.Is(err, ErrQuota) {
		t.Fatalf("quota: %v", err)
	}
	commit(t, db, a.ID, "one", 40) // a re-upload that shrinks frees quota
	commit(t, db, b.ID, "two", 6)
}

func TestCommitFileEnforcesCatchCapsForAnonymousSenders(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	c := mustDrop(t, db, CreateOptions{Name: "inbox", Owner: "alice", Catch: true, MaxBytes: 10, MaxFiles: 2})
	anon := func(path string, size int64) error {
		_, err := db.CommitFile(CommitInput{DropID: c.ID, Path: path, Size: size, Anonymous: true, UploadSession: "v1"})
		return err
	}
	if err := anon("a", 6); err != nil {
		t.Fatal(err)
	}
	if err := anon("b", 5); !errors.Is(err, ErrCatchFull) {
		t.Fatalf("bytes cap: %v", err)
	}
	if err := anon("b", 4); err != nil {
		t.Fatal(err)
	}
	if err := anon("c", 0); !errors.Is(err, ErrCatchFull) {
		t.Fatalf("files cap: %v", err)
	}
	commit(t, db, c.ID, "owner-file", 100) // the owner is not capped by the link's limits
	got, _ := db.Drop(c.ID)
	if got.Files[0].UploadSession != "v1" {
		t.Fatalf("upload session not recorded: %+v", got.Files[0])
	}
	if _, err := db.UpdateDrop(c.ID, UpdateOptions{SetClosed: true, Closed: true}); err != nil {
		t.Fatal(err)
	}
	if err := anon("d", 0); !errors.Is(err, ErrConflict) {
		t.Fatalf("closed catch: %v", err)
	}
}

func TestRemoveFilesUpdatesCountersAndRefusesUnknownPaths(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustDrop(t, db, CreateOptions{Name: "x", Owner: "alice"})
	commit(t, db, d.ID, "a", 1)
	commit(t, db, d.ID, "b", 2)
	got, err := db.RemoveFiles(d.ID, []string{"a"})
	if err != nil || len(got.Files) != 1 || got.Bytes != 2 || got.Committed != 1 {
		t.Fatalf("remove: %+v, %v", got, err)
	}
	if _, err := db.RemoveFiles(d.ID, []string{"zzz"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown path: %v", err)
	}
	// Create, two commits and the remove all touch one drop back to back,
	// so the journal coalesces them into a single row.
	if n, _ := changeRows(t, db); n != 1 {
		t.Fatalf("changes = %d, want one coalesced row", n)
	}
}

func TestReplaceEntryDonatesTheSlug(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustDrop(t, db, CreateOptions{Name: "x", Owner: "alice"})
	old := commit(t, db, d.ID, "v1.pdf", 10)
	commit(t, db, d.ID, "v2.pdf", 12)
	got, err := db.ReplaceEntry(d.ID, "v2.pdf", "v1.pdf")
	if err != nil || len(got.Files) != 1 || got.Files[0].Path != "v2.pdf" || got.Files[0].Slug != old.Slug || got.Bytes != 12 {
		t.Fatalf("replace: %+v, %v", got, err)
	}
	if _, err := db.ReplaceEntry(d.ID, "v2.pdf", "gone"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing old: %v", err)
	}
	if _, err := db.ReplaceEntry(d.ID, "v2.pdf", "v2.pdf"); err != nil {
		t.Fatal("same path is a no-op")
	}
}

func TestReplaceAllFollowsTheDonationRules(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	// One removed file with the same base name donates.
	d := mustDrop(t, db, CreateOptions{Name: "report.pdf", Owner: "alice"})
	old := commit(t, db, d.ID, "old/report.pdf", 1)
	commit(t, db, d.ID, "other.txt", 1)
	commit(t, db, d.ID, "new/report.pdf", 5)
	if err := db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO gallery(drop_id, slug, width) VALUES(?, ?, 10)`, d.ID, old.Slug)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	got, err := db.ReplaceAll(d.ID, "new/report.pdf")
	if err != nil || len(got.Files) != 1 || got.Files[0].Slug != old.Slug || got.Name != "report.pdf" {
		t.Fatalf("same-name donation: %+v, %v", got, err)
	}
	var gallerySlugs []string
	if err := db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT slug FROM gallery WHERE drop_id = ?`, d.ID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			gallerySlugs = append(gallerySlugs, s)
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	// The donated slug now names the SURVIVING file, so the row measuring the
	// donor's own bytes goes with it rather than following the link onto bytes
	// it never described.
	if len(gallerySlugs) != 0 {
		t.Fatalf("gallery row must go with the donated slug: %v", gallerySlugs)
	}
	// A sole removed file donates and the drop named after it is renamed.
	e := mustDrop(t, db, CreateOptions{Name: "a.txt", Owner: "alice"})
	sole := commit(t, db, e.ID, "a.txt", 1)
	fresh := commit(t, db, e.ID, "b.txt", 1)
	got, err = db.ReplaceAll(e.ID, "b.txt")
	if err != nil || got.Files[0].Slug != sole.Slug || got.Name != "b.txt" || fresh.Slug == sole.Slug {
		t.Fatalf("sole donation: %+v, %v", got, err)
	}
	// Several removed files, none matching: the fresh slug stands.
	g := mustDrop(t, db, CreateOptions{Name: "many", Owner: "alice"})
	commit(t, db, g.ID, "p", 1)
	commit(t, db, g.ID, "q", 1)
	n := commit(t, db, g.ID, "r", 1)
	got, err = db.ReplaceAll(g.ID, "r")
	if err != nil || got.Files[0].Slug != n.Slug || got.Name != "many" {
		t.Fatalf("no donation: %+v, %v", got, err)
	}
}

func TestMoveEntriesMovesFilesFoldersAndTheEntry(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustDrop(t, db, CreateOptions{Name: "site", Owner: "alice", Entry: "src/index.html"})
	idx := commit(t, db, d.ID, "src/index.html", 1)
	commit(t, db, d.ID, "src/css/a.css", 1)
	commit(t, db, d.ID, "readme", 1)
	if _, err := db.AddFolder(d.ID, "src/empty"); err != nil {
		t.Fatal(err)
	}
	got, err := db.MoveEntries(d.ID, "src", "www")
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]string{}
	for _, f := range got.Files {
		paths[f.Path] = f.Slug
	}
	if paths["www/index.html"] != idx.Slug || paths["www/css/a.css"] == "" || paths["readme"] == "" || len(paths) != 3 {
		t.Fatalf("moved files: %v", paths)
	}
	if got.Entry != "www/index.html" || len(got.Folders) != 1 || got.Folders[0] != "www/empty" {
		t.Fatalf("entry/folders: %q %v", got.Entry, got.Folders)
	}
	for name, tc := range map[string][2]string{"into itself": {"www", "www/x"}, "same": {"www", "www"}} {
		if _, err := db.MoveEntries(d.ID, tc[0], tc[1]); !errors.Is(err, ErrIntoItself) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := db.MoveEntries(d.ID, "nothing", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("nothing at from: %v", err)
	}
	if _, err := db.MoveEntries(d.ID, "readme", "www/index.html"); !errors.Is(err, ErrPathTaken) {
		t.Fatalf("taken: %v", err)
	}
	if _, err := db.MoveEntries(d.ID, "readme", "www/index.html/under"); !errors.Is(err, ErrPathTaken) {
		t.Fatalf("beneath a file: %v", err)
	}
	if _, err := db.AddFolder(d.ID, "taken"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MoveEntries(d.ID, "readme", "taken"); !errors.Is(err, ErrPathTaken) {
		t.Fatalf("folder record at destination: %v", err)
	}
	if _, err := db.DeclareFile(d.ID, "up.bin", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MoveEntries(d.ID, "up.bin", "moved.bin"); !errors.Is(err, ErrMovePending) {
		t.Fatalf("pending: %v", err)
	}
}

// TestRemovingTheEntryPageClearsIt pins that the View answer never outlives
// the file it names, whichever route removed that file.
func TestRemovingTheEntryPageClearsIt(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustDrop(t, db, CreateOptions{Name: "site", Owner: "alice", Entry: "index.html"})
	commit(t, db, d.ID, "index.html", 1)
	commit(t, db, d.ID, "other.html", 1)
	got, err := db.RemoveFiles(d.ID, []string{"index.html"})
	if err != nil || got.Entry != "" {
		t.Fatalf("remove: entry = %q, %v", got.Entry, err)
	}

	e := mustDrop(t, db, CreateOptions{Name: "site", Owner: "alice", Entry: "index.html"})
	commit(t, db, e.ID, "index.html", 1)
	commit(t, db, e.ID, "next.html", 1)
	got, err = db.ReplaceAll(e.ID, "next.html")
	if err != nil || got.Entry != "" {
		t.Fatalf("replace all: entry = %q, %v", got.Entry, err)
	}

	f := mustDrop(t, db, CreateOptions{Name: "site", Owner: "alice", Entry: "index.html",
		Files: []PendingFile{{Path: "index.html", Size: 1}}})
	if err := db.RemovePending(f.ID, "index.html"); err != nil {
		t.Fatal(err)
	}
	if got, _ = db.Drop(f.ID); got.Entry != "" {
		t.Fatalf("remove pending: entry = %q", got.Entry)
	}

	// An entry the drop still holds is left alone.
	g := mustDrop(t, db, CreateOptions{Name: "site", Owner: "alice", Entry: "index.html"})
	commit(t, db, g.ID, "index.html", 1)
	commit(t, db, g.ID, "spare.html", 1)
	got, err = db.RemoveFiles(g.ID, []string{"spare.html"})
	if err != nil || got.Entry != "index.html" {
		t.Fatalf("kept entry: %q, %v", got.Entry, err)
	}
}

// TestAMissingHashIsStoredAsNULL pins that a file committed without a hash
// holds no hash at all, which is what keeps it out of the sha index and out
// of the hash walks.
func TestAMissingHashIsStoredAsNULL(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustDrop(t, db, CreateOptions{Name: "x", Owner: "alice"})
	if _, err := db.CommitFile(CommitInput{DropID: d.ID, Path: "a", Size: 1}); err != nil {
		t.Fatal(err)
	}
	commit(t, db, d.ID, "b", 1)
	// A re-upload that loses the hash clears it too.
	if _, err := db.CommitFile(CommitInput{DropID: d.ID, Path: "b", Size: 2}); err != nil {
		t.Fatal(err)
	}
	isNull := func(path string) bool {
		t.Helper()
		var null bool
		if err := db.read(func(tx *sql.Tx) error {
			return tx.QueryRow(`SELECT sha256 IS NULL FROM files WHERE drop_id = ? AND path = ?`, d.ID, path).Scan(&null)
		}); err != nil {
			t.Fatal(err)
		}
		return null
	}
	if !isNull("a") || !isNull("b") {
		t.Fatalf("sha256 IS NULL: a=%v b=%v, want both", isNull("a"), isNull("b"))
	}
	commit(t, db, d.ID, "c", 1)
	if isNull("c") {
		t.Fatal("a hash the caller has must be stored")
	}
	seen, err := db.Hashes("alice", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0].Path != "c" {
		t.Fatalf("the hash walk visited %+v, want the hashed row alone", seen)
	}
}

func TestFileAnswersOneRow(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustDrop(t, db, CreateOptions{Name: "x", Owner: "alice", Files: []PendingFile{{Path: "waiting.bin", Size: 9}}})
	landed := commit(t, db, d.ID, "a.txt", 7)

	got, err := db.File(d.ID, "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got.Slug != landed.Slug || got.Size != 7 || got.Pending || got.SHA256 != "abc" {
		t.Fatalf("committed row = %+v", got)
	}
	waiting, err := db.File(d.ID, "waiting.bin")
	if err != nil {
		t.Fatal(err)
	}
	if !waiting.Pending || waiting.Size != 9 {
		t.Fatalf("pending row = %+v", waiting)
	}
	if _, err := db.File(d.ID, "nothing.txt"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a path the drop does not hold = %v, want ErrNotFound", err)
	}
	if _, err := db.File("no-such-id", "a.txt"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown drop = %v, want ErrNotFound", err)
	}
	// A path no relpath check would pass never reaches the query.
	if _, err := db.File(d.ID, "../escape"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a traversal = %v, want ErrNotFound", err)
	}
}
