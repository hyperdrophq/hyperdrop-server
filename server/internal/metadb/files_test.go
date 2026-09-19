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
	if err := db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE drops SET closed = 1 WHERE id = ?`, c.ID)
		return err
	}); err != nil {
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
	if n, _ := changeRows(t, db); n != 4 {
		t.Fatalf("changes = %d, want create + 2 commits + remove", n)
	}
}
