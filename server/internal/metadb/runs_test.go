package metadb

import (
	"errors"
	"fmt"
	"testing"
)

// A run's declarations are one transaction deciding each path as
// DeclareFileAs would alone: held paths keep their rows, new ones get
// pending rows, and the first refusal ends the run with the paths before it
// declared.
func TestDeclareFilesDeclaresARunUpToItsFirstRefusal(t *testing.T) {
	db := openTest(t)
	quota := int64(1 << 20) // FileLimit's floor of 1,000 files
	if _, _, err := db.CreateUser("guest", "pw", RoleUser, Settings{QuotaBytes: &quota}); err != nil {
		t.Fatal(err)
	}
	limit := int(FileLimit(quota))
	files := make([]PendingFile, limit-2)
	for i := range files {
		files[i] = PendingFile{Path: fmt.Sprintf("f%04d", i), Size: 1}
	}
	d := mustShare(t, db, CreateOptions{Name: "big", Owner: "guest", Files: files})
	before := db.writeCount()
	declared, err := db.DeclareFiles(d.ID, []Declare{{"f0000", 1}, {"new1", 1}, {"new2", 1}, {"new3", 1}, {"new4", 1}}, nil)
	var created []bool
	for _, dc := range declared {
		created = append(created, dc.Created)
	}
	if !errors.Is(err, ErrQuota) || fmt.Sprint(created) != "[false true true]" || declared[0].Slug != d.Files[0].Slug {
		t.Fatalf("DeclareFiles = %v, %v; want the held path, two new rows, then the file limit", created, err)
	}
	if n := db.writeCount() - before; n != 1 {
		t.Fatalf("%d write transactions, want 1", n)
	}
	for path, want := range map[string]bool{"new1": true, "new2": true, "new3": false} {
		f, err := db.File(d.ID, path)
		if held := err == nil; held != want || held && !f.Pending {
			t.Fatalf("%s: %+v, %v", path, f, err)
		}
	}
	mustUser(t, db, "alice")
	free := mustShare(t, db, CreateOptions{Name: "free", Owner: "alice"})
	declared, err = db.DeclareFiles(free.ID, []Declare{{"ok", 1}, {"../bad", 1}}, nil)
	if !errors.Is(err, ErrBadRequest) || len(declared) != 1 || !declared[0].Created {
		t.Fatalf("a path, then a bad one: %v, %v", declared, err)
	}
	// The row is withdrawn by its slug alone: once declared again under
	// another slug, the withdrawal of the first leaves it.
	if err := db.RemovePendingSlug(free.ID, declared[0].Slug); err != nil {
		t.Fatal(err)
	}
	again, err := db.DeclareFile(free.ID, "ok", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RemovePendingSlug(free.ID, declared[0].Slug); err != nil {
		t.Fatal(err)
	}
	if f, err := db.File(free.ID, "ok"); err != nil || f.Slug != again.Slug {
		t.Fatalf("the row declared again: %+v, %v", f, err)
	}
}

// A run's commits are one transaction deciding each as CommitUpload would
// alone, the quota counting the ones before it: the first refusal ends the
// run with the commits before it written and nothing of its own.
func TestCommitUploadsCommitsARunUpToItsFirstRefusal(t *testing.T) {
	db := openTest(t)
	if _, _, err := db.CreateUser("alice", "pw", RoleUser, Settings{QuotaBytes: ptr(int64(100))}); err != nil {
		t.Fatal(err)
	}
	d := mustShare(t, db, CreateOptions{Name: "a", Owner: "alice", Files: []PendingFile{{Path: "declared", Size: 40}}})
	slug := d.Files[0].Slug
	in := func(path string, size int64) CommitInput {
		return CommitInput{ShareID: d.ID, Path: path, Size: size, SHA256: "abc", Mime: "text/plain"}
	}
	before := db.writeCount()
	files, created, err := db.CommitUploads([]CommitInput{in("declared", 40), in("new", 40), in("over", 40), in("after", 1)})
	if !errors.Is(err, ErrQuota) || len(files) != 2 || fmt.Sprint(created) != "[true true]" {
		t.Fatalf("CommitUploads = %+v, %v, %v", files, created, err)
	}
	if n := db.writeCount() - before; n != 1 {
		t.Fatalf("%d write transactions, want 1", n)
	}
	if files[0].Slug != slug || files[0].Pending || files[1].Path != "new" {
		t.Fatalf("files = %+v", files)
	}
	got, _ := db.Share(d.ID)
	if got.Committed != 2 || got.Bytes != 80 || got.FileCount != 2 {
		t.Fatalf("counters: %+v", got)
	}
	for _, p := range []string{"over", "after"} {
		if _, err := db.File(d.ID, p); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s was written: %v", p, err)
		}
	}
	if files, _, err := db.CommitUploads([]CommitInput{in("../x", 1)}); !errors.Is(err, ErrBadRequest) || len(files) != 0 {
		t.Fatalf("a bad path: %v, %v", files, err)
	}
}

// A committed row is removed by the identity its remover saw: the slug and
// the commit time. A commit of the path since (which keeps the slug and
// moves the time) keeps its row.
func TestRemoveCommittedFileGoesByTheRowsIdentity(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustShare(t, db, CreateOptions{Name: "a", Owner: "alice"})
	seen := commit(t, db, d.ID, "x", 3)
	again := commit(t, db, d.ID, "x", 4)
	if again.CommittedAt.Equal(*seen.CommittedAt) {
		t.Skip("two commits in one clock tick")
	}
	if err := db.RemoveCommittedFile(d.ID, "x", seen.Slug, *seen.CommittedAt); err != nil {
		t.Fatal(err)
	}
	if f, err := db.File(d.ID, "x"); err != nil || f.Size != 4 {
		t.Fatalf("the later commit's row: %+v, %v", f, err)
	}
	if err := db.RemoveCommittedFile(d.ID, "x", again.Slug, *again.CommittedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := db.File(d.ID, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the row it saw stayed: %v", err)
	}
}
