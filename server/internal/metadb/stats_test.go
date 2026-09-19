package metadb

import (
	"reflect"
	"sort"
	"testing"
	"time"
)

func TestUsageAndTotalsComeFromCounters(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	mustUser(t, db, "bob")
	a := mustDrop(t, db, CreateOptions{Name: "a", Owner: "alice"})
	commit(t, db, a.ID, "x", 10)
	commit(t, db, a.ID, "y", 5)
	b := mustDrop(t, db, CreateOptions{Name: "b", Owner: "alice", Files: []PendingFile{{Path: "p", Size: 99}}})
	u, err := db.Usage("alice")
	if err != nil || u.Drops != 2 || u.Committed != 2 || u.Bytes != 15 {
		t.Fatalf("usage: %+v, %v", u, err)
	}
	if u, _ := db.Usage("bob"); u.Drops != 0 {
		t.Fatalf("bob: %+v", u)
	}
	if u, _ := db.Usage("nobody"); u.Drops != 0 {
		t.Fatalf("unknown owner: %+v", u)
	}
	if n, bytes, _ := db.Totals(); n != 2 || bytes != 15 {
		t.Fatalf("totals: %d %d", n, bytes)
	}
	db.DeleteDrop(b.ID)
	if u, _ := db.Usage("alice"); u.Drops != 1 {
		t.Fatalf("after delete: %+v", u)
	}
}

func TestEmptyDropsAndPendingSweepQueries(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	old := mustDrop(t, db, CreateOptions{Name: "old", Owner: "alice", CreatedAt: at.Add(-2 * time.Hour), Files: []PendingFile{{Path: "never", Size: 1}}})
	fresh := mustDrop(t, db, CreateOptions{Name: "fresh", Owner: "alice", CreatedAt: at.Add(-time.Minute)})
	linked := mustDrop(t, db, CreateOptions{Name: "nas", Owner: "alice", CreatedAt: at.Add(-2 * time.Hour), Sources: []string{"photos"}})
	catch := mustDrop(t, db, CreateOptions{Name: "inbox", Owner: "alice", CreatedAt: at.Add(-2 * time.Hour), Catch: true})
	full := mustDrop(t, db, CreateOptions{Name: "full", Owner: "alice", CreatedAt: at.Add(-2 * time.Hour)})
	commit(t, db, full.ID, "a", 1)
	ids, err := db.EmptyDrops(at.Add(-time.Hour))
	if err != nil || len(ids) != 1 || ids[0] != old.ID {
		t.Fatalf("EmptyDrops = %v (fresh %s linked %s catch %s), %v", ids, fresh.ID, linked.ID, catch.ID, err)
	}
	paths, _ := db.PendingPaths(old.ID)
	if len(paths) != 1 || paths[0] != "never" {
		t.Fatalf("pending: %v", paths)
	}
	if err := db.RemovePending(old.ID, "never"); err != nil {
		t.Fatal(err)
	}
	if err := db.RemovePending(full.ID, "a"); err != nil {
		t.Fatal("removing a committed path as pending must be a silent no-op")
	}
	if d, _ := db.Drop(full.ID); len(d.Files) != 1 {
		t.Fatal("committed row was removed")
	}
}

func TestHashHelpersServeBackupAndMigration(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	mustUser(t, db, "bob")
	a := mustDrop(t, db, CreateOptions{Name: "a", Owner: "alice"})
	b := mustDrop(t, db, CreateOptions{Name: "b", Owner: "alice"})
	c := mustDrop(t, db, CreateOptions{Name: "c", Owner: "bob"})
	for _, x := range []struct {
		id, path, sha string
	}{{a.ID, "one", "h1"}, {a.ID, "two", "h2"}, {b.ID, "again", "h1"}, {c.ID, "bobs", "h3"}} {
		if _, err := db.CommitFile(CommitInput{DropID: x.id, Path: x.path, Size: 1, SHA256: x.sha}); err != nil {
			t.Fatal(err)
		}
	}
	db.DeclareFile(a.ID, "pending", 1)
	// Walk the owner's hashes two at a time; the caller streams bytes between
	// pages and no read transaction spans its work.
	var seen []HashRef
	afterDrop, afterPath := "", ""
	for {
		page, err := db.Hashes("alice", afterDrop, afterPath, 2)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		if len(page) > 2 {
			t.Fatalf("a page of %d rows exceeds the limit", len(page))
		}
		seen = append(seen, page...)
		afterDrop, afterPath = page[len(page)-1].DropID, page[len(page)-1].Path
	}
	want := []HashRef{
		{DropID: a.ID, Path: "one", SHA256: "h1", Size: 1},
		{DropID: a.ID, Path: "two", SHA256: "h2", Size: 1},
		{DropID: b.ID, Path: "again", SHA256: "h1", Size: 1},
	}
	sort.Slice(want, func(i, j int) bool {
		if want[i].DropID != want[j].DropID {
			return want[i].DropID < want[j].DropID
		}
		return want[i].Path < want[j].Path
	})
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("the hash walk visited\n%+v\nwant\n%+v", seen, want)
	}
	missing, err := db.MissingHashes("alice", []string{"h1", "h2", "h3", "h9"})
	if err != nil || len(missing) != 2 || missing[0] != "h3" || missing[1] != "h9" {
		t.Fatalf("missing: %v, %v (h3 is bob's, so alice lacks it)", missing, err)
	}
	if err := db.Check(); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if err := db.Optimize(); err != nil {
		t.Fatalf("Optimize: %v", err)
	}
}

// TestEmptyDropsSpareADropBuiltFolderFirst pins that a drop whose first
// content is a folder record is not swept as one that never arrived.
func TestEmptyDropsSpareADropBuiltFolderFirst(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	shaped := mustDrop(t, db, CreateOptions{Name: "shaped", Owner: "alice", CreatedAt: at.Add(-2 * time.Hour)})
	if _, err := db.AddFolder(shaped.ID, "inbox"); err != nil {
		t.Fatal(err)
	}
	bare := mustDrop(t, db, CreateOptions{Name: "bare", Owner: "alice", CreatedAt: at.Add(-2 * time.Hour)})
	ids, err := db.EmptyDrops(at.Add(-time.Hour))
	if err != nil || len(ids) != 1 || ids[0] != bare.ID {
		t.Fatalf("EmptyDrops = %v (shaped %s), %v", ids, shaped.ID, err)
	}
}
