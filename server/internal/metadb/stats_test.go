package metadb

import (
	"errors"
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

func TestDropIDsListsEveryDrop(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	if ids, err := db.DropIDs(); err != nil || len(ids) != 0 {
		t.Fatalf("empty: %v, %v", ids, err)
	}
	a := mustDrop(t, db, CreateOptions{Name: "a", Owner: "alice"})
	b := mustDrop(t, db, CreateOptions{Name: "b", Owner: "alice", Catch: true})
	ids, err := db.DropIDs()
	if err != nil || len(ids) != 2 {
		t.Fatalf("DropIDs = %v, %v", ids, err)
	}
	want := map[string]bool{a.ID: true, b.ID: true}
	for _, id := range ids {
		if !want[id] {
			t.Fatalf("unexpected id %s in %v", id, ids)
		}
	}
	if ids[0] > ids[1] {
		t.Fatalf("not ascending: %v", ids)
	}
}

func TestPendingFilesComeFromTheDeclaredStamp(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	old := mustDrop(t, db, CreateOptions{Name: "old", Owner: "alice", Files: []PendingFile{{Path: "b", Size: 1}, {Path: "a", Size: 1}}})
	if _, err := db.DeclareFile(old.ID, "late", 1); err != nil {
		t.Fatal(err)
	}
	refs, err := db.PendingFiles(time.Now().Add(time.Second))
	if err != nil || len(refs) != 3 {
		t.Fatalf("all pending: %v, %v", refs, err)
	}
	for _, r := range refs {
		if r.DropID != old.ID || r.DeclaredAt.IsZero() {
			t.Fatalf("ref: %+v", r)
		}
	}
	if refs[2].Path != "late" {
		t.Fatalf("oldest first: %v", refs)
	}
	if refs, _ := db.PendingFiles(time.Now().Add(-time.Hour)); len(refs) != 0 {
		t.Fatalf("nothing declared an hour ago: %v", refs)
	}
	commit(t, db, old.ID, "a", 1)
	refs, _ = db.PendingFiles(time.Now().Add(time.Second))
	if len(refs) != 2 {
		t.Fatalf("a committed row leaves the pending set: %v", refs)
	}
	if err := db.RemovePending(old.ID, "b"); err != nil {
		t.Fatal(err)
	}
	if refs, _ := db.PendingFiles(time.Now().Add(time.Second)); len(refs) != 1 || refs[0].Path != "late" {
		t.Fatalf("after RemovePending: %v", refs)
	}
}

func TestDeleteExpiredDropRechecksInsideTheTransaction(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	exp := at.Add(time.Hour)
	d := mustDrop(t, db, CreateOptions{Name: "x", Owner: "alice", ExpiresAt: &exp})
	if ok, err := db.DeleteExpiredDrop(d.ID, at); ok || err != nil {
		t.Fatalf("not yet expired: %v, %v", ok, err)
	}
	later := at.Add(48 * time.Hour)
	if _, err := db.UpdateDrop(d.ID, UpdateOptions{SetExpiry: true, ExpiresAt: &later}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := db.DeleteExpiredDrop(d.ID, at.Add(2*time.Hour)); ok {
		t.Fatal("an extended expiry must keep the drop")
	}
	ok, err := db.DeleteExpiredDrop(d.ID, at.Add(72*time.Hour))
	if err != nil || !ok {
		t.Fatalf("expired: %v, %v", ok, err)
	}
	if _, err := db.Drop(d.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("rows still there")
	}
	if ok, err := db.DeleteExpiredDrop(d.ID, at.Add(72*time.Hour)); ok || err != nil {
		t.Fatalf("second delete: %v, %v", ok, err)
	}
	if ok, err := db.DeleteExpiredDrop("nope", at); ok || err != nil {
		t.Fatalf("invalid id: %v, %v", ok, err)
	}
	// The create and the expiry edit coalesce into one row; the deletion
	// differs in `deleted`, so it takes a row of its own.
	if n, del := changeRows(t, db); n != 2 || !del {
		t.Fatalf("changes: n=%d lastDeleted=%v, want the coalesced edit plus the deletion", n, del)
	}
}

func TestDeleteEmptyDropRechecksEveryReasonToKeep(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	cutoff := at.Add(-time.Hour)
	mk := func(name string, o CreateOptions) Drop {
		o.Name, o.Owner, o.CreatedAt = name, "alice", at.Add(-2*time.Hour)
		return mustDrop(t, db, o)
	}
	empty := mk("empty", CreateOptions{Files: []PendingFile{{Path: "p", Size: 1}}})
	fresh := mustDrop(t, db, CreateOptions{Name: "fresh", Owner: "alice", CreatedAt: at.Add(-time.Minute)})
	catch := mk("catch", CreateOptions{Catch: true})
	linked := mk("linked", CreateOptions{Sources: []string{"photos"}})
	withFolder := mk("folder", CreateOptions{})
	if _, err := db.AddFolder(withFolder.ID, "docs"); err != nil {
		t.Fatal(err)
	}
	full := mk("full", CreateOptions{})
	commit(t, db, full.ID, "a", 1)
	for name, id := range map[string]string{"fresh": fresh.ID, "catch": catch.ID, "linked": linked.ID, "folder": withFolder.ID, "full": full.ID} {
		if ok, err := db.DeleteEmptyDrop(id, cutoff); ok || err != nil {
			t.Fatalf("%s must be kept: %v, %v", name, ok, err)
		}
	}
	ok, err := db.DeleteEmptyDrop(empty.ID, cutoff)
	if err != nil || !ok {
		t.Fatalf("empty: %v, %v", ok, err)
	}
	if _, err := db.Drop(empty.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("rows still there")
	}
	if ok, _ := db.DeleteEmptyDrop(empty.ID, cutoff); ok {
		t.Fatal("second delete")
	}
	if ok, err := db.DeleteEmptyDrop("nope", cutoff); ok || err != nil {
		t.Fatalf("invalid id: %v, %v", ok, err)
	}
}
