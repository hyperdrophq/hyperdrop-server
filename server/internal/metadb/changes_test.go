package metadb

import (
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSinceReportsOnlyTheNewestRowPerDropInOrder(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	mustUser(t, db, "bob")
	start, _ := db.Cursor()
	a := mustDrop(t, db, CreateOptions{Name: "a", Owner: "alice"})
	b := mustDrop(t, db, CreateOptions{Name: "b", Owner: "bob"})
	commit(t, db, a.ID, "x", 1) // a changed twice
	batch, err := db.Since(start, "alice", false, 100)
	if err != nil || batch.Reset || len(batch.Changes) != 1 || batch.Changes[0].DropID != a.ID || batch.More {
		t.Fatalf("alice: %+v, %v", batch, err)
	}
	admin, _ := db.Since(start, "alice", true, 100)
	if len(admin.Changes) != 2 || admin.Changes[0].DropID != b.ID || admin.Changes[1].DropID != a.ID {
		t.Fatalf("admin sees both, newest row per drop, in seq order: %+v", admin.Changes)
	}
	again, _ := db.Since(batch.Next, "alice", false, 100)
	if len(again.Changes) != 0 || again.Next != batch.Next {
		t.Fatalf("nothing new: %+v", again)
	}
	db.DeleteDrop(a.ID)
	del, _ := db.Since(batch.Next, "alice", false, 100)
	if len(del.Changes) != 1 || !del.Changes[0].Deleted {
		t.Fatalf("deletion: %+v", del.Changes)
	}
}

func TestSincePagesWithMoreAndResumesExactly(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	start, _ := db.Cursor()
	var ids []string
	for i := 0; i < 5; i++ {
		ids = append(ids, mustDrop(t, db, CreateOptions{Name: "d", Owner: "alice"}).ID)
	}
	var seen []string
	cursor := start
	for {
		b, err := db.Since(cursor, "alice", false, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range b.Changes {
			seen = append(seen, c.DropID)
		}
		cursor = b.Next
		if !b.More {
			break
		}
	}
	if len(seen) != 5 {
		t.Fatalf("saw %v", seen)
	}
	for i, id := range ids {
		if seen[i] != id {
			t.Fatalf("order: %v vs %v", seen, ids)
		}
	}
}

func TestSinceAnswersResetForGarbageAndPrunedCursors(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	for _, bad := range []string{"", "x", "inst:12"} {
		b, err := db.Since(bad, "alice", false, 10)
		if err != nil || !b.Reset || b.Next == "" {
			t.Fatalf("%q: %+v, %v", bad, b, err)
		}
	}
	early, _ := db.Cursor()
	mustDrop(t, db, CreateOptions{Name: "old", Owner: "alice"})
	mid, _ := db.Cursor()
	time.Sleep(20 * time.Millisecond)
	cut := time.Now()
	mustDrop(t, db, CreateOptions{Name: "new", Owner: "alice"})
	n, err := db.PruneChanges(cut)
	if err != nil || n != 1 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	if b, _ := db.Since(early, "alice", false, 10); !b.Reset {
		t.Fatal("a cursor below the pruned watermark must reset")
	}
	if b, _ := db.Since(mid, "alice", false, 10); b.Reset || len(b.Changes) != 1 {
		t.Fatalf("a cursor at the watermark continues: %+v", b)
	}
	if _, err := strconv.ParseInt(mid, 10, 64); err != nil {
		t.Fatalf("cursor is decimal seq: %q", mid)
	}
}

func TestCursorAfterATotalPruneDoesNotReset(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	mustDrop(t, db, CreateOptions{Name: "x", Owner: "alice"})
	time.Sleep(20 * time.Millisecond)
	cut := time.Now()
	n, err := db.PruneChanges(cut)
	if err != nil || n < 1 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	cursor, err := db.Cursor()
	if err != nil {
		t.Fatal(err)
	}
	if cursor == "0" {
		t.Fatalf("cursor after a total prune must be the pruned watermark, not zero: %q", cursor)
	}
	if _, err := strconv.ParseInt(cursor, 10, 64); err != nil {
		t.Fatalf("cursor is decimal seq: %q", cursor)
	}
	b, err := db.Since(cursor, "alice", false, 10)
	if err != nil || b.Reset || len(b.Changes) != 0 {
		t.Fatalf("since the watermark: %+v, %v", b, err)
	}
}

func TestConsecutiveChangesToOneDropCoalesce(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	start, _ := db.Cursor()
	a := mustDrop(t, db, CreateOptions{Owner: "alice", Name: "a"})
	for i := 0; i < 5; i++ {
		if _, err := db.DeclareFile(a.ID, fmt.Sprintf("f%d", i), 1); err != nil {
			t.Fatal(err)
		}
	}
	b := mustDrop(t, db, CreateOptions{Owner: "alice", Name: "b"})
	if _, err := db.DeclareFile(a.ID, "later", 1); err != nil {
		t.Fatal(err)
	}
	batch, err := db.Since(start, "alice", false, 100)
	if err != nil {
		t.Fatal(err)
	}
	// The table holds one row for a's burst, one for b and one for a
	// again; Since reports the newest row per drop, so it answers b then a.
	var ids []string
	for _, c := range batch.Changes {
		ids = append(ids, c.DropID)
	}
	if strings.Join(ids, ",") != b.ID+","+a.ID {
		t.Fatalf("rows %v", ids)
	}
	var n int
	if err := db.read(func(tx *sql.Tx) error { return tx.QueryRow(`SELECT count(*) FROM changes`).Scan(&n) }); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("changes rows %d", n)
	}
}
