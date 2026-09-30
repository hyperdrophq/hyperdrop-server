package metadb

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// A pin orders the owner's own list: it reaches the change feed so every
// client re-sorts, but it is not an edit to the share, so modified_at stays.
// Pinning an already pinned share keeps the pin time, so a second client
// repeating the pin does not reorder the list.
func TestPinningIsRecordedButIsNotAnEdit(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustShare(t, db, CreateOptions{Name: "notes", Owner: "alice", Sources: []string{"photos/a.jpg"}})
	before, err := db.Cursor()
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := db.UpdateShare(d.ID, UpdateOptions{SetPinned: true, Pinned: true})
	if err != nil || pinned.PinnedAt == nil {
		t.Fatalf("pin: %+v %v", pinned.PinnedAt, err)
	}
	if !sameTime(pinned.ModifiedAt, d.ModifiedAt) {
		t.Fatalf("pin moved modifiedAt: %v -> %v", d.ModifiedAt, pinned.ModifiedAt)
	}
	after, err := db.Cursor()
	if err != nil {
		t.Fatal(err)
	}
	if after == before {
		t.Fatal("pin recorded no change")
	}
	again, err := db.UpdateShare(d.ID, UpdateOptions{SetPinned: true, Pinned: true})
	if err != nil || again.PinnedAt == nil || !again.PinnedAt.Equal(*pinned.PinnedAt) {
		t.Fatalf("re-pin: %v, want %v (%v)", again.PinnedAt, pinned.PinnedAt, err)
	}
	unpinned, err := db.UpdateShare(d.ID, UpdateOptions{SetPinned: true, Pinned: false})
	if err != nil || unpinned.PinnedAt != nil {
		t.Fatalf("unpin: %v %v", unpinned.PinnedAt, err)
	}
}

// An export carries the pin and an import restores it.
func TestShareRecordCarriesThePin(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustShare(t, db, CreateOptions{Name: "notes", Owner: "alice", Sources: []string{"photos/a.jpg"}})
	if _, err := db.UpdateShare(d.ID, UpdateOptions{SetPinned: true, Pinned: true}); err != nil {
		t.Fatal(err)
	}
	rec, err := db.Export(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.PinnedAt == nil {
		t.Fatal("record lost the pin")
	}
}

// A 4.0.0 volume (stamp 7, no pinned_at) is carried forward on Open and can
// be pinned afterwards.
func TestOpenCarriesAStampSevenVolumeForward(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "alice")
	d := mustShare(t, db, CreateOptions{Name: "old", Owner: "alice", Sources: []string{"photos/a.jpg"}})
	db.Close()
	raw, err := sql.Open("sqlite", filepath.Join(dir, "hyperdrop.db"))
	if err != nil {
		t.Fatal(err)
	}
	// Every column a later step adds goes too, or the ladder trips over
	// one that is already there.
	if _, err := raw.Exec(`ALTER TABLE shares DROP COLUMN pinned_at;
		ALTER TABLE users DROP COLUMN invite_hash; ALTER TABLE users DROP COLUMN invite_expires_at;
		PRAGMA user_version = 7`); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	db, err = Open(dir)
	if err != nil {
		t.Fatalf("Open a stamp 7 volume: %v", err)
	}
	defer db.Close()
	var v int
	if err := db.read(func(tx *sql.Tx) error { return tx.QueryRow(`PRAGMA user_version`).Scan(&v) }); err != nil {
		t.Fatal(err)
	}
	if v != SchemaVersion {
		t.Fatalf("user_version = %d, want %d", v, SchemaVersion)
	}
	got, err := db.UpdateShare(d.ID, UpdateOptions{SetPinned: true, Pinned: true})
	if err != nil || got.PinnedAt == nil {
		t.Fatalf("pin after upgrade: %+v %v", got.PinnedAt, err)
	}
}
