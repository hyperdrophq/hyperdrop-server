package metadb

import (
	"testing"
	"time"
)

// openTest opens a fresh database in a temporary directory and closes it
// when the test ends.
func openTest(t *testing.T) *DB {
	t.Helper()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// at is a fixed instant tests use so stored times compare exactly.
var at = time.Date(2026, 9, 19, 12, 0, 0, 0, time.UTC)
