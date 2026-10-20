package sharefs

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSweepIncomingAsksMemoryFirstAndCollapsesEmptiedDirectories(t *testing.T) {
	dir := t.TempDir()
	f, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if n := f.SweepIncoming(time.Hour); n != 0 {
		t.Fatalf("nothing staged, swept %d", n)
	}
	old := time.Now().Add(-48 * time.Hour)
	files := map[string]bool{ // path under import-parts/ -> old
		filepath.Join("alice", "ab", "abcd"):      true,
		filepath.Join("bob", "ab", "abcd.part"):   true,
		filepath.Join("alice", "cd", "cdef.part"): false,
	}
	for rel, isOld := range files {
		p := filepath.Join(dir, KindImport, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if isOld {
			if err := os.Chtimes(p, old, old); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := f.SweepIncoming(24 * time.Hour); n != 0 {
		t.Fatalf("staging found after Open swept %d: the flag is armed at boot", n)
	}
	g, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !g.incomingDirty.Load() {
		t.Fatal("staging on disk must arm the sweep at boot")
	}
	if n := g.SweepIncoming(24 * time.Hour); n != 2 {
		t.Fatalf("swept %d, want the two old files", n)
	}
	if !exists(filepath.Join(dir, KindImport, "alice", "cd", "cdef.part")) {
		t.Fatal("fresh staging swept")
	}
	if exists(filepath.Join(dir, KindImport, "bob")) {
		t.Fatal("an emptied owner directory must collapse")
	}
	if n := g.SweepIncoming(24 * time.Hour); n != 0 {
		t.Fatalf("second sweep: %d", n)
	}
}
