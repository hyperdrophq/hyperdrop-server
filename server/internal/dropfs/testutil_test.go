package dropfs

import (
	"os"
	"path/filepath"
	"testing"
)

// openTest opens a file layer over a fresh temporary data directory.
func openTest(t *testing.T) *FS {
	t.Helper()
	f, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return f
}

// dropDir composes a drop's directory for assertions that look at the disk.
func dropDir(f *FS, id string) string { return filepath.Join(f.DataDir(), dropsDirName, id) }

// exists reports whether a path is present, for assertions.
func exists(p string) bool { _, err := os.Stat(p); return err == nil }

const testID = "abcdefghjk"
