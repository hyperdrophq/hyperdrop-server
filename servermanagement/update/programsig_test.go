package update

import (
	"os"
	"path/filepath"
	"testing"
)

// The staged signature replaces the installed one; with none staged, the
// installed one is removed, since it belongs to the program just replaced.
func TestPlaceProgramSignature(t *testing.T) {
	dir := t.TempDir()
	staged := filepath.Join(dir, "stage.exe.sig")
	installed := filepath.Join(dir, "hyperdrop-server-management.exe.sig")
	os.WriteFile(installed, []byte("old\n"), 0o644)
	os.WriteFile(staged, []byte("new\n"), 0o644)
	placeProgramSignature(staged, installed)
	if b, err := os.ReadFile(installed); err != nil || string(b) != "new\n" {
		t.Fatalf("installed = %q, %v", b, err)
	}
	if _, err := os.Stat(staged); err == nil {
		t.Fatal("the staged signature is still there")
	}
	placeProgramSignature(staged, installed)
	if _, err := os.Stat(installed); err == nil {
		t.Fatal("a signature for the replaced program was kept")
	}
	placeProgramSignature(staged, installed)
}
