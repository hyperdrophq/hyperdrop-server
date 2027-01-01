package update

import (
	"os"
	"path/filepath"
	"testing"
)

// Each staged signature replaces the installed one; one the archive does not
// carry is removed, since it belongs to the program just replaced.
func TestPlaceProgramSignatures(t *testing.T) {
	dir := t.TempDir()
	next, target := filepath.Join(dir, "stage.exe"), filepath.Join(dir, "hyperdrop-server-management.exe")
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(when string, want map[string]string) {
		t.Helper()
		for suffix, text := range want {
			b, err := os.ReadFile(target + suffix)
			if string(b) != text || (err == nil) != (text != "") {
				t.Errorf("%s: %s = %q, %v; want %q", when, suffix, b, err, text)
			}
			if _, err := os.Stat(next + suffix); err == nil {
				t.Errorf("%s: the staged %s is still there", when, suffix)
			}
		}
	}
	write(target+".sig", "old")
	write(next+".sig", "new")
	write(next+".mldsa.sig", "new second")
	placeProgramSignatures(next, target)
	expect("both staged", map[string]string{".sig": "new", ".mldsa.sig": "new second"})
	write(next+".sig", "newer")
	placeProgramSignatures(next, target)
	expect("one staged", map[string]string{".sig": "newer", ".mldsa.sig": ""})
	placeProgramSignatures(next, target)
	expect("none staged", map[string]string{".sig": "", ".mldsa.sig": ""})
}
