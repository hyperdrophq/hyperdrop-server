package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// caseFoldingFS reports whether the filesystem under dir folds case, which is
// the default on macOS (APFS) and never true on the ext4/XFS/btrfs the server
// runs on.
func caseFoldingFS(t *testing.T, dir string) bool {
	t.Helper()
	lower := filepath.Join(dir, "casetest")
	if err := os.WriteFile(lower, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(lower)
	_, err := os.Stat(filepath.Join(dir, "CASETEST"))
	return err == nil
}

// Share ids are MIXED CASE, so two that differ only in case are two shares.
//
// That is correct on the server's own filesystem and a trap anywhere else: on
// case-folding APFS the two share directories become one, which is exactly how
// it bit the Mac-side scale-test rig. The invariant is asserted where it can
// be, and named where it cannot, so nobody concludes from a green Mac run that
// the hazard is gone.
func TestTwoIDsDifferingOnlyInCaseAreTwoShares(t *testing.T) {
	dir := t.TempDir()
	if caseFoldingFS(t, dir) {
		t.Skip("case-folding filesystem (APFS): two ids differing only in case " +
			"share one directory here, which is the hazard itself. The server " +
			"runs on ext4/XFS, where this test is the real check; run it on Linux.")
	}
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.CreateShare(CreateOptions{Name: "lower", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	// The same id with its case flipped: a DIFFERENT share, and one that must
	// not exist yet.
	flipped := flipCase(a.ID)
	if flipped == a.ID {
		t.Skipf("id %q has no letters to flip", a.ID)
	}
	if _, err := s.Get(flipped); err == nil {
		t.Fatalf("%q resolved to the share created as %q: the ids folded together",
			flipped, a.ID)
	}
	if _, err := s.AddFile(a.ID, "f.txt", strings.NewReader("aa"), 2, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(got.Files); n != 1 {
		t.Fatalf("the original share has %d files, want 1", n)
	}
	if _, err := s.Get(flipped); err == nil {
		t.Error("the case-flipped id started resolving once the share had content")
	}
}

// The id alphabet is what makes the hazard real: a single-case alphabet would
// retire it. Pinned so a change to the alphabet is a decision, not a side
// effect.
func TestIDAlphabetIsMixedCase(t *testing.T) {
	hasUpper, hasLower := false, false
	for _, c := range idAlphabet {
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		}
	}
	if !hasUpper || !hasLower {
		t.Fatalf("idAlphabet is no longer mixed case (upper=%v lower=%v): "+
			"if that was deliberate, the case-folding hazard is gone and "+
			"TestTwoIDsDifferingOnlyInCaseAreTwoShares can go with it",
			hasUpper, hasLower)
	}
}

func flipCase(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = c - 32
		case c >= 'A' && c <= 'Z':
			b[i] = c + 32
		}
	}
	return string(b)
}
