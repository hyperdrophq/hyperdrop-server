package sharefs

import (
	"os"
	"path/filepath"
	"testing"
)

// Open asks the volume once whether it folds case, and answers what a file
// made under one case and looked for under another says.
func TestOpenProbesWhetherTheVolumeFoldsCase(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "probe"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := os.Stat(filepath.Join(dir, "PROBE"))
	want := err == nil
	os.Remove(filepath.Join(dir, "probe"))
	f, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if f.FoldsCase() != want {
		t.Fatalf("FoldsCase = %v, want %v", f.FoldsCase(), want)
	}
	ents, err := os.ReadDir(filepath.Join(dir, sharesDirName))
	if err != nil || len(ents) != 0 {
		t.Fatalf("the probe left %v (%v)", ents, err)
	}
}

// On a volume that folds case two relpaths differing only in case are one
// file, so they take one path lock; on one that does not, two.
func TestPathLocksFoldWhenTheVolumeDoes(t *testing.T) {
	f := openTest(t)
	for _, folds := range []bool{true, false} {
		f.SetFoldsCase(folds)
		a, doneA := f.pathLockFor(testID, "Docs/Report.pdf")
		b, doneB := f.pathLockFor(testID, "docs/report.pdf")
		if (a == b) != folds {
			t.Errorf("folds=%v: one lock = %v", folds, a == b)
		}
		doneA()
		doneB()
	}
}
