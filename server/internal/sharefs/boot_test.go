package sharefs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func backdate(t *testing.T, p string, age time.Duration) {
	t.Helper()
	old := time.Now().Add(-age)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
}

func TestOrphansRemovesOldRowlessDirectoriesAndKeepsTheRest(t *testing.T) {
	f := openTest(t)
	const kept, youngOrphan, oldOrphan = "abcdefghjk", "abcdefghjm", "abcdefghjn"
	for _, id := range []string{kept, youngOrphan, oldOrphan} {
		stage(t, f, id, "a", "x")
	}
	backdate(t, shareDir(f, oldOrphan), 2*AbandonedUploadWindow())
	stray := filepath.Join(f.DataDir(), sharesDirName, "not-a-share-id")
	if err := os.MkdirAll(stray, 0o755); err != nil {
		t.Fatal(err)
	}
	backdate(t, stray, 48*time.Hour)
	var asked []string
	hasRow := func(id string) bool { asked = append(asked, id); return id == kept }
	removed, err := f.Orphans(hasRow)
	if err != nil || removed != 1 {
		t.Fatalf("Orphans: %d, %v", removed, err)
	}
	if exists(shareDir(f, oldOrphan)) {
		t.Fatal("old orphan kept")
	}
	if !exists(shareDir(f, youngOrphan)) {
		t.Fatal("a young orphan may still be a delete in progress; it waits for the window")
	}
	if !exists(shareDir(f, kept)) || !exists(stray) {
		t.Fatal("a share with a row, and a stray name, must be left alone")
	}
	if len(asked) != 3 || strings.Contains(strings.Join(asked, ","), "not-a-share-id") {
		t.Fatalf("hasRow asked for %v", asked)
	}
}

func TestOrphansCleansStalePartsAndOrphanedSidecars(t *testing.T) {
	f := openTest(t)
	const id = "abcdefghjk"
	if _, err := f.Append(id, "stale", strings.NewReader("ab"), 0, 4, "s"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Append(id, "fresh", strings.NewReader("ab"), 0, 4, "s"); err != nil {
		t.Fatal(err)
	}
	dir := shareDir(f, id)
	backdate(t, filepath.Join(dir, partRel("stale")), 2*AbandonedUploadWindow())
	orphanHash := filepath.Join(dir, partRel("gone")+partHashExt)
	orphanSession := filepath.Join(dir, partRel("gone")+partSessionExt)
	for _, p := range []string{orphanHash, orphanSession} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.Orphans(func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if size, _ := f.PartSize(id, "stale"); size != 0 || f.PartSession(id, "stale") != "" {
		t.Fatal("a stale part and its sidecars must go")
	}
	if size, _ := f.PartSize(id, "fresh"); size != 2 || f.PartSession(id, "fresh") != "s" {
		t.Fatal("a fresh part is resume state and survives")
	}
	if exists(orphanHash) || exists(orphanSession) {
		t.Fatal("sidecars with no part must go")
	}
}

func TestOrphansReportsAnUnreadableSharesTree(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	f := openTest(t)
	shares := filepath.Join(f.DataDir(), sharesDirName)
	if err := os.Chmod(shares, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(shares, 0o755) })
	if _, err := f.Orphans(func(string) bool { return true }); err == nil {
		t.Fatal("a sealed shares/ must surface as an error, not as zero orphans")
	}
}
