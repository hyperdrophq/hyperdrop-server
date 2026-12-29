package update

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// Review Focus 4: a crash between the two renames of a swap that moves the
// old copy aside leaves it beside a missing target; the next start puts it
// back.
func TestRecoverAside(t *testing.T) {
	bundle := func(t *testing.T, path, content string) {
		writeFile(t, filepath.Join(path, "Contents", "MacOS", "hyperdrop-server-management"), content, 0o755)
	}
	t.Run("a bundle missing beside its .old is restored", func(t *testing.T) {
		b := filepath.Join(t.TempDir(), "S.app")
		bundle(t, b+".old", "old")
		recoverAside(b)
		if got, _ := os.ReadFile(filepath.Join(b, "Contents", "MacOS", "hyperdrop-server-management")); string(got) != "old" || exists(b+".old") {
			t.Fatalf("%q %v", got, exists(b+".old"))
		}
	})
	t.Run("a .old beside a complete bundle is removed", func(t *testing.T) {
		b := filepath.Join(t.TempDir(), "S.app")
		bundle(t, b, "new")
		bundle(t, b+".old", "old")
		recoverAside(b)
		if exists(b+".old") || !exists(b) {
			t.Fatal("the .old copy was kept or the bundle lost")
		}
	})
	t.Run("a .old beside an incomplete bundle is kept", func(t *testing.T) {
		b := filepath.Join(t.TempDir(), "S.app")
		writeFile(t, filepath.Join(b, "Contents", "Info.plist"), "partial", 0o644)
		bundle(t, b+".old", "old")
		recoverAside(b)
		if !exists(b + ".old") {
			t.Fatal("the only complete copy was deleted")
		}
	})
	t.Run("a binary missing beside its .old is restored", func(t *testing.T) {
		b := filepath.Join(t.TempDir(), "s.exe")
		writeFile(t, b+".old", "old", 0o755)
		recoverAside(b)
		if got, _ := os.ReadFile(b); string(got) != "old" || exists(b+".old") {
			t.Fatalf("%q", got)
		}
	})
	t.Run("a .old beside a present binary is removed", func(t *testing.T) {
		b := filepath.Join(t.TempDir(), "s.exe")
		writeFile(t, b, "new", 0o755)
		writeFile(t, b+".old", "old", 0o755)
		recoverAside(b)
		if exists(b+".old") || !exists(b) {
			t.Fatal("the .old copy was kept or the binary lost")
		}
	})
	t.Run("nothing to recover", func(t *testing.T) {
		b := filepath.Join(t.TempDir(), "s")
		writeFile(t, b, "new", 0o755)
		recoverAside(b)
		if !exists(b) {
			t.Fatal("the binary was lost")
		}
	})
}

func TestRecoverRemovesOnlyStaleStaging(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, stagingPrefix+"123")
	staleFile := filepath.Join(dir, stagingPrefix+"456.download")
	fresh := filepath.Join(dir, stagingPrefix+"789")
	other := filepath.Join(dir, "unrelated")
	writeFile(t, filepath.Join(stale, "S.app", "x"), "x", 0o644)
	writeFile(t, staleFile, "x", 0o644)
	writeFile(t, filepath.Join(fresh, "x"), "x", 0o644)
	writeFile(t, other, "x", 0o644)
	old := time.Now().Add(-2 * staleStaging)
	for _, p := range []string{stale, staleFile, other} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	recoverStaging(dir)
	if exists(stale) || exists(staleFile) {
		t.Fatal("stale staging was kept")
	}
	if !exists(fresh) || !exists(other) {
		t.Fatal("a fresh staging directory or an unrelated file was removed")
	}
}

// Recover finds the target from the running executable on this platform,
// including a Mac bundle started from its .old copy.
func TestRecoverFromTheRunningExecutable(t *testing.T) {
	dir := t.TempDir()
	switch runtime.GOOS {
	case "darwin":
		b := filepath.Join(dir, "S.app")
		exe := filepath.Join(b+".old", "Contents", "MacOS", "hyperdrop-server-management")
		writeFile(t, exe, "old", 0o755)
		Recover(exe)
		if !exists(filepath.Join(b, "Contents", "MacOS", "hyperdrop-server-management")) || exists(b+".old") {
			t.Fatal("the bundle was not restored")
		}
		// A binary outside a bundle has nothing to recover.
		plain := filepath.Join(dir, "hyperdrop-server-management")
		writeFile(t, plain, "dev", 0o755)
		writeFile(t, plain+".old", "keep", 0o755)
		Recover(plain)
		if !exists(plain + ".old") {
			t.Fatal("a dev build's neighbour was removed")
		}
	case "windows":
		exe := filepath.Join(dir, "hyperdrop-server-management.exe")
		writeFile(t, exe, "new", 0o755)
		writeFile(t, exe+".old", "old", 0o755)
		Recover(exe)
		if exists(exe+".old") || !exists(exe) {
			t.Fatal("the .old copy was kept or the binary lost")
		}
	default:
		// The Linux swap is one rename and keeps no .old, so a file of
		// that name is the person's own and stays.
		exe := filepath.Join(dir, "hyperdrop-server-management")
		writeFile(t, exe, "new", 0o755)
		writeFile(t, exe+".old", "mine", 0o755)
		Recover(exe)
		if got, _ := os.ReadFile(exe + ".old"); string(got) != "mine" || !exists(exe) {
			t.Fatal("a .old beside the Linux binary was removed")
		}
		// Stale staging is still removed.
		stale := filepath.Join(dir, stagingPrefix+"1.download")
		writeFile(t, stale, "x", 0o644)
		old := time.Now().Add(-2 * staleStaging)
		if err := os.Chtimes(stale, old, old); err != nil {
			t.Fatal(err)
		}
		Recover(exe)
		if exists(stale) {
			t.Fatal("stale staging beside the Linux binary was kept")
		}
	}
}
