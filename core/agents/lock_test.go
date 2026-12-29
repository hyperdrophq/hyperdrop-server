package agents

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

// Connects planned from one read of the file and applied at once are
// serialized: each one that succeeds leaves its entry in the file, and the
// others refuse config-changed; no write is lost. The rename into place is
// slowed so that, without the lock, every writer would pass the snapshot
// check before any of them replaced the file.
func TestConcurrentAppliesNeverLoseAWrite(t *testing.T) {
	prevRename := renameFile
	renameFile = func(oldpath, newpath string) error {
		time.Sleep(30 * time.Millisecond)
		return os.Rename(oldpath, newpath)
	}
	defer func() { renameFile = prevRename }()

	e, _ := testEnv(t)
	mkdir(t, filepath.Join(e.Home, ".codex"))
	writeFile(t, codexPath(e), "model = \"o4\"\n")
	servers := make([]Server, 6)
	changes := make([]Change, len(servers))
	for i := range servers {
		servers[i] = Server{Name: fmt.Sprintf("hyperdrop-%d", i), Bin: fmt.Sprintf("/opt/hd%d/hyperdrop", i), Args: []string{"mcp"}}
		c, err := Plan(e, servers[i], "codex", "connect")
		if err != nil {
			t.Fatal(err)
		}
		changes[i] = c
	}
	errs := make([]error, len(servers))
	var wg sync.WaitGroup
	for i := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = Apply(context.Background(), e, servers[i], changes[i])
		}()
	}
	wg.Wait()

	got := readFile(t, codexPath(e))
	doc := mustDecodeTOML(t, got)
	applied := 0
	for i, err := range errs {
		switch {
		case err == nil:
			applied++
			if codexServer(doc, servers[i].Name) == nil {
				t.Fatalf("%s reported applied but its entry is gone:\n%s", servers[i].Name, got)
			}
		case codeOf(err) != "config-changed":
			t.Fatalf("%s: err = %v", servers[i].Name, err)
		}
	}
	if applied != 1 {
		t.Fatalf("applied %d of one read, want 1:\n%s", applied, got)
	}
	if left, _ := filepath.Glob(codexPath(e) + ".hyperdrop-tmp*"); len(left) != 0 {
		t.Fatalf("temp files left %v", left)
	}
}

// Writers that each plan and apply in turn all land: the lock makes the
// second wait for the first rather than lose either write.
func TestConcurrentConnectsAllLandWhenEachPlansAfresh(t *testing.T) {
	e, _ := testEnv(t)
	mkdir(t, filepath.Join(e.Home, ".codex"))
	writeFile(t, codexPath(e), "model = \"o4\"\n")
	servers := make([]Server, 6)
	var wg sync.WaitGroup
	errs := make([]error, len(servers))
	for i := range servers {
		servers[i] = Server{Name: fmt.Sprintf("hyperdrop-%d", i), Bin: "/opt/hyperdrop", Args: []string{"mcp"}}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for try := 0; try < 50; try++ {
				c, err := Plan(e, servers[i], "codex", "connect")
				if err == nil {
					err = Apply(context.Background(), e, servers[i], c)
				}
				if errs[i] = err; codeOf(err) != "config-changed" {
					return
				}
			}
		}()
	}
	wg.Wait()
	doc := mustDecodeTOML(t, readFile(t, codexPath(e)))
	for i, err := range errs {
		if err != nil {
			t.Fatalf("%s: %v", servers[i].Name, err)
		}
		if codexServer(doc, servers[i].Name) == nil {
			t.Fatalf("%s lost", servers[i].Name)
		}
	}
}

// writeChecked waits for the config's lock: while another writer holds it,
// nothing is read or written.
func TestWriteCheckedWaitsForTheLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	_, snap, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := lockConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := writeChecked(snap, []byte("{}\n"), time.Now())
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("wrote while the lock was held: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file written while locked: %v", err)
	}
	unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Two spellings of one file, through a symlinked directory, take one lock.
func TestLockIsKeyedByTheResolvedPath(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	mkdir(t, real)
	if err := os.Symlink(real, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	a, b := lockName(filepath.Join(real, "config.toml")), lockName(filepath.Join(dir, "link", "config.toml"))
	if a != b {
		t.Fatalf("lock names %q %q", a, b)
	}
}

// withCacheDir points the lock's cache directory lookup at dir, or at an
// error when dir is empty, for the rest of the test.
func withCacheDir(t *testing.T, dir string) {
	t.Helper()
	prev := userCacheDir
	userCacheDir = func() (string, error) {
		if dir == "" {
			return "", errors.New("no cache directory")
		}
		return dir, nil
	}
	t.Cleanup(func() { userCacheDir = prev })
}

// The lock file lives in the user's own cache directory, in a directory
// only that user can enter, never in a temp directory other accounts share.
func TestTheLockFileLivesInTheUsersCacheDirectory(t *testing.T) {
	cache := t.TempDir()
	withCacheDir(t, cache)
	path := filepath.Join(t.TempDir(), "config.json")
	unlock, err := lockConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	dir := filepath.Join(cache, "hyperdrop", "agents-locks")
	name := lockName(path)
	if filepath.Dir(name) != dir {
		t.Fatalf("lock file %q, want it in %q", name, dir)
	}
	if _, err := os.Stat(name); err != nil {
		t.Fatalf("the lock file was not created: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("lock directory mode %v, want 0700", fi.Mode().Perm())
		}
	}
}

// Without a cache directory (no home to put one in) the lock falls back to
// the temp directory, so a connect still serializes its writes.
func TestTheLockFallsBackToTheTempDirectoryWithoutACacheDirectory(t *testing.T) {
	withCacheDir(t, "")
	path := filepath.Join(t.TempDir(), "config.json")
	if name := lockName(path); filepath.Dir(name) != filepath.Clean(os.TempDir()) {
		t.Fatalf("lock file %q, want it in %q", name, os.TempDir())
	}
	unlock, err := lockConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}
