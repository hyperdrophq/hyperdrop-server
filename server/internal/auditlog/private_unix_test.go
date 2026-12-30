//go:build linux || darwin

package auditlog

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestTheFileIsPrivate(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)

	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, FileName)
	appendAll(t, s, []Entry{{ActorKind: KindUser, Actor: "alice", Action: ActSignIn}})
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if _, err := os.Stat(p); err == nil {
			if m := modeOf(t, p); m != 0o600 {
				t.Errorf("%s has mode %o", filepath.Base(p), m)
			}
		}
	}
	s.Close()

	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := s.Query(Filter{}); err != nil || len(got) != 1 || got[0].Actor != "alice" {
		t.Fatalf("reopening lost the entries: %v %v", got, err)
	}
	s.Close()

	empty := t.TempDir()
	if _, err := OpenExisting(empty); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("OpenExisting on an empty directory answered %v", err)
	}
	if left, _ := os.ReadDir(empty); len(left) != 0 {
		t.Fatalf("OpenExisting left %d files in an empty directory", len(left))
	}

	// The file has been closed, so its -wal and -shm are gone; the operator's
	// open makes them again and they take the file's mode.
	_ = os.Remove(path + "-wal")
	_ = os.Remove(path + "-shm")
	e, err := OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := e.Query(Filter{}); err != nil || len(got) != 1 || got[0].Actor != "alice" {
		t.Fatalf("OpenExisting did not read the entries: %v %v", got, err)
	}
	appendAll(t, e, []Entry{{ActorKind: KindOperator, Via: ViaCLI, Action: ActPasswordReset, Target: "alice"}})
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if _, err := os.Stat(p); err == nil {
			if m := modeOf(t, p); m != 0o600 {
				t.Errorf("after OpenExisting %s has mode %o", filepath.Base(p), m)
			}
		}
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenExistingSidecarsTakeTheFilesMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	// Sidecars left at another mode are brought to the file's.
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.WriteFile(path+suffix, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path+suffix, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := matchOwner(path, 1000, func(*os.File, int, int) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if m := modeOf(t, path+suffix); m != 0o600 {
			t.Errorf("%s kept mode %o", suffix, m)
		}
	}
}

func TestOpenExistingGivesSidecarsTheFilesOwner(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	appendAll(t, s, []Entry{{ActorKind: KindSystem, Action: ActAuditOn}})
	s.Close()
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.WriteFile(path+suffix, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid := int(fi.Sys().(*syscall.Stat_t).Uid), int(fi.Sys().(*syscall.Stat_t).Gid)

	type call struct {
		path     string
		uid, gid int
	}
	var calls []call
	record := func(f *os.File, u, g int) error { calls = append(calls, call{f.Name(), u, g}); return nil }

	// Not root: nothing is chowned, since a process that is not root can
	// create files only as itself.
	if err := matchOwner(path, uid+1, record); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("a process that is not root chowned %v", calls)
	}
	// Root, and the sidecars already the file's owner: nothing to do.
	if err := matchOwner(path, 0, record); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("sidecars already the file's owner were chowned: %v", calls)
	}
	// Root, with the file owned by another account (as the service account
	// owns it and root runs the command): each sidecar is given the file's
	// owner and group.
	if err := matchOwnerOf(path, 0, uid+7, gid+7, 0o600, record); err != nil {
		t.Fatal(err)
	}
	want := []call{{path + "-wal", uid + 7, gid + 7}, {path + "-shm", uid + 7, gid + 7}}
	if !slices.Equal(calls, want) {
		t.Fatalf("chowned %v, want %v", calls, want)
	}
	// A missing sidecar is skipped.
	calls = nil
	_ = os.Remove(path + "-shm")
	if err := matchOwnerOf(path, 0, uid+7, gid+7, 0o600, record); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(calls, want[:1]) {
		t.Fatalf("chowned %v", calls)
	}
	// A link in a sidecar's place is not followed: neither its target's
	// owner nor its mode changes.
	calls = nil
	_ = os.Remove(path + "-wal")
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path+"-wal"); err != nil {
		t.Fatal(err)
	}
	if err := matchOwnerOf(path, 0, uid+7, gid+7, 0o600, record); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("a linked sidecar was chowned: %v", calls)
	}
	if m := modeOf(t, target); m != 0o644 {
		t.Fatalf("a linked sidecar's target took mode %o", m)
	}
}

// TestAsRootOpenExistingLeavesTheServiceAccountsOwner runs only as root: the
// file belongs to another account, as the service account's does when root
// runs an operator command, and every sidecar the open leaves takes that
// owner.
func TestAsRootOpenExistingLeavesTheServiceAccountsOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("runs as root only")
	}
	const uid, gid = 12345, 12346
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	appendAll(t, s, []Entry{{ActorKind: KindSystem, Action: ActAuditOn}})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(path + "-wal")
	_ = os.Remove(path + "-shm")
	if err := os.Chown(path, uid, gid); err != nil {
		t.Fatal(err)
	}
	e, err := OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	appendAll(t, e, []Entry{{ActorKind: KindOperator, Via: ViaCLI, Action: ActPasswordReset}})
	check := func(when string) {
		for _, side := range []string{path + "-wal", path + "-shm"} {
			fi, err := os.Lstat(side)
			if errors.Is(err, fs.ErrNotExist) && when == "closed" {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			st := fi.Sys().(*syscall.Stat_t)
			if st.Uid != uid || st.Gid != gid || fi.Mode().Perm() != 0o600 {
				t.Errorf("%s %s: owner %d:%d mode %o", when, filepath.Base(side), st.Uid, st.Gid, fi.Mode().Perm())
			}
		}
	}
	check("open")
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	check("closed")
}
