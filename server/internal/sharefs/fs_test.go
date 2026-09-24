package sharefs

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestOpenCreatesTheSharesTreeAndASecretOnce(t *testing.T) {
	dir := t.TempDir()
	f, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(dir, sharesDirName)) {
		t.Fatal("shares/ not created")
	}
	secret := f.Secret()
	if len(secret) != 32 {
		t.Fatalf("secret length %d", len(secret))
	}
	g, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(g.Secret()) != string(secret) {
		t.Fatal("reopening minted a new secret")
	}
	if f.ServerID() != g.ServerID() || len(f.ServerID()) != 16 {
		t.Fatalf("ServerID %q vs %q", f.ServerID(), g.ServerID())
	}
	if f.DataDir() != dir {
		t.Fatalf("DataDir = %q", f.DataDir())
	}
}

func TestPathsAreValidatedBeforeTheyAreComposed(t *testing.T) {
	f := openTest(t)
	if _, err := f.ShareDir("../x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bad id: %v", err)
	}
	if _, err := f.ShareDir("abcdefghj0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("zero is not base58: %v", err)
	}
	d, err := f.ShareDir(testID)
	if err != nil || d != shareDir(f, testID) {
		t.Fatalf("ShareDir = %q, %v", d, err)
	}
	if _, err := f.FilePath(testID, "../a"); !errors.Is(err, ErrBadPath) {
		t.Fatalf("bad rel: %v", err)
	}
	if _, err := f.FilePath("bad", "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bad id with good rel: %v", err)
	}
	p, err := f.FilePath(testID, "dir/a.txt")
	if err != nil || p != filepath.Join(d, filesDirName, "dir", "a.txt") {
		t.Fatalf("FilePath = %q, %v", p, err)
	}
	if fileRel("dir/a.txt") != filepath.Join(filesDirName, "dir", "a.txt") {
		t.Fatalf("fileRel = %q", fileRel("dir/a.txt"))
	}
	if pr := partRel("dir/a.txt"); filepath.Dir(pr) != partsDirName || len(filepath.Base(pr)) != 64+len(".part") {
		t.Fatalf("partRel = %q", pr)
	}
	if partRel("a") == partRel("a/b") {
		t.Fatal("distinct relpaths must stage under distinct names")
	}
}

func TestRootsRefuseAMissingShareAndEnsureRootCreatesIt(t *testing.T) {
	f := openTest(t)
	if _, err := f.root(testID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("root of a missing share: %v", err)
	}
	r, err := f.ensureRoot(testID)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	if !exists(shareDir(f, testID)) {
		t.Fatal("ensureRoot did not create the directory")
	}
	r, err = f.root(testID)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	if _, err := f.ensureRoot("bad"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ensureRoot bad id: %v", err)
	}
}

func TestModeFlagsAndTheAbandonedWindow(t *testing.T) {
	f := openTest(t)
	if f.ReadOnly() || f.Importing() {
		t.Fatal("flags must start clear")
	}
	f.SetReadOnly(true)
	f.SetImporting(true)
	if !f.ReadOnly() || !f.Importing() {
		t.Fatal("flags did not set")
	}
	t.Setenv("HYPERDROP_ABANDONED_UPLOAD_TTL", "45m")
	if AbandonedUploadWindow().Minutes() != 45 {
		t.Fatalf("window = %v", AbandonedUploadWindow())
	}
	t.Setenv("HYPERDROP_ABANDONED_UPLOAD_TTL", "nonsense")
	if AbandonedUploadWindow() != defaultAbandonedUpload {
		t.Fatalf("a bad override must be ignored: %v", AbandonedUploadWindow())
	}
	t.Setenv("HYPERDROP_ABANDONED_UPLOAD_TTL", "-1h")
	if AbandonedUploadWindow() != defaultAbandonedUpload {
		t.Fatalf("a non-positive override must be ignored: %v", AbandonedUploadWindow())
	}
}

func TestLocksAreRefcountedAndReleased(t *testing.T) {
	f := openTest(t)
	unlock := f.lockPath(testID, "a")
	if len(f.pathLocks) != 1 {
		t.Fatalf("pathLocks = %d", len(f.pathLocks))
	}
	unlock()
	if len(f.pathLocks) != 0 {
		t.Fatal("path lock entry leaked")
	}
	release := f.rlockShare(testID)
	release2 := f.rlockShare(testID) // readers share
	release()
	release2()
	done := make(chan struct{})
	w := f.lockShare(testID)
	go func() { r := f.rlockShare(testID); r(); close(done) }()
	select {
	case <-done:
		t.Fatal("a reader got in while the writer held the share")
	default:
	}
	w()
	<-done
	if len(f.shareLocks) != 0 {
		t.Fatal("share lock entry leaked")
	}
}
