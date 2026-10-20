package sharefs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWriteStagesAWholeBodyAndReplacesAnEarlierPart(t *testing.T) {
	f := openTest(t)
	n, err := f.Write(testID, "a.txt", strings.NewReader("hello"))
	if err != nil || n != 5 {
		t.Fatalf("Write: %d, %v", n, err)
	}
	if size, _ := f.PartSize(testID, "a.txt"); size != 5 {
		t.Fatalf("PartSize = %d", size)
	}
	if n, _ := f.Write(testID, "a.txt", strings.NewReader("hi")); n != 2 {
		t.Fatalf("second Write: %d", n)
	}
	if size, _ := f.PartSize(testID, "a.txt"); size != 2 {
		t.Fatalf("PartSize after replace = %d", size)
	}
	if _, err := f.Write(testID, "../x", strings.NewReader("x")); !errors.Is(err, ErrBadPath) {
		t.Fatalf("bad rel: %v", err)
	}
	if _, err := f.Write("bad", "a", strings.NewReader("x")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bad id: %v", err)
	}
	if exists(filepath.Join(shareDir(f, testID), filesDirName)) {
		t.Fatal("staging must not create files/")
	}
	f.SetReadOnly(true)
	if _, err := f.Write(testID, "b", strings.NewReader("x")); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("read-only: %v", err)
	}
}

func TestAppendResumesAtTheStagedSizeAndRefusesOtherOffsets(t *testing.T) {
	f := openTest(t)
	n, err := f.Append(testID, "big", strings.NewReader("abc"), 0, 6, "s1")
	if err != nil || n != 3 {
		t.Fatalf("first chunk: %d, %v", n, err)
	}
	_, err = f.Append(testID, "big", strings.NewReader("zz"), 1, 6, "s1")
	var oe *OffsetError
	if !errors.As(err, &oe) || oe.Offset != 3 {
		t.Fatalf("wrong offset: %v", err)
	}
	if f.PartSession(testID, "big") != "s1" {
		t.Fatalf("session = %q", f.PartSession(testID, "big"))
	}
	n, err = f.Append(testID, "big", strings.NewReader("def"), 3, 6, "s1")
	if err != nil || n != 6 {
		t.Fatalf("second chunk: %d, %v", n, err)
	}
	if size, sha := stagedHash(t, f, testID, "big"); size != 6 || sha != sha256Hex("abcdef") {
		t.Fatalf("staged part: size %d, sha %s", size, sha)
	}
	if _, err := f.Append(testID, "x", strings.NewReader("a"), 0, 0, "s"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("total must be positive: %v", err)
	}
	if _, err := f.Append(testID, "x", strings.NewReader("a"), 2, 1, "s"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("offset past total: %v", err)
	}
}

func TestAForeignSessionCannotSpliceIntoAnothersPartial(t *testing.T) {
	f := openTest(t)
	if _, err := f.Append(testID, "p", strings.NewReader("abc"), 0, 6, "owner"); err != nil {
		t.Fatal(err)
	}
	_, err := f.Append(testID, "p", strings.NewReader("def"), 3, 6, "intruder")
	var oe *OffsetError
	if !errors.As(err, &oe) || oe.Offset != 0 {
		t.Fatalf("a foreign resume is told 0: %v", err)
	}
	if size, _ := f.PartSize(testID, "p"); size != 3 {
		t.Fatal("the refused resume must not touch the partial")
	}
	if n, err := f.Append(testID, "p", strings.NewReader("xy"), 0, 2, "intruder"); err != nil || n != 2 {
		t.Fatalf("a foreign fresh start takes the path over: %d, %v", n, err)
	}
	if f.PartSession(testID, "p") != "intruder" {
		t.Fatal("the new owner is stamped")
	}
}

func TestAnOversizedBodyDiscardsThePartAndAFailedCopyKeepsIt(t *testing.T) {
	f := openTest(t)
	if _, err := f.Append(testID, "o", strings.NewReader("abcdefg"), 0, 3, "s"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("oversize: %v", err)
	}
	if size, _ := f.PartSize(testID, "o"); size != 0 {
		t.Fatal("an oversized body must be discarded")
	}
	failing := io.MultiReader(strings.NewReader("ab"), &failReader{})
	if _, err := f.Append(testID, "k", failing, 0, 10, "s"); err == nil {
		t.Fatal("copy error must surface")
	}
	if size, _ := f.PartSize(testID, "k"); size != 2 {
		t.Fatalf("a failed copy keeps what landed: %d", size)
	}
	if exists(filepath.Join(shareDir(f, testID), partRel("k")+partHashExt)) {
		t.Fatal("a failed copy must discard the digest sidecar")
	}
	if _, err := f.Append(testID, "k", strings.NewReader("cdefghij"), 2, 10, "s"); err != nil {
		t.Fatal(err)
	}
	if size, sha := stagedHash(t, f, testID, "k"); size != 10 || sha != sha256Hex("abcdefghij") {
		t.Fatalf("staged part after resume: size %d, sha %s", size, sha)
	}
}

func TestDigestSidecarSurvivesAcrossChunksAndIsIgnoredWhenStale(t *testing.T) {
	f := openTest(t)
	if _, err := f.Append(testID, "d", strings.NewReader("abc"), 0, 6, "s"); err != nil {
		t.Fatal(err)
	}
	side := filepath.Join(shareDir(f, testID), partRel("d")+partHashExt)
	if !exists(side) {
		t.Fatal("digest sidecar not saved after a clean partial")
	}
	if err := os.WriteFile(side, []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Append(testID, "d", strings.NewReader("def"), 3, 6, "s"); err != nil {
		t.Fatal(err)
	}
	if size, sha := stagedHash(t, f, testID, "d"); size != 6 || sha != sha256Hex("abcdef") {
		t.Fatalf("a corrupt sidecar falls back to hashing the part: size %d, sha %s", size, sha)
	}
}

func TestDiscardAgeAndRecentParts(t *testing.T) {
	f := openTest(t)
	if f.HasRecentPart(testID, time.Hour) {
		t.Fatal("no parts yet")
	}
	if _, err := f.Append(testID, "r", strings.NewReader("ab"), 0, 4, "s"); err != nil {
		t.Fatal(err)
	}
	age, ok := f.PartAge(testID, "r")
	if !ok || age > time.Minute {
		t.Fatalf("PartAge = %v, %v", age, ok)
	}
	if !f.HasRecentPart(testID, time.Hour) {
		t.Fatal("a fresh part is recent")
	}
	part := filepath.Join(shareDir(f, testID), partRel("r"))
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(part, old, old); err != nil {
		t.Fatal(err)
	}
	if f.HasRecentPart(testID, time.Hour) {
		t.Fatal("an old part is not recent")
	}
	f.Discard(testID, "r")
	if size, _ := f.PartSize(testID, "r"); size != 0 || f.PartSession(testID, "r") != "" {
		t.Fatal("Discard left staging behind")
	}
	if _, ok := f.PartAge(testID, "r"); ok {
		t.Fatal("PartAge after Discard")
	}
	f.Discard(testID, "never") // absent is fine
	f.Discard("bad", "x")      // invalid is fine
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// stagedHash reads rel's staged part off the disk and hashes it, so a
// test can check what a later commit would record.
func stagedHash(t *testing.T, f *FS, id, rel string) (size int64, sha string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(shareDir(f, id), partRel(rel)))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return int64(len(data)), hex.EncodeToString(sum[:])
}

// blockingReader yields one chunk and then blocks until it is released, so
// a test can hold a copy open while another goroutine deletes the share.
type blockingReader struct {
	chunk   []byte
	started chan struct{}
	release chan struct{}
	done    bool
}

func (b *blockingReader) Read(p []byte) (int, error) {
	if b.done {
		return 0, io.EOF
	}
	n := copy(p, b.chunk)
	close(b.started)
	<-b.release
	b.done = true
	return n, nil
}

// The share lock, held shared, covers the steps that can recreate the directory
// tree, not the copy, so a delete never waits behind a body that may stream
// for hours.
func TestRemoveShareDoesNotWaitBehindACopy(t *testing.T) {
	f := openTest(t)
	r := &blockingReader{chunk: []byte("head"), started: make(chan struct{}), release: make(chan struct{})}
	wrote := make(chan error, 1)
	go func() { _, err := f.Write(testID, "a", r); wrote <- err }()
	<-r.started
	removed := make(chan error, 1)
	go func() { removed <- f.RemoveShare(testID) }()
	select {
	case err := <-removed:
		if err != nil {
			t.Fatalf("RemoveShare: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("RemoveShare waited for the copy to finish")
	}
	close(r.release)
	if err := <-wrote; err != nil {
		t.Logf("the copy into the deleted share answered %v", err)
	}
	if _, err := f.Commit(testID, "a", -1, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("commit after the delete: %v", err)
	}
	if exists(shareDir(f, testID)) {
		t.Fatal("the copy recreated the share directory")
	}
}

// A full disk is ErrDiskFull wherever a write meets it, never a raw error
// the API would answer with a 500.
func TestMapDiskErrNamesAFullDisk(t *testing.T) {
	f := openTest(t)
	if err := f.mapDiskErr(&os.PathError{Op: "mkdirat", Path: "files/d", Err: syscall.ENOSPC}); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("mapDiskErr(ENOSPC) = %v", err)
	}
	if err := f.mapDiskErr(nil); err != nil {
		t.Fatalf("mapDiskErr(nil) = %v", err)
	}
	if err := f.mapDiskErr(syscall.EIO); !errors.Is(err, syscall.EIO) {
		t.Fatalf("mapDiskErr(EIO) = %v", err)
	}
}
