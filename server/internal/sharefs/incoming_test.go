package sharefs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIncomingStagesByHashVerifiesAndResumes(t *testing.T) {
	f := openTest(t)
	body := "the quick brown fox"
	h := sha256Hex(body)
	done, err := f.StageIncoming(KindRestore, "alice", h, strings.NewReader(body[:9]), 0, int64(len(body)))
	if err != nil || done {
		t.Fatalf("first chunk: %v, %v", done, err)
	}
	if off := f.IncomingOffset(KindRestore, "alice", h); off != 9 {
		t.Fatalf("offset = %d", off)
	}
	if _, err := f.StageIncoming(KindRestore, "alice", h, strings.NewReader("x"), 3, int64(len(body))); !errors.Is(err, ErrIncomingOffset) {
		t.Fatalf("wrong offset: %v", err)
	}
	done, err = f.StageIncoming(KindRestore, "alice", h, strings.NewReader(body[9:]), 9, int64(len(body)))
	if err != nil || !done {
		t.Fatalf("last chunk: %v, %v", done, err)
	}
	if !f.HasIncoming(KindRestore, "alice", h) || f.IncomingOffset(KindRestore, "alice", h) != 0 {
		t.Fatal("complete content must read as present with no partial")
	}
	if f.HasIncoming(KindRestore, "bob", h) || f.HasIncoming(KindMigrate, "", h) {
		t.Fatal("staging is per kind and owner")
	}
	if bytes := f.IncomingBytes(KindRestore, "alice"); bytes != int64(len(body)) {
		t.Fatalf("IncomingBytes = %d", bytes)
	}
	if done, err := f.StageIncoming(KindRestore, "alice", h, strings.NewReader("ignored"), 0, 7); err != nil || !done {
		t.Fatalf("re-sending complete content is a no-op: %v, %v", done, err)
	}
	bad := sha256Hex("something else")
	if _, err := f.StageIncoming(KindRestore, "alice", bad, strings.NewReader("wrong"), 0, 5); !errors.Is(err, ErrIncomingCorrupt) {
		t.Fatalf("mismatch: %v", err)
	}
	if f.IncomingOffset(KindRestore, "alice", bad) != 0 {
		t.Fatal("corrupt content is discarded so a retry starts clean")
	}
	for _, tc := range []struct{ kind, owner, hash string }{
		{"blobs", "alice", h}, {KindRestore, "../x", h}, {KindRestore, "", h}, {KindRestore, "alice", "nothex"},
	} {
		if _, err := f.StageIncoming(tc.kind, tc.owner, tc.hash, strings.NewReader("x"), 0, 1); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	if done, err := f.StageIncoming(KindMigrate, "", h, strings.NewReader(body), 0, int64(len(body))); err != nil || !done {
		t.Fatalf("migration staging has no owner: %v, %v", done, err)
	}
	if !exists(filepath.Join(f.DataDir(), KindMigrate, h[:2], h)) {
		t.Fatal("migration layout")
	}
	if !exists(filepath.Join(f.DataDir(), KindRestore, "alice", h[:2], h)) {
		t.Fatal("restore layout")
	}
}

func TestAdoptCopiesIntoTheShareAndKeepsTheStagedCopy(t *testing.T) {
	f := openTest(t)
	body := "payload"
	h := sha256Hex(body)
	if _, err := f.StageIncoming(KindRestore, "alice", h, strings.NewReader(body), 0, int64(len(body))); err != nil {
		t.Fatal(err)
	}
	n, err := f.Adopt(KindRestore, "alice", h, testID, "dir/a.bin")
	if err != nil || n != int64(len(body)) {
		t.Fatalf("Adopt: %d, %v", n, err)
	}
	if _, err := f.Adopt(KindRestore, "alice", h, testID, "dir/b.bin"); err != nil {
		t.Fatalf("a second path naming the same hash: %v", err)
	}
	for _, rel := range []string{"dir/a.bin", "dir/b.bin"} {
		fh, fi, err := f.Open(testID, rel)
		if err != nil || fi.Size() != int64(len(body)) {
			t.Fatalf("%s: %v", rel, err)
		}
		fh.Close()
	}
	if !f.HasIncoming(KindRestore, "alice", h) {
		t.Fatal("the staged copy stays for the sweep")
	}
	// The copy staged in parts/ and was renamed out of it, exactly as a
	// commit does.
	if entries, _ := os.ReadDir(filepath.Join(shareDir(f, testID), partsDirName)); len(entries) != 0 {
		t.Fatalf("staging left behind: %v", entries)
	}
	if size, _ := f.PartSize(testID, "dir/a.bin"); size != 0 {
		t.Fatal("the adopted path still reads as staging")
	}
	if _, err := f.Adopt(KindRestore, "alice", sha256Hex("absent"), testID, "c"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("absent hash: %v", err)
	}
	if _, err := f.Adopt(KindRestore, "alice", h, testID, "../x"); !errors.Is(err, ErrBadPath) {
		t.Fatalf("bad rel: %v", err)
	}
	f.SetReadOnly(true)
	if _, err := f.Adopt(KindRestore, "alice", h, testID, "d"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("read-only: %v", err)
	}
}

func TestSweepIncomingAsksMemoryFirstAndCollapsesEmptiedDirectories(t *testing.T) {
	f := openTest(t)
	if n := f.SweepIncoming(time.Hour); n != 0 {
		t.Fatalf("nothing staged, swept %d", n)
	}
	body := "old"
	h := sha256Hex(body)
	if _, err := f.StageIncoming(KindRestore, "alice", h, strings.NewReader(body), 0, 3); err != nil {
		t.Fatal(err)
	}
	if _, err := f.StageIncoming(KindMigrate, "", h, strings.NewReader("ol"), 0, 3); err != nil {
		t.Fatal(err)
	}
	fresh := sha256Hex("fresh")
	if _, err := f.StageIncoming(KindRestore, "alice", fresh, strings.NewReader("fresh"), 0, 5); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	for _, p := range []string{
		filepath.Join(f.DataDir(), KindRestore, "alice", h[:2], h),
		filepath.Join(f.DataDir(), KindMigrate, h[:2], h+".part"),
	} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.SweepIncoming(24 * time.Hour); n != 2 {
		t.Fatalf("swept %d, want the two old files", n)
	}
	if f.HasIncoming(KindRestore, "alice", h) || f.IncomingOffset(KindMigrate, "", h) != 0 {
		t.Fatal("old staging survived")
	}
	if !f.HasIncoming(KindRestore, "alice", fresh) {
		t.Fatal("fresh staging swept")
	}
	if exists(filepath.Join(f.DataDir(), KindMigrate)) {
		t.Fatal("an emptied kind directory must collapse")
	}
	if n := f.SweepIncoming(24 * time.Hour); n != 0 {
		t.Fatalf("second sweep: %d", n)
	}
	g, err := Open(f.DataDir())
	if err != nil {
		t.Fatal(err)
	}
	if !g.incomingDirty.Load() {
		t.Fatal("staging on disk must re-arm the sweep after a restart")
	}
}

func TestConcurrentStagesOfOneHashCannotCorruptVerifiedContent(t *testing.T) {
	f := openTest(t)
	body := "abc"
	h := sha256Hex(body)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range 2 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = f.StageIncoming(KindRestore, "alice", h, strings.NewReader(body), 0, 3)
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil && !errors.Is(err, ErrIncomingOffset) {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if !f.HasIncoming(KindRestore, "alice", h) {
		t.Fatal("content must end up staged and verified")
	}
	done, err := f.incomingPath(KindRestore, "alice", h)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(done)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != body {
		t.Fatalf("content = %q, want %q", data, body)
	}
}
