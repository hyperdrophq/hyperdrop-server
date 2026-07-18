package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestAddFileHappyPath(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "docs"})

	entry, err := s.AddFile(sh.ID, "hello.txt", strings.NewReader("hello"), -1)
	if err != nil {
		t.Fatalf("AddFile: %v", err)
	}
	if entry.Size != 5 || entry.Path != "hello.txt" || entry.Slug == "" {
		t.Errorf("entry = %+v, want size 5, path hello.txt, a slug", entry)
	}
	data, err := os.ReadFile(filepath.Join(s.shareDir(sh.ID), "files", "hello.txt"))
	if err != nil || string(data) != "hello" {
		t.Errorf("on-disk = %q err %v, want hello", data, err)
	}
	got, _ := s.Get(sh.ID)
	if len(got.Files) != 1 || got.Files[0].Path != "hello.txt" || got.Files[0].Size != 5 {
		t.Errorf("meta files = %+v, want [{hello.txt 5}]", got.Files)
	}
}

func TestAddFileNestedPathCreatesDirs(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "tree"})
	if _, err := s.AddFile(sh.ID, "a/b/c.txt", strings.NewReader("x"), -1); err != nil {
		t.Fatalf("AddFile nested: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.shareDir(sh.ID), "files", "a", "b", "c.txt")); err != nil {
		t.Errorf("nested file missing: %v", err)
	}
}

func TestAddFileRejectsBadPaths(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "bad"})
	for _, p := range []string{"../x", "/abs", ".", "", "a/../../x", "a\x00b"} {
		if _, err := s.AddFile(sh.ID, p, strings.NewReader("x"), -1); !errors.Is(err, ErrBadPath) {
			t.Errorf("AddFile(%q) err = %v, want ErrBadPath", p, err)
		}
	}
}

func TestAddFileUnknownShare(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.AddFile("zzzzzzzzzz", "a.txt", strings.NewReader("x"), -1); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
}

func TestAddFileOverwriteKeepsSingleMetaEntry(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "ow"})
	s.AddFile(sh.ID, "f.bin", strings.NewReader("first"), -1)
	if _, err := s.AddFile(sh.ID, "f.bin", strings.NewReader("second!"), -1); err != nil {
		t.Fatalf("re-AddFile: %v", err)
	}
	got, _ := s.Get(sh.ID)
	if len(got.Files) != 1 || got.Files[0].Size != 7 {
		t.Errorf("meta files = %+v, want single entry size 7", got.Files)
	}
}

func TestAddFileLeavesNoPartOnSuccess(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "clean"})
	s.AddFile(sh.ID, "ok.txt", strings.NewReader("ok"), -1)
	matches, _ := filepath.Glob(filepath.Join(s.shareDir(sh.ID), "files", "*.part"))
	if len(matches) != 0 {
		t.Errorf("stray .part files: %v", matches)
	}
}

type failingReader struct{ n int }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, errors.New("simulated network drop")
	}
	f.n--
	p[0] = 'x'
	return 1, nil
}

func TestAddFileFailedReaderLeavesNothing(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "fail"})
	_, err := s.AddFile(sh.ID, "dead.bin", &failingReader{n: 3}, -1)
	if err == nil {
		t.Fatal("AddFile with failing reader should error")
	}
	if _, statErr := os.Stat(filepath.Join(s.shareDir(sh.ID), "files", "dead.bin")); !os.IsNotExist(statErr) {
		t.Errorf("final file exists after failed upload")
	}
	got, _ := s.Get(sh.ID)
	if len(got.Files) != 0 {
		t.Errorf("meta gained entry from failed upload: %+v", got.Files)
	}
}

func TestConcurrentSamePathUploadsDontPoisonBlobs(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "race"})
	// Two large concurrent PUTs to the same path: without the per-path lock
	// they interleave into one .part and commit mixed content under a single
	// stream's hash — which dedup then serves forever.
	bodies := [][]byte{bytes.Repeat([]byte("A"), 1<<20), bytes.Repeat([]byte("B"), 1<<20)}
	var wg sync.WaitGroup
	for _, body := range bodies {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.AddFile(sh.ID, "f.bin", bytes.NewReader(body), -1); err != nil {
				t.Errorf("AddFile: %v", err)
			}
		}()
	}
	wg.Wait()

	got, err := s.Get(sh.ID)
	if err != nil || len(got.Files) != 1 {
		t.Fatalf("meta = %+v, %v", got.Files, err)
	}
	entry := got.Files[0]
	p, _ := s.FilePath(sh.ID, "f.bin")
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != entry.SHA256 {
		t.Fatal("stored content does not match its recorded hash")
	}
	// The blob under the recorded hash must actually hash to it.
	blob, err := os.ReadFile(s.blobPath(entry.SHA256))
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(blob); hex.EncodeToString(sum[:]) != entry.SHA256 {
		t.Fatal("blob content poisoned: does not match its own hash")
	}
}

// guard the io import for future edits
var _ io.Reader = (*failingReader)(nil)
