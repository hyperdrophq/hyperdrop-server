package store

import (
	"strings"
	"testing"
	"time"
)

// LinkExisting commits a file exactly like a PUT does, so it must serialize
// on the same per-{share, relpath} lock. Without it, /link racing a PUT on
// one relpath can interleave between the PUT's blob link and its entry
// record, leaving a dirent pointing at one writer's blob under an entry
// describing the other's bytes — and both writers share the same ".lnk"
// staging name, which the loser's rename then trips over.
func TestLinkExistingWaitsForThePathLock(t *testing.T) {
	s := newTestStore(t)
	src, _ := s.CreateShare(CreateOptions{Name: "src"})
	content := "blob to be linked"
	entry, err := s.AddFile(src.ID, "x", strings.NewReader(content), int64(len(content)), CommitMeta{})
	if err != nil {
		t.Fatal(err)
	}

	dst, _ := s.CreateShare(CreateOptions{Name: "dst"})
	unlock := s.lockPath(dst.ID, "y")
	done := make(chan error, 1)
	go func() {
		_, err := s.LinkExisting(dst.ID, "y", entry.SHA256, entry.Size, CommitMeta{})
		done <- err
	}()
	select {
	case <-done:
		t.Fatal("LinkExisting completed while another upload held the path lock")
	case <-time.After(150 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("LinkExisting after unlock: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("LinkExisting never completed after the lock was released")
	}
}
