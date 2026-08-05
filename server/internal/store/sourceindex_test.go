package store

import (
	"strings"
	"testing"
)

func TestSourceIndexRoundTrip(t *testing.T) {
	x := newSourceIndex()
	x.note("alice", "sh1", "aaa", "h264-1920-30-q55", "blob1")
	got, ok := x.lookup("alice", "aaa", "h264-1920-30-q55")
	if !ok || got != "blob1" {
		t.Fatalf("lookup = %q %v", got, ok)
	}
}

// THE security property. SourceSHA256 is an assertion nothing can verify, so a
// claim made by one account must never answer another account's question:
// otherwise a guest could bind arbitrary content to a source hash the owner
// possesses and have the owner's next share serve it.
func TestAClaimNeverCrossesAccounts(t *testing.T) {
	x := newSourceIndex()
	x.note("guest", "evil", "aaa", "p", "attacker-blob")
	if _, ok := x.lookup("admin", "aaa", "p"); ok {
		t.Fatal("one account's claim answered another account's lookup")
	}
	// The owner's own claim still works.
	x.note("admin", "mine", "aaa", "p", "my-blob")
	got, ok := x.lookup("admin", "aaa", "p")
	if !ok || got != "my-blob" {
		t.Fatalf("owner lookup = %q %v", got, ok)
	}
	// …and the guest still sees only theirs.
	if got, _ := x.lookup("guest", "aaa", "p"); got != "attacker-blob" {
		t.Errorf("guest lookup = %q", got)
	}
}

// The profile is part of the key so an app update that changes the caps or the
// quality target cannot silently serve an encode made under the old settings.
func TestADifferentProfileIsADifferentAnswer(t *testing.T) {
	x := newSourceIndex()
	x.note("alice", "sh1", "aaa", "old-settings", "blob1")
	if _, ok := x.lookup("alice", "aaa", "new-settings"); ok {
		t.Fatal("an encode made under other settings was offered")
	}
}

// A deleted share stops offering its encode: the blob may go with it, and a
// hit the client cannot link is worse than a miss.
func TestForgettingAShareRetractsItsClaims(t *testing.T) {
	x := newSourceIndex()
	x.note("alice", "sh1", "aaa", "p", "blob1")
	x.forget("sh1")
	if _, ok := x.lookup("alice", "aaa", "p"); ok {
		t.Fatal("a deleted share still offered its encode")
	}
	if n := x.size(); n != 0 {
		t.Errorf("size = %d after forget", n)
	}
}

func TestNoteShareSkipsPendingAndUnclaimedFiles(t *testing.T) {
	x := newSourceIndex()
	x.noteShare(Share{
		ID: "sh1", Owner: "alice",
		Files: []FileEntry{
			{Path: "a.mp4", SHA256: "blob1", SourceSHA256: "aaa", EncodeProfile: "p"},
			{Path: "b.mp4", SHA256: "blob2"},                                        // no claim
			{Path: "c.mp4", Pending: true, SourceSHA256: "ccc", EncodeProfile: "p"}, // not committed
		},
	})
	if n := x.size(); n != 1 {
		t.Fatalf("size = %d, want 1", n)
	}
	if got, _ := x.lookup("alice", "aaa", "p"); got != "blob1" {
		t.Errorf("lookup = %q", got)
	}
	if _, ok := x.lookup("alice", "ccc", "p"); ok {
		t.Error("a pending entry was indexed")
	}
}

// Re-noting a share replaces its claims wholesale, matching the entries log
// where the newest record for a path supersedes.
func TestRenotingAShareReplacesItsClaims(t *testing.T) {
	x := newSourceIndex()
	x.noteShare(Share{ID: "sh1", Owner: "alice",
		Files: []FileEntry{{Path: "a", SHA256: "b1", SourceSHA256: "aaa", EncodeProfile: "p"}}})
	x.noteShare(Share{ID: "sh1", Owner: "alice",
		Files: []FileEntry{{Path: "a", SHA256: "b2", SourceSHA256: "bbb", EncodeProfile: "p"}}})
	if _, ok := x.lookup("alice", "aaa", "p"); ok {
		t.Error("a superseded claim survived")
	}
	if got, _ := x.lookup("alice", "bbb", "p"); got != "b2" {
		t.Errorf("lookup = %q", got)
	}
}

// A hit whose blob is gone must read as a miss, or the client skips the encode
// and then has nothing to upload.
func TestEncodeForRequiresTheBlobToStillExist(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "clip", Owner: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile(sh.ID, "a.mp4", strings.NewReader("video bytes"), 11,
		CommitMeta{SourceSHA256: "aaa", EncodeProfile: "p"}); err != nil {
		t.Fatal(err)
	}
	sha, ok := s.EncodeFor("admin", "aaa", "p")
	if !ok || sha == "" {
		t.Fatalf("EncodeFor = %q %v, want a hit", sha, ok)
	}
	if n := s.BlobSize(sha); n != 11 {
		t.Errorf("BlobSize = %d", n)
	}
	// Delete the share, which drops the blob and retracts the claim.
	if err := s.Delete(sh.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.EncodeFor("admin", "aaa", "p"); ok {
		t.Error("a deleted share's encode was still offered")
	}
}
