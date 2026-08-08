package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
)

// Two clients of one account can address the same {share, relpath}, and the
// .part staging file is keyed by relpath alone. Without an upload session
// identity, client B resuming at client A's offset splices A's head onto B's
// tail — and the digest sidecar makes the commit hash cover exactly those
// mixed bytes, so the corruption is undetectable. The session is minted per
// client upload run (CommitMeta.UploadSession) and pinned here.

func TestAForeignSessionCannotResumeAnothersPartial(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	a := CommitMeta{UploadSession: "sess-a"}
	b := CommitMeta{UploadSession: "sess-b"}

	if _, _, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader("AAAA"), 0, 10, a); err != nil {
		t.Fatal(err)
	}
	// B learned "offset 4" (from a 409 or the status route) and tries to
	// append its own bytes there. That must be refused with a resume point of
	// 0 — B's resume point, not A's — never accepted onto A's bytes.
	_, _, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader("BBBBBB"), 4, 10, b)
	var oe *OffsetError
	if !errors.As(err, &oe) {
		t.Fatalf("err = %v, want *OffsetError", err)
	}
	if oe.Offset != 0 {
		t.Errorf("OffsetError.Offset = %d, want 0 (a foreign partial is not B's resume state)", oe.Offset)
	}
	// A's pending bytes are untouched by the refusal.
	if n, _ := s.PendingSize(sh.ID, "f.bin"); n != 4 {
		t.Errorf("PendingSize = %d, want 4", n)
	}
}

func TestAFreshStartDiscardsAForeignPartial(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	a := CommitMeta{UploadSession: "sess-a"}
	b := CommitMeta{UploadSession: "sess-b"}

	if _, _, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader("AAAA"), 0, 10, a); err != nil {
		t.Fatal(err)
	}
	// B starts over from 0 with its own session: whole-file last-writer-wins,
	// never a splice.
	content := "BBBBBB"
	entry, committed, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader(content), 0, int64(len(content)), b)
	if err != nil || !committed {
		t.Fatalf("fresh start over foreign partial = (%v, %v), want commit", committed, err)
	}
	sum := sha256.Sum256([]byte(content))
	if want := hex.EncodeToString(sum[:]); entry.SHA256 != want {
		t.Fatalf("hash = %q, want %q (B's bytes only, no trace of A's)", entry.SHA256, want)
	}
	final, err := s.FilePath(sh.ID, "f.bin")
	if err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(final); string(data) != content {
		t.Fatalf("stored content = %q, want %q", data, content)
	}
}

func TestASessionResumesItsOwnPartial(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	cm := CommitMeta{UploadSession: "sess-a"}
	content := "session resume happy path"
	half := len(content) / 2

	if _, _, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader(content[:half]), 0, int64(len(content)), cm); err != nil {
		t.Fatal(err)
	}
	entry, committed, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader(content[half:]), int64(half), int64(len(content)), cm)
	if err != nil || !committed {
		t.Fatalf("own resume = (%v, %v), want commit", committed, err)
	}
	sum := sha256.Sum256([]byte(content))
	if want := hex.EncodeToString(sum[:]); entry.SHA256 != want {
		t.Fatalf("hash = %q, want %q", entry.SHA256, want)
	}
}

func TestCommitStampsTheUploadSession(t *testing.T) {
	// The committed entry records which session wrote it, so a client whose
	// commit response was lost can tell ITS commit from another writer's
	// same-size commit (the phantom-success hole).
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	cm := CommitMeta{UploadSession: "sess-a"}
	if _, _, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader("data"), 0, 4, cm); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(sh.ID)
	if err != nil || len(got.Files) != 1 {
		t.Fatalf("share after commit = %+v, %v", got.Files, err)
	}
	if got.Files[0].UploadSession != "sess-a" {
		t.Errorf("UploadSession = %q, want %q", got.Files[0].UploadSession, "sess-a")
	}
}

func TestPartSessionReportsThePendingOwner(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	if _, _, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader("AA"), 0, 8, CommitMeta{UploadSession: "sess-a"}); err != nil {
		t.Fatal(err)
	}
	if got := s.PartSession(sh.ID, "f.bin"); got != "sess-a" {
		t.Errorf("PartSession = %q, want %q", got, "sess-a")
	}
	// A sessionless upload's partial reports "".
	if _, _, err := s.AddFileAt(sh.ID, "g.bin", strings.NewReader("AA"), 0, 8, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	if got := s.PartSession(sh.ID, "g.bin"); got != "" {
		t.Errorf("sessionless PartSession = %q, want empty", got)
	}
}

func TestSessionlessCannotAdoptASessionedPartial(t *testing.T) {
	// A client sending no session must not resume a sessioned partial either:
	// "" is an identity of its own, not a wildcard.
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	if _, _, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader("AAAA"), 0, 10, CommitMeta{UploadSession: "sess-a"}); err != nil {
		t.Fatal(err)
	}
	_, _, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader("BBBB"), 4, 10, CommitMeta{})
	var oe *OffsetError
	if !errors.As(err, &oe) || oe.Offset != 0 {
		t.Fatalf("err = %v, want *OffsetError with offset 0", err)
	}
}

func TestSessionSidecarIsCleanedUpWithThePart(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	cm := CommitMeta{UploadSession: "sess-a"}
	content := "sidecar lifecycle"
	half := len(content) / 2
	if _, _, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader(content[:half]), 0, int64(len(content)), cm); err != nil {
		t.Fatal(err)
	}
	part := partPath(s, sh.ID, "f.bin")
	if _, err := os.Stat(part + partSessionExt); err != nil {
		t.Fatalf("session sidecar missing while pending: %v", err)
	}
	if _, _, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader(content[half:]), int64(half), int64(len(content)), cm); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{part, part + partHashExt, part + partSessionExt} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s survived commit", p)
		}
	}
}
