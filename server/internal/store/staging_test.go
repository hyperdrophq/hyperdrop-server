package store

import (
	"os"
	"strings"
	"testing"
)

const victimData = "VICTIM DATA — must survive"

// Committed files are hardlinks into the content-addressed blob store, so a
// staging path that a client can NAME lands on the blob inode itself: an
// upload of "x" used to open "x.part" with O_TRUNC, and if "x.part" was a
// committed file, that truncated the blob every other share shares.
func TestUploadCannotCorruptABlobViaADotPartFilename(t *testing.T) {
	s := newTestStore(t)

	victim, err := s.CreateShare(CreateOptions{Name: "victim", Owner: "victim"})
	if err != nil {
		t.Fatal(err)
	}
	entry, err := s.AddFile(victim.ID, "secret.txt",
		strings.NewReader(victimData), int64(len(victimData)), CommitMeta{})
	if err != nil {
		t.Fatalf("AddFile: %v", err)
	}

	attacker, err := s.CreateShare(CreateOptions{Name: "mine", Owner: "mallory"})
	if err != nil {
		t.Fatal(err)
	}
	// Dedup hardlinks the victim's blob into the attacker's share under a
	// name that collides with the staging file for "x".
	if _, err := s.LinkExisting(attacker.ID, "x.part", entry.SHA256, entry.Size, CommitMeta{}); err != nil {
		t.Fatalf("LinkExisting: %v", err)
	}
	const attackerData = "ATTACKER CONTENT"
	if _, err := s.AddFile(attacker.ID, "x",
		strings.NewReader(attackerData), int64(len(attackerData)), CommitMeta{}); err != nil {
		t.Fatalf("AddFile: %v", err)
	}

	got, err := os.ReadFile(mustFilePath(t, s, victim.ID, "secret.txt"))
	if err != nil {
		t.Fatalf("read victim file: %v", err)
	}
	if string(got) != victimData {
		t.Errorf("victim file = %q, want %q — the blob was overwritten", got, victimData)
	}
}

// Same class, via the resumable (offset) path, which appends rather than
// truncating — so the victim's blob grows instead of shrinking.
func TestResumableUploadCannotAppendIntoABlob(t *testing.T) {
	s := newTestStore(t)

	victim, err := s.CreateShare(CreateOptions{Name: "victim", Owner: "victim"})
	if err != nil {
		t.Fatal(err)
	}
	entry, err := s.AddFile(victim.ID, "secret.txt",
		strings.NewReader(victimData), int64(len(victimData)), CommitMeta{})
	if err != nil {
		t.Fatal(err)
	}

	attacker, err := s.CreateShare(CreateOptions{Name: "mine", Owner: "mallory"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.LinkExisting(attacker.ID, "x.part", entry.SHA256, entry.Size, CommitMeta{}); err != nil {
		t.Fatalf("LinkExisting: %v", err)
	}
	// Offset = the blob's own length, so the append is accepted rather than
	// bouncing off the resume offset check.
	_, _, _ = s.AddFileAt(attacker.ID, "x", strings.NewReader("APPENDED"), entry.Size, 1024, CommitMeta{})

	got, err := os.ReadFile(mustFilePath(t, s, victim.ID, "secret.txt"))
	if err != nil {
		t.Fatalf("read victim file: %v", err)
	}
	if string(got) != victimData {
		t.Errorf("victim file = %q, want %q — the blob was appended to", got, victimData)
	}
}

// The staging area is internal, so a share may hold a file called anything —
// including the names the implementation happens to use for itself.
func TestAShareCanHoldFilesNamedLikeInternalArtifacts(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "mine"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.part", "a.part.hash", "a.lnk", "notes.txt"} {
		body := "content of " + name
		if _, err := s.AddFile(sh.ID, name, strings.NewReader(body), int64(len(body)), CommitMeta{}); err != nil {
			t.Fatalf("AddFile(%q): %v", name, err)
		}
	}
	// Committing "a" must not disturb any of the above.
	if _, err := s.AddFile(sh.ID, "a", strings.NewReader("plain a"), 7, CommitMeta{}); err != nil {
		t.Fatalf("AddFile(a): %v", err)
	}
	for _, name := range []string{"a.part", "a.part.hash", "a.lnk", "notes.txt"} {
		got, err := os.ReadFile(mustFilePath(t, s, sh.ID, name))
		if err != nil {
			t.Errorf("read %q: %v", name, err)
			continue
		}
		if want := "content of " + name; string(got) != want {
			t.Errorf("%q = %q, want %q", name, got, want)
		}
	}
}

func mustFilePath(t *testing.T, s *Store, id, relPath string) string {
	t.Helper()
	p, err := s.FilePath(id, relPath)
	if err != nil {
		t.Fatalf("FilePath(%q): %v", relPath, err)
	}
	return p
}
