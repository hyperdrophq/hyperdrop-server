package store

import (
	"bytes"
	"testing"
	"time"
)

func TestShareFingerprintsChangeWithEntries(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "s", Owner: "admin"})
	if err != nil {
		t.Fatal(err)
	}

	before, err := s.ShareFingerprints()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := before[sh.ID]; !ok {
		t.Fatalf("share %s missing from fingerprints", sh.ID)
	}

	// Committing a file must change the fingerprint — otherwise a delta pass
	// silently drops files added to a share the bulk pass already copied.
	if _, err := s.AddFile(sh.ID, "a.txt", bytes.NewReader([]byte("hi")), 2, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	after, err := s.ShareFingerprints()
	if err != nil {
		t.Fatal(err)
	}
	if after[sh.ID] == before[sh.ID] {
		t.Fatal("fingerprint unchanged after a file was committed")
	}
}

func TestShareFingerprintsChangeWithPassword(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "s", Owner: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	before, _ := s.ShareFingerprints()
	sh.PasswordHash, sh.PasswordGen = "$2a$10$somethingsomethingxx", 1
	if err := s.writeMeta(sh.ID, sh); err != nil {
		t.Fatal(err)
	}
	after, _ := s.ShareFingerprints()
	if after[sh.ID] == before[sh.ID] {
		t.Fatal("fingerprint unchanged after a password was set")
	}
}

func TestShareFingerprintsDropDeletedShares(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "s", Owner: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(sh.ID); err != nil {
		t.Fatal(err)
	}
	fps, err := s.ShareFingerprints()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fps[sh.ID]; ok {
		t.Fatal("deleted share still fingerprinted")
	}
}

// THE property the delta planner depends on: a share imported into a second
// store must fingerprint IDENTICALLY there.
//
// Fingerprinting file mtimes cannot satisfy this — the destination writes its
// own files — so every share looked changed on every pass and the delta loop
// only ever stopped at its cap. Measured on a live 14-share migration as 140
// share-copies. If this test fails, migration never converges.
func TestFingerprintMatchesAcrossStores(t *testing.T) {
	src := newTestStore(t)
	dst := newTestStore(t)

	payload := []byte("cross-store content")
	sh, err := src.CreateShare(CreateOptions{Name: "holiday", Owner: "admin", Folder: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.AddFile(sh.ID, "a/b.txt", bytes.NewReader(payload), int64(len(payload)), CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	full, err := src.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}

	// Import it exactly as a migration would.
	if err := dst.WriteBlobAt(hashOf(payload), bytes.NewReader(payload), 0, 0); err != nil {
		t.Fatal(err)
	}
	// A visible delay, so anything timestamp-derived would differ.
	time.Sleep(20 * time.Millisecond)
	if err := dst.ImportShare(full); err != nil {
		t.Fatal(err)
	}

	srcFPs, err := src.ShareFingerprints()
	if err != nil {
		t.Fatal(err)
	}
	dstFPs, err := dst.ShareFingerprints()
	if err != nil {
		t.Fatal(err)
	}
	if srcFPs[sh.ID] != dstFPs[sh.ID] {
		t.Fatalf("fingerprints differ across stores (%q vs %q) — the delta pass "+
			"would re-copy every share forever and never converge",
			srcFPs[sh.ID], dstFPs[sh.ID])
	}
}

// Re-uploading byte-identical content changes nothing but the date. Without
// it in the fingerprint a migration would carry the stale one across.
func TestFingerprintChangesWithCommittedAt(t *testing.T) {
	sh := Share{ID: "abcdefghij", Name: "s", Owner: "admin", CreatedAt: time.Now()}
	early := time.Now().Add(-time.Hour)
	late := time.Now()
	sh.Files = []FileEntry{{Path: "a.txt", Size: 2, Slug: "sl", SHA256: "ab", CommittedAt: &early}}
	before := shareFingerprint(sh)
	sh.Files[0].CommittedAt = &late
	if shareFingerprint(sh) == before {
		t.Fatal("fingerprint unchanged when CommittedAt moved")
	}
	// A nil date must not collide with a real one either.
	sh.Files[0].CommittedAt = nil
	if shareFingerprint(sh) == before {
		t.Fatal("fingerprint of a dateless entry collides with a dated one")
	}
}
