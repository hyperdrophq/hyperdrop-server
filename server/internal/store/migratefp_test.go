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

	// Committing a file touches entries.jsonl but NOT meta.json — the case a
	// meta-only fingerprint would miss, silently dropping files from a share
	// the bulk pass had already copied.
	time.Sleep(10 * time.Millisecond)
	if _, err := s.AddFile(sh.ID, "a.txt", bytes.NewReader([]byte("hi")), 2); err != nil {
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
