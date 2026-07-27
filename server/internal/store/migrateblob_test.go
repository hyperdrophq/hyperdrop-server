package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestWriteBlobWholeThenHasBlob(t *testing.T) {
	s := newTestStore(t)
	payload := []byte("hello migration")
	h := hashOf(payload)

	if s.HasBlob(h) {
		t.Fatal("fresh store claims to have the blob")
	}
	if err := s.WriteBlobAt(h, bytes.NewReader(payload), 0, 0); err != nil {
		t.Fatalf("WriteBlobAt: %v", err)
	}
	if !s.HasBlob(h) {
		t.Fatal("blob missing after a complete write")
	}
	// Idempotent: writing it again is a no-op, not an error.
	if err := s.WriteBlobAt(h, bytes.NewReader(payload), 0, 0); err != nil {
		t.Fatalf("second WriteBlobAt: %v", err)
	}
}

func TestWriteBlobResumesFromOffset(t *testing.T) {
	s := newTestStore(t)
	payload := []byte(strings.Repeat("abcdefgh", 1000))
	h := hashOf(payload)
	total := int64(len(payload))

	if err := s.WriteBlobAt(h, bytes.NewReader(payload[:3000]), 0, total); err != nil {
		t.Fatalf("first chunk: %v", err)
	}
	if s.HasBlob(h) {
		t.Fatal("partial blob must not count as present")
	}
	if got := s.BlobOffset(h); got != 3000 {
		t.Fatalf("BlobOffset = %d, want 3000", got)
	}
	if err := s.WriteBlobAt(h, bytes.NewReader(payload[3000:]), 3000, total); err != nil {
		t.Fatalf("second chunk: %v", err)
	}
	if !s.HasBlob(h) {
		t.Fatal("blob missing after resumed write")
	}
	if got := s.BlobOffset(h); got != 0 {
		t.Fatalf("BlobOffset after completion = %d, want 0", got)
	}
}

func TestWriteBlobRejectsWrongOffset(t *testing.T) {
	s := newTestStore(t)
	payload := []byte("0123456789")
	h := hashOf(payload)
	if err := s.WriteBlobAt(h, bytes.NewReader(payload[:4]), 0, int64(len(payload))); err != nil {
		t.Fatal(err)
	}
	err := s.WriteBlobAt(h, bytes.NewReader(payload[4:]), 9, int64(len(payload)))
	if !errors.Is(err, ErrBlobOffset) {
		t.Fatalf("wrong offset: err = %v, want ErrBlobOffset", err)
	}
}

func TestWriteBlobRejectsCorruptContent(t *testing.T) {
	s := newTestStore(t)
	h := hashOf([]byte("the real content"))
	err := s.WriteBlobAt(h, bytes.NewReader([]byte("something else!!")), 0, 0)
	if !errors.Is(err, ErrBlobCorrupt) {
		t.Fatalf("corrupt write: err = %v, want ErrBlobCorrupt", err)
	}
	if s.HasBlob(h) {
		t.Fatal("a corrupt blob was committed")
	}
	if got := s.BlobOffset(h); got != 0 {
		t.Fatalf("corrupt partial was not discarded: BlobOffset = %d", got)
	}
}

func TestWriteBlobRejectsMalformedHash(t *testing.T) {
	s := newTestStore(t)
	for _, bad := range []string{"", "xyz", strings.Repeat("g", 64), "../../etc/passwd"} {
		if err := s.WriteBlobAt(bad, bytes.NewReader(nil), 0, 0); err == nil {
			t.Fatalf("WriteBlobAt(%q) accepted a malformed hash", bad)
		}
		if s.HasBlob(bad) {
			t.Fatalf("HasBlob(%q) = true", bad)
		}
	}
}
