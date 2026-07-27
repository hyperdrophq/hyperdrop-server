package store

import (
	"bytes"
	"testing"
)

func TestSetSecretChangesServerIDAndPersists(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	before := s.ServerID()

	sourceSecret := bytes.Repeat([]byte{0xA5}, 32)
	if err := s.SetSecret(sourceSecret); err != nil {
		t.Fatal(err)
	}
	after := s.ServerID()
	if after == before {
		t.Fatal("ServerID did not change after SetSecret")
	}
	if !bytes.Equal(s.Secret(), sourceSecret) {
		t.Fatal("in-memory secret was not swapped")
	}

	// Survives a restart: the whole point is that clients see the SAME id
	// forever, or every one of them hard-blocks with server-changed.
	reopened, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.ServerID() != after {
		t.Fatalf("ServerID after reopen = %s, want %s", reopened.ServerID(), after)
	}
}

func TestSetSecretRejectsShortSecret(t *testing.T) {
	s := newTestStore(t)
	if err := s.SetSecret([]byte("too short")); err == nil {
		t.Fatal("SetSecret accepted a short secret")
	}
}
