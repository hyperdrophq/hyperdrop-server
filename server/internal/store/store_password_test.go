package store

import (
	"testing"
	"time"
)

func TestCreateWithPasswordAndExpiry(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	sh, err := s.CreateShare(CreateOptions{Name: "x", PasswordHash: "hash", ExpiresAt: &exp})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PasswordHash != "hash" || got.ExpiresAt == nil || !got.ExpiresAt.Equal(exp) {
		t.Fatalf("meta not persisted: %+v", got)
	}
	if got.Expired() {
		t.Fatal("share should not be expired yet")
	}
}

func TestExpired(t *testing.T) {
	past := time.Now().Add(-time.Minute)
	if !(Share{ExpiresAt: &past}).Expired() {
		t.Fatal("past ExpiresAt should be expired")
	}
	if (Share{}).Expired() {
		t.Fatal("nil ExpiresAt is never expired")
	}
}

func TestSecretIsStableAndPersisted(t *testing.T) {
	dir := t.TempDir()
	s1, _ := New(dir)
	a := s1.Secret()
	if len(a) < 32 {
		t.Fatalf("secret too short: %d", len(a))
	}
	s2, _ := New(dir) // reopen
	if string(a) != string(s2.Secret()) {
		t.Fatal("secret changed across reopen")
	}
}
