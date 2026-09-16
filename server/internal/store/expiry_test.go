package store

import (
	"testing"
	"time"
)

func TestDeleteExpiredRemovesOnlyExpired(t *testing.T) {
	s, _ := New(t.TempDir())
	past := time.Now().Add(-time.Hour).UTC()
	future := time.Now().Add(time.Hour).UTC()
	gone, _ := s.CreateDrop(CreateOptions{Name: "old", ExpiresAt: &past})
	live, _ := s.CreateDrop(CreateOptions{Name: "new", ExpiresAt: &future})
	never, _ := s.CreateDrop(CreateOptions{Name: "forever"})

	n, err := s.DeleteExpired()
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if _, err := s.Get(gone.ID); err != ErrNotFound {
		t.Fatal("expired drop not deleted")
	}
	if _, err := s.Get(live.ID); err != nil {
		t.Fatal("live drop wrongly deleted")
	}
	if _, err := s.Get(never.ID); err != nil {
		t.Fatal("never-expiring drop wrongly deleted")
	}
}
