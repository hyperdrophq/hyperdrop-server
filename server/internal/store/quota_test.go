package store

import (
	"errors"
	"strings"
	"testing"
)

// limitedStore returns a store whose Limits callback serves fixed values and
// whose disk probe reports ample space (quota, not disk, under test).
func limitedStore(t *testing.T, quota, maxShare int64) *Store {
	t.Helper()
	s := newOwnerStore(t)
	s.DiskSpace = func(string) (int64, int64, error) { return 1 << 40, 1 << 41, nil }
	s.Limits = func(owner string) (int64, int64) {
		if owner == "alice" {
			return quota, maxShare
		}
		return 0, 0
	}
	return s
}

func TestReserveQuota(t *testing.T) {
	s := limitedStore(t, 100, 0)
	a, _ := s.CreateShare(CreateOptions{Name: "a", Owner: "alice"})
	if err := s.Reserve(a.ID, "alice", 150); !errors.Is(err, ErrQuota) {
		t.Fatalf("want ErrQuota, got %v", err)
	}
	if err := s.Reserve(a.ID, "alice", 50); err != nil {
		t.Fatal(err)
	}
	// A second share's reservation counts alice's outstanding hold.
	b, _ := s.CreateShare(CreateOptions{Name: "b", Owner: "alice"})
	if err := s.Reserve(b.ID, "alice", 60); !errors.Is(err, ErrQuota) {
		t.Fatalf("want ErrQuota with 50 already promised, got %v", err)
	}
	if err := s.Reserve(b.ID, "alice", 40); err != nil {
		t.Fatal(err)
	}
	// Other owners are untouched by alice's quota.
	c, _ := s.CreateShare(CreateOptions{Name: "c", Owner: "bob"})
	if err := s.Reserve(c.ID, "bob", 1<<20); err != nil {
		t.Fatal(err)
	}
}

func TestReserveCountsCommittedBytes(t *testing.T) {
	s := limitedStore(t, 100, 0)
	a, _ := s.CreateShare(CreateOptions{Name: "a", Owner: "alice"})
	addFile(t, s, a.ID, "f", strings.Repeat("x", 80))
	b, _ := s.CreateShare(CreateOptions{Name: "b", Owner: "alice"})
	if err := s.Reserve(b.ID, "alice", 30); !errors.Is(err, ErrQuota) {
		t.Fatalf("80 committed + 30 > 100: want ErrQuota, got %v", err)
	}
}

func TestReserveMaxShare(t *testing.T) {
	s := limitedStore(t, 0, 100)
	a, _ := s.CreateShare(CreateOptions{Name: "a", Owner: "alice"})
	if err := s.Reserve(a.ID, "alice", 150); !errors.Is(err, ErrShareTooBig) {
		t.Fatalf("want ErrShareTooBig, got %v", err)
	}
	if err := s.Reserve(a.ID, "alice", 100); err != nil {
		t.Fatal(err)
	}
}

func TestUploadAdmissionQuota(t *testing.T) {
	s := limitedStore(t, 10, 0)
	a, _ := s.CreateShare(CreateOptions{Name: "a", Owner: "alice"})
	_, err := s.AddFile(a.ID, "f", strings.NewReader(strings.Repeat("x", 50)), 50, CommitMeta{})
	if !errors.Is(err, ErrQuota) {
		t.Fatalf("admission: want ErrQuota, got %v", err)
	}
}

func TestUploadAdmissionMaxShare(t *testing.T) {
	s := limitedStore(t, 0, 10)
	a, _ := s.CreateShare(CreateOptions{Name: "a", Owner: "alice"})
	addFile(t, s, a.ID, "one", "123456")
	_, err := s.AddFile(a.ID, "two", strings.NewReader("1234567"), 7, CommitMeta{})
	if !errors.Is(err, ErrShareTooBig) {
		t.Fatalf("6 + 7 > 10: want ErrShareTooBig, got %v", err)
	}
}

func TestCommitRecheckRollsBack(t *testing.T) {
	s := limitedStore(t, 10, 0)
	a, _ := s.CreateShare(CreateOptions{Name: "a", Owner: "alice"})
	// Declared size -1 (unknown) sails past admission; the commit re-check
	// must catch the oversize and roll the file back.
	_, err := s.AddFile(a.ID, "f", strings.NewReader(strings.Repeat("x", 50)), -1, CommitMeta{})
	if !errors.Is(err, ErrQuota) {
		t.Fatalf("commit re-check: want ErrQuota, got %v", err)
	}
	sh, _ := s.Get(a.ID)
	if len(sh.Files) != 0 {
		t.Fatalf("rolled-back file still in meta: %+v", sh.Files)
	}
	if used, _ := s.OwnerUsage("alice"); used != 0 {
		t.Fatalf("rolled-back bytes counted: %d", used)
	}
}

func TestZeroLimitsUnlimited(t *testing.T) {
	s := limitedStore(t, 0, 0)
	a, _ := s.CreateShare(CreateOptions{Name: "a", Owner: "alice"})
	if err := s.Reserve(a.ID, "alice", 1<<30); err != nil {
		t.Fatal(err)
	}
	addFile(t, s, a.ID, "f", strings.Repeat("x", 1000))
}
