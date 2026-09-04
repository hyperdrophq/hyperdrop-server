package store

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func reserveStore(t *testing.T, free, total int64) *Store {
	t.Helper()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.ReservePercent = 10
	s.DiskSpace = func(string) (int64, int64, error) { return free, total, nil }
	return s
}

func TestReserveAdmissionAndConflict(t *testing.T) {
	// 15 GB free of 100 GB; reserve = max(10 GB, floor) = 10 GB → 5 GB usable.
	s := reserveStore(t, 15<<30, 100<<30)
	if err := s.Reserve("a", "admin", 4<<30); err != nil {
		t.Fatalf("first 4 GB must fit: %v", err)
	}
	// Second client wants 4 GB but only 1 GB is usable after a's hold.
	err := s.Reserve("b", "admin", 4<<30)
	if !errors.Is(err, ErrNoSpace) {
		t.Fatalf("want ErrNoSpace, got %v", err)
	}
	if msg := err.Error(); !contains(msg, "promised to other uploads") {
		t.Fatalf("message not actionable: %q", msg)
	}
	// a re-reserving replaces (not stacks) its own hold.
	if err := s.Reserve("a", "admin", 5<<30); err != nil {
		t.Fatalf("re-reserve: %v", err)
	}
	// Releasing a frees the space for b.
	s.ReleaseReservation("a")
	if err := s.Reserve("b", "admin", 4<<30); err != nil {
		t.Fatalf("after release: %v", err)
	}
}

func TestReserveFloorOnRealDisks(t *testing.T) {
	// 25 GB disk: 10% = 2.5 GB > 1 GB floor → percentage wins.
	s := reserveStore(t, 20<<30, 25<<30)
	if got := s.systemReserve(25 << 30); got != (25<<30)*10/100 {
		t.Fatalf("reserve = %d", got)
	}
	// 8 GB disk: 10% = 0.8 GB < 1 GB floor → floor wins.
	if got := s.systemReserve(8 << 30); got != 1<<30 {
		t.Fatalf("reserve = %d", got)
	}
	// Tiny test filesystem: floor NOT applied.
	if got := s.systemReserve(1000); got != 100 {
		t.Fatalf("reserve = %d", got)
	}
}

func TestReservationSweepAndTouch(t *testing.T) {
	s := reserveStore(t, 50<<30, 100<<30)
	if err := s.Reserve("a", "admin", 1<<30); err != nil {
		t.Fatal(err)
	}
	// Age the hold beyond the idle window, then touch to refresh.
	s.resMu.Lock()
	r := s.reservations["a"]
	r.lastActivity = time.Now().Add(-20 * time.Minute)
	s.reservations["a"] = r
	s.resMu.Unlock()
	s.TouchReservation("a")
	if n := s.SweepReservations(); n != 0 {
		t.Fatalf("touched hold swept: %d", n)
	}
	s.resMu.Lock()
	r = s.reservations["a"]
	r.lastActivity = time.Now().Add(-20 * time.Minute)
	s.reservations["a"] = r
	s.resMu.Unlock()
	if n := s.SweepReservations(); n != 1 {
		t.Fatalf("idle hold not swept: %d", n)
	}
	// An expired (but unswept) hold no longer counts against others.
	if err := s.Reserve("b", "admin", 50<<30-((100<<30)*10/100)); err != nil {
		t.Fatalf("expired hold still counted: %v", err)
	}
}

func TestUploadCheckCountsOthersReservations(t *testing.T) {
	// 15 GB free of 100 GB → 5 GB usable after the 10 GB reserve.
	s := reserveStore(t, 15<<30, 100<<30)
	if err := s.Reserve("other", "admin", 4<<30); err != nil {
		t.Fatal(err)
	}
	// A 2 GB upload into a DIFFERENT share collides with other's hold.
	if err := s.checkReserve("mine", 2<<30); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("want ErrDiskFull, got %v", err)
	}
	// The same upload into the reserving share itself is fine.
	if err := s.checkReserve("other", 2<<30); err != nil {
		t.Fatalf("own reservation must not block: %v", err)
	}
}

func TestReservationShrinksOnCommit(t *testing.T) {
	s := reserveStore(t, 50<<30, 100<<30)
	sh, err := s.CreateShare(CreateOptions{Name: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Reserve(sh.ID, "admin", 100); err != nil {
		t.Fatal(err)
	}
	// Committing a 10-byte file must shrink the hold by 10 — the bytes are
	// on disk now and would otherwise be double-counted against others.
	if _, err := s.AddFile(sh.ID, "a.bin", strings.NewReader("0123456789"), -1, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	if got := s.reservedByOthers("someone-else"); got != 90 {
		t.Fatalf("hold after 10-byte commit = %d, want 90", got)
	}
	// Committing more than remains floors at 0 and deletes the hold.
	if _, err := s.AddFile(sh.ID, "b.bin", strings.NewReader(strings.Repeat("x", 95)), -1, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	if got := s.reservedByOthers("someone-else"); got != 0 {
		t.Fatalf("hold after over-commit = %d, want 0", got)
	}
	s.resMu.Lock()
	_, held := s.reservations[sh.ID]
	s.resMu.Unlock()
	if held {
		t.Fatal("empty hold not deleted")
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		func() bool {
			for i := 0; i+len(sub) <= len(s); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		}())
}

func TestFmtBytesIsDecimal(t *testing.T) {
	// The app formats with ByteCountFormatter (decimal) and the api package
	// with byteText (decimal). A binary divisor labelled "GB" made one
	// /Applications upload read as 85.4 GB here and 91.4 GB everywhere else,
	// which looked like two different numbers for one file.
	//
	// The spelling is bytefmt's since these three formatters were folded into
	// one: a KB tier the hand-rolled version lacked (900 KB used to print as
	// "900000 bytes"), one decimal place at every tier, and "B" rather than
	// "bytes", which is what the listing page already said.
	cases := []struct {
		n    int64
		want string
	}{
		{91_700_000_000, "91.7 GB"},
		{5_000_000_000, "5.0 GB"},
		{1_000_000, "1.0 MB"},
		{900_000, "900.0 KB"},
		{999, "999 B"},
	}
	for _, c := range cases {
		if got := fmtBytes(c.n); got != c.want {
			t.Errorf("fmtBytes(%d) = %q, want %q", c.n, got, c.want)
		}
	}
}
