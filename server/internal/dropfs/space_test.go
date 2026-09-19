package dropfs

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func fixedDisk(free, total int64) func(string) (int64, int64, error) {
	return func(string) (int64, int64, error) { return free, total, nil }
}

func TestSpaceReportsTheDiskAndTheReserve(t *testing.T) {
	f := openTest(t)
	f.DiskSpace = fixedDisk(40, 100)
	f.ReservePercent = 10
	s, err := f.Space()
	if err != nil || s.Total != 100 || s.Free != 40 || s.Used != 60 || s.Reserve != 10 {
		t.Fatalf("Space = %+v, %v", s, err)
	}
	f.DiskSpace = fixedDisk(1<<40, 8<<40) // 8 TiB disk: the 1 GiB floor is below 10 percent, so the percentage wins
	if s, _ := f.Space(); s.Reserve != (8<<40)/10 {
		t.Fatalf("reserve on a big disk = %d", s.Reserve)
	}
	f.ReservePercent = 1
	f.DiskSpace = fixedDisk(1<<40, 8<<40) // 1 percent of 8 TiB is 80 GiB, above the floor
	if s, _ := f.Space(); s.Reserve != (8<<40)/100 {
		t.Fatalf("reserve = %d", s.Reserve)
	}
	f.DiskSpace = fixedDisk(1<<30, 10<<30) // 10 GiB disk at 1 percent: the 1 GiB floor applies
	if s, _ := f.Space(); s.Reserve != reserveFloorBytes {
		t.Fatalf("floor not applied: %d", s.Reserve)
	}
	f.ReservePercent = 0
	if s, _ := f.Space(); s.Reserve != 0 {
		t.Fatal("0 disables the reserve")
	}
}

func TestReserveAdmitsAgainstFreeMinusOtherHoldsAndTheReserve(t *testing.T) {
	f := openTest(t)
	f.DiskSpace = fixedDisk(100, 1000)
	f.ReservePercent = 10 // reserve 100 on a small disk (no floor below 4 GiB)
	if err := f.Reserve("abcdefghjk", 0); err != nil {
		t.Fatalf("zero bytes: %v", err)
	}
	if err := f.Reserve("abcdefghjk", 1); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("nothing usable above the reserve: %v", err)
	}
	f.DiskSpace = fixedDisk(160, 1000) // usable 60
	if err := f.Reserve("abcdefghjk", 40); err != nil {
		t.Fatal(err)
	}
	err := f.Reserve("abcdefghjm", 30)
	if !errors.Is(err, ErrNoSpace) || !strings.Contains(err.Error(), "already promised") {
		t.Fatalf("other holds count: %v", err)
	}
	if err := f.Reserve("abcdefghjk", 60); err != nil {
		t.Fatal("re-reserving replaces the drop's own hold, which is not counted against itself")
	}
	f.ConsumeReservation("abcdefghjk", 50)
	if err := f.Reserve("abcdefghjm", 50); err != nil {
		t.Fatalf("consumed bytes free the hold: %v", err)
	}
	f.ReleaseReservation("abcdefghjm")
	f.ConsumeReservation("abcdefghjk", 10)
	f.resMu.Lock()
	n := len(f.reservations)
	f.resMu.Unlock()
	if n != 0 {
		t.Fatalf("a hold consumed to zero is deleted; %d left", n)
	}
	f.DiskSpace = func(string) (int64, int64, error) { return 0, 0, errors.New("probe failed") }
	if err := f.Reserve("abcdefghjk", 1<<40); err != nil {
		t.Fatalf("a failing probe never blocks: %v", err)
	}
}

func TestCheckSpaceAndIdleSweep(t *testing.T) {
	f := openTest(t)
	f.DiskSpace = fixedDisk(150, 1000)
	f.ReservePercent = 10
	if err := f.CheckSpace("abcdefghjk", 50); err != nil {
		t.Fatalf("fits: %v", err)
	}
	if err := f.CheckSpace("abcdefghjk", 51); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("dips into the reserve: %v", err)
	}
	if err := f.Reserve("abcdefghjm", 30); err != nil {
		t.Fatal(err)
	}
	if err := f.CheckSpace("abcdefghjk", 25); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("another drop's hold counts: %v", err)
	}
	if err := f.CheckSpace("abcdefghjm", 50); err != nil {
		t.Fatalf("a drop's own hold does not count against it: %v", err)
	}
	if err := f.CheckSpace("abcdefghjk", -1); err != nil {
		t.Fatalf("unknown size skips the check: %v", err)
	}
	f.ReservePercent = 0
	if err := f.CheckSpace("abcdefghjk", 1<<40); err != nil {
		t.Fatalf("no reserve, no check: %v", err)
	}
	f.resMu.Lock()
	r := f.reservations["abcdefghjm"]
	r.lastActivity = time.Now().Add(-2 * reservationIdle)
	f.reservations["abcdefghjm"] = r
	f.resMu.Unlock()
	f.TouchReservation("nothere")
	if n := f.SweepReservations(); n != 1 {
		t.Fatalf("swept %d", n)
	}
	if err := f.Reserve("abcdefghjk", 1); err != nil {
		t.Fatal(err)
	}
	f.TouchReservation("abcdefghjk")
	if n := f.SweepReservations(); n != 0 {
		t.Fatalf("a touched hold survives: swept %d", n)
	}
}
