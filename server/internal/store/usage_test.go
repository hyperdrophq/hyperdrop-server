package store

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

func TestUsageReportsDiskAndShareTotals(t *testing.T) {
	s := newTestStore(t)
	s.ReservePercent = 10
	s.DiskSpace = func(string) (int64, int64, error) { return 400, 1000, nil }
	sh, _ := s.CreateShare(CreateOptions{Name: "u"})
	if _, err := s.AddFile(sh.ID, "a.bin", strings.NewReader("12345"), -1, CommitMeta{}); err != nil {
		t.Fatalf("AddFile: %v", err)
	}
	du, err := s.Usage()
	if err != nil {
		t.Fatalf("Usage: %v", err)
	}
	want := DiskUsage{TotalBytes: 1000, UsedBytes: 600, FreeBytes: 400,
		HyperdropBytes: 5, ReservePercent: 10, ReserveBytes: 100}
	if du != want {
		t.Errorf("Usage() = %+v, want %+v", du, want)
	}
}

func TestUsageRealProbeReturnsSaneNumbers(t *testing.T) {
	s := newTestStore(t) // real Statfs probe from New
	du, err := s.Usage()
	if err != nil {
		t.Fatalf("Usage: %v", err)
	}
	if du.TotalBytes <= 0 || du.FreeBytes <= 0 || du.FreeBytes > du.TotalBytes {
		t.Errorf("implausible disk numbers: %+v", du)
	}
	if du.UsedBytes != du.TotalBytes-du.FreeBytes {
		t.Errorf("used %d != total %d - free %d", du.UsedBytes, du.TotalBytes, du.FreeBytes)
	}
}

func TestAddFileRejectsWhenReserveWouldBeBreached(t *testing.T) {
	s := newTestStore(t)
	s.ReservePercent = 10 // reserve = 100 of 1000
	s.DiskSpace = func(string) (int64, int64, error) { return 150, 1000, nil }
	sh, _ := s.CreateShare(CreateOptions{Name: "r"})
	// 150 free − 60 incoming = 90 < 100 reserved → rejected
	if _, err := s.AddFile(sh.ID, "big.bin", strings.NewReader("xxx"), 60, CommitMeta{}); !errors.Is(err, ErrDiskFull) {
		t.Errorf("err = %v, want ErrDiskFull", err)
	}
	// 150 free − 40 incoming = 110 ≥ 100 reserved → accepted
	if _, err := s.AddFile(sh.ID, "ok.bin", strings.NewReader("xxx"), 40, CommitMeta{}); err != nil {
		t.Errorf("upload within reserve failed: %v", err)
	}
	// error message names the percentage (the API returns err.Error() to clients)
	_, err := s.AddFile(sh.ID, "big2.bin", strings.NewReader("xxx"), 60, CommitMeta{})
	if err == nil || !strings.Contains(err.Error(), "10%") {
		t.Errorf("message should name the reserve percent, got %v", err)
	}
}

func TestAddFileReserveZeroDisables(t *testing.T) {
	s := newTestStore(t)
	s.ReservePercent = 0
	s.DiskSpace = func(string) (int64, int64, error) { return 0, 1000, nil }
	sh, _ := s.CreateShare(CreateOptions{Name: "z"})
	if _, err := s.AddFile(sh.ID, "a.bin", strings.NewReader("x"), 100, CommitMeta{}); err != nil {
		t.Errorf("reserve disabled but upload rejected: %v", err)
	}
}

func TestAddFileUnknownSizeSkipsPreCheck(t *testing.T) {
	s := newTestStore(t)
	s.ReservePercent = 10
	s.DiskSpace = func(string) (int64, int64, error) { return 0, 1000, nil }
	sh, _ := s.CreateShare(CreateOptions{Name: "unk"})
	if _, err := s.AddFile(sh.ID, "a.bin", strings.NewReader("x"), -1, CommitMeta{}); err != nil {
		t.Errorf("unknown size must skip the pre-check: %v", err)
	}
}

type enospcReader struct{}

func (enospcReader) Read([]byte) (int, error) { return 0, syscall.ENOSPC }

func TestAddFileMapsENOSPCToErrDiskFull(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "full"})
	if _, err := s.AddFile(sh.ID, "f.bin", enospcReader{}, -1, CommitMeta{}); !errors.Is(err, ErrDiskFull) {
		t.Errorf("err = %v, want ErrDiskFull", err)
	}
}
