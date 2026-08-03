package store

import "testing"

func TestParseMemInfo(t *testing.T) {
	data := []byte("MemTotal:         498048 kB\nMemFree:           71234 kB\nMemAvailable:     102400 kB\nBuffers:            9999 kB\n")
	total, avail := parseMemInfo(data)
	if total != 498048*1024 || avail != 102400*1024 {
		t.Fatalf("total=%d avail=%d", total, avail)
	}
	if total, avail := parseMemInfo([]byte("garbage")); total != 0 || avail != 0 {
		t.Fatal("garbage must parse to zeros")
	}
}
