package target

import (
	"os"
	"testing"
	"time"
)

func TestParsePSTimeReadsEveryShapePSWrites(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"0:01.50":     1500 * time.Millisecond,
		"12:03":       12*time.Minute + 3*time.Second,
		"1:02:03":     time.Hour + 2*time.Minute + 3*time.Second,
		"2-01:00:00":  49 * time.Hour,
		"00:00:00.00": 0,
	} {
		got, ok := parsePSTime(in)
		if !ok || got != want {
			t.Errorf("parsePSTime(%q) = %v, %v; want %v", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "5", "a:b", "1:2:3:4", "x-1:00"} {
		if _, ok := parsePSTime(in); ok {
			t.Errorf("parsePSTime(%q) accepted", in)
		}
	}
}

func TestCPUOfReadsThisProcess(t *testing.T) {
	end := time.Now().Add(50 * time.Millisecond)
	for time.Now().Before(end) {
	}
	used, ok := cpuOf(os.Getpid())
	if !ok || used <= 0 {
		t.Fatalf("cpuOf(self) = %v, %v; want a positive time", used, ok)
	}
}
