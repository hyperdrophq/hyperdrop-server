package provision

import (
	"strings"
	"testing"
)

func TestArchForMapsUnameOutput(t *testing.T) {
	ok := map[string]string{
		"x86_64":    "amd64",
		"amd64":     "amd64",
		" X86_64\n": "amd64",
		"aarch64":   "arm64",
		"arm64":     "arm64",
	}
	for in, want := range ok {
		got, err := ArchFor(in)
		if err != nil || got != want {
			t.Errorf("ArchFor(%q) = %q, %v — want %q", in, got, err, want)
		}
	}
	// 32-bit and empty must fail by NAME, so the user learns what the box is.
	for _, bad := range []string{"armv7l", "i686", "riscv64", ""} {
		got, err := ArchFor(bad)
		if err == nil {
			t.Errorf("ArchFor(%q) = %q, want an error", bad, got)
			continue
		}
		if bad != "" && !strings.Contains(err.Error(), bad) {
			t.Errorf("ArchFor(%q) error %q doesn't name the arch", bad, err)
		}
	}
}

func TestSHA256HexMatchesKnownValue(t *testing.T) {
	// echo -n "" | shasum -a 256
	if got := SHA256Hex(nil); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("SHA256Hex(nil) = %s", got)
	}
}
