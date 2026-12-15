package servermanagement

import "testing"

func TestConfigDirPerOS(t *testing.T) {
	if got := ConfigDir("darwin", "/Users/u", "", ""); got != "/Users/u/Library/Application Support/HyperDrop Server Management" {
		t.Fatalf("darwin %q", got)
	}
	if got := ConfigDir("linux", "/home/u", "", ""); got != "/home/u/.config/hyperdrop-server-management" {
		t.Fatalf("linux %q", got)
	}
	if got := ConfigDir("linux", "/home/u", "/xdg", ""); got != "/xdg/hyperdrop-server-management" {
		t.Fatalf("linux xdg %q", got)
	}
	if got := ConfigDir("windows", `C:\Users\u`, "", `C:\Users\u\AppData\Roaming`); got != `C:\Users\u\AppData\Roaming\HyperDrop Server Management` {
		t.Fatalf("windows %q", got)
	}
}
