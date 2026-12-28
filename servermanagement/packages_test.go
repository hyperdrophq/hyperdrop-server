package servermanagement

import "testing"

func TestUpgradeCommandNamesThePackageManager(t *testing.T) {
	for format, want := range map[string]string{
		"deb":     "sudo apt update && sudo apt install --only-upgrade hyperdrop-server-management",
		"flatpak": "flatpak update com.gethyperdrop.server-management",
		"rpm":     "sudo dnf upgrade --refresh hyperdrop-server-management",
		"":        "",
	} {
		if got := UpgradeCommand(format); got != want {
			t.Errorf("UpgradeCommand(%q) = %q, want %q", format, got, want)
		}
	}
}
