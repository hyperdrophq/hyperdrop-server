package macos

import (
	"os"
	"strings"
	"testing"
)

// The template carries the placeholders the build script substitutes, names
// the standalone bundle id, registers the door's URL scheme and gives the
// wizard a Dock icon: it is a windowed app a person works in, not a
// background helper.
func TestPlistTemplate(t *testing.T) {
	data, err := os.ReadFile("Info.plist")
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, want := range []string{"@VERSION@", "@BUILD@", "com.gethyperdrop.server-management", "CFBundleURLTypes",
		"<string>hyperdrop-server-management</string>", "<key>CFBundleIconFile</key>", "<string>AppIcon</string>", "hyperdrop-server-management"} {
		if !strings.Contains(s, want) {
			t.Fatalf("Info.plist lacks %q", want)
		}
	}
	for _, refuse := range []string{"HDExtension", "@PROTOCOL@", "ext.server-management", "LSUIElement"} {
		if strings.Contains(s, refuse) {
			t.Fatalf("Info.plist carries %q: Server Management is a standalone app that shows in the Dock", refuse)
		}
	}
	if _, err := os.Stat("AppIcon.icns"); err != nil {
		t.Fatalf("AppIcon.icns, which the build script copies into the bundle, is missing: %v", err)
	}
}
