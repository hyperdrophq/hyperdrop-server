package update

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The bundle's version and build are the top-level CFBundleShortVersionString
// and CFBundleVersion of the Info.plist bundle.sh writes; a key inside a
// nested dict is not taken for them.
func TestPlistRelease(t *testing.T) {
	v, b, err := plistRelease([]byte(infoPlist(t, "0.4.1", 12)))
	if err != nil || v != "0.4.1" || b != 12 {
		t.Fatalf("%q %d %v", v, b, err)
	}
	nested := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Nested</key><dict><key>CFBundleVersion</key><string>99</string></dict>
<key>CFBundleShortVersionString</key><string>0.4.0</string>
<key>CFBundleVersion</key><string>10</string>
</dict></plist>`
	if v, b, err := plistRelease([]byte(nested)); err != nil || v != "0.4.0" || b != 10 {
		t.Fatalf("nested: %q %d %v", v, b, err)
	}
	for label, bad := range map[string]string{
		"not a plist":   "not a plist",
		"no build":      `<plist><dict><key>CFBundleShortVersionString</key><string>0.4.0</string></dict></plist>`,
		"a word build":  `<plist><dict><key>CFBundleShortVersionString</key><string>0.4.0</string><key>CFBundleVersion</key><string>ten</string></dict></plist>`,
		"a zero build":  `<plist><dict><key>CFBundleShortVersionString</key><string>0.4.0</string><key>CFBundleVersion</key><string>0</string></dict></plist>`,
		"a bad version": `<plist><dict><key>CFBundleShortVersionString</key><string>0.4</string><key>CFBundleVersion</key><string>10</string></dict></plist>`,
		"only nested":   `<plist><dict><key>N</key><dict><key>CFBundleShortVersionString</key><string>0.4.0</string><key>CFBundleVersion</key><string>10</string></dict></dict></plist>`,
	} {
		if _, _, err := plistRelease([]byte(bad)); err == nil {
			t.Errorf("%s: read", label)
		}
	}
}

// --version prints "<version> <build>"; anything else is unreadable.
func TestParseVersionOutput(t *testing.T) {
	if v, b, err := parseVersionOutput([]byte("0.4.1 12\n")); err != nil || v != "0.4.1" || b != 12 {
		t.Fatalf("%q %d %v", v, b, err)
	}
	for _, bad := range []string{"", "0.4.1", "0.4.1 x", "0.4.1 0", "0.4 12", "0.4.1 12 extra", "Usage: hyperdrop-server-management\n"} {
		if _, _, err := parseVersionOutput([]byte(bad)); err == nil {
			t.Errorf("%q: read", bad)
		}
	}
}

// versionOf runs the program with --version and reads its answer, and a
// program that fails or does not answer within versionTimeout is
// unreadable.
func TestVersionOfRunsTheProgram(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake programs are shell scripts")
	}
	dir := t.TempDir()
	script := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ok := script("ok", `[ "$1" = --version ] && [ $# -eq 1 ] || exit 3; echo "0.4.1 12"`)
	if v, b, err := versionOf(ok); err != nil || v != "0.4.1" || b != 12 {
		t.Fatalf("%q %d %v", v, b, err)
	}
	if _, _, err := versionOf(script("fails", `echo "0.4.1 12"; exit 1`)); err == nil {
		t.Fatal("a failing program was read")
	}
	if _, _, err := versionOf(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing program was read")
	}
	versionTimeout = 200 * time.Millisecond
	defer func() { versionTimeout = VersionTimeout }()
	start := time.Now()
	_, _, err := versionOf(script("hangs", `sleep 30 & wait`))
	if err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("a hanging program: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("waited %v", d)
	}
}
