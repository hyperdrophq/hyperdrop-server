package servermanagement

import (
	"os"
	"strings"
	"testing"
)

func TestBuildScriptsExistAndNameTheBundleLayout(t *testing.T) {
	for _, f := range []string{"build.sh", "release.sh", "bundle.sh", "record-archives.py", "standalone-README.txt", "linux/nfpm.yaml", "linux/hyperdrop-server-management.desktop", "linux/package-notes.py"} {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	// release.sh and build.sh both source bundle.sh, which owns the bundle
	// layout, so the release path is the two files read together.
	rel, _ := os.ReadFile("release.sh")
	bundle, _ := os.ReadFile("bundle.sh")
	if !strings.Contains(string(rel), "bundle.sh") {
		t.Fatal("release.sh does not source bundle.sh")
	}
	release := string(rel) + string(bundle)
	for _, want := range []string{"HyperDropServerManagement-", "website/downloads/server-management/releases.json", "notarytool",
		"-macos.zip", "macos-update", "-management -sign", "record-archives.py", "TestWebsiteReleaseMatchesServerManagement"} {
		if !strings.Contains(release, want) {
			t.Fatalf("release.sh with bundle.sh lacks %q", want)
		}
	}
	build, _ := os.ReadFile("build.sh")
	for _, script := range []string{release, string(build)} {
		for _, gone := range []string{"Contents/Resources/hyperdrop", "hyperdrop-server-linux-", "./cmd/hyperdrop ", "build_linux_servers", "server-management.cli"} {
			if strings.Contains(script, gone) {
				t.Fatalf("a Server Management build script still ships %q: the wizard downloads the server and runs no CLI", gone)
			}
		}
	}
	ext, _ := os.ReadFile("../platforms/macos/extensions/release.sh")
	if strings.Contains(string(ext), "servermanagement") {
		t.Fatal("the extension release script still knows Server Management")
	}
}

// release.sh stages every artifact, signs and records it and runs the
// release guard over the staging copy before anything is copied into
// website/, so a run that fails leaves the site as it was and can run
// again.
func TestTheReleaseCopiesIntoTheSiteOnlyAfterTheGuard(t *testing.T) {
	rel, err := os.ReadFile("release.sh")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(rel), "\n")
	guard := -1
	for i, l := range lines {
		if strings.Contains(l, "HYPERDROP_SERVER_MANAGEMENT_RELEASE_SITE=") && strings.Contains(l, "TestWebsiteReleaseMatchesServerManagement") {
			guard = i
		}
	}
	if guard < 0 {
		t.Fatal("release.sh does not run the release guard over its staging copy (HYPERDROP_SERVER_MANAGEMENT_RELEASE_SITE)")
	}
	for i, l := range lines {
		f := strings.Fields(strings.TrimSpace(l))
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		writes := (f[0] == "cp" || f[0] == "ditto" || f[0] == "zip") && strings.Contains(f[len(f)-1], "$SITE")
		writes = writes || strings.Contains(l, `-sign "$SITE`) || strings.Contains(l, `record-archives.py" "$SITE"`)
		if writes && i < guard {
			t.Errorf("release.sh line %d writes into the site before the guard: %s", i+1, strings.TrimSpace(l))
		}
	}
}

// The Windows and Linux archives open the wizard in a window: release.sh
// builds them without the nowebview tag, which would leave only the
// browser.
func TestTheStandaloneArchivesAreWindowed(t *testing.T) {
	rel, err := os.ReadFile("release.sh")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rel), "nowebview") {
		t.Fatal("release.sh builds a standalone archive with -tags nowebview, which never opens a window")
	}
}

// Every program of the Windows and Linux downloads is built by
// build-program.sh, the script anyone with the source runs to get the same
// bytes: a second build line in release.sh would be a program nobody can
// rebuild.
func TestEveryStandaloneProgramIsTheReproducibleBuild(t *testing.T) {
	rel, err := os.ReadFile("release.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rel), "build-program.sh") {
		t.Fatal("release.sh does not build through build-program.sh")
	}
	lines := strings.Split(string(rel), "\n")
	for i, l := range lines {
		if !strings.Contains(l, "CGO_ENABLED=0") {
			continue
		}
		stmt := l
		for j := i; strings.HasSuffix(strings.TrimSpace(lines[j]), "\\") && j+1 < len(lines); j++ {
			stmt += lines[j+1]
		}
		if strings.Contains(stmt, "go build") {
			t.Errorf("release.sh line %d builds a program without cgo itself: %s", i+1, strings.TrimSpace(l))
		}
	}
}
