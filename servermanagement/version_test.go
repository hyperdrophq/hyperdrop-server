package servermanagement

import (
	"os"
	"regexp"
	"testing"
)

func TestIdentityConstants(t *testing.T) {
	if ID != "server-management" || BundleID != "com.gethyperdrop.server-management" || Scheme != "hyperdrop-server-management" {
		t.Fatalf("id %q bundle %q scheme %q", ID, BundleID, Scheme)
	}
	// The exact numbers are the release guard's to check against the published
	// manifest (TestWebsiteReleaseMatchesServerManagement); here only their shape.
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(Version) || Build < 1 {
		t.Fatalf("version %s build %d", Version, Build)
	}
	if _, err := os.Stat("extension.json"); err == nil {
		t.Fatal("Server Management is not an extension; extension.json must not exist")
	}
}
