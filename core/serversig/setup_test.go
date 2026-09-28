package serversig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// setupVectorSig is the shared Server Management test vector: the signature file
// SignSetup writes with vectorSeed over setupVectorArchive, named
// setupVectorName, build setupVectorBuild. servermanagement/update's
// TestTheCoreSetupVectorVerifies holds the same values.
const (
	setupVectorName  = "HyperDropServerManagement-0.4.0-10-linux-amd64.tar.gz"
	setupVectorBuild = 10
	setupVectorSig   = "cRaHYdWJJy5K/KBtMWX29udRgSoht4+xRkQFU9Wd2b77WDQNuG4Dy1fuvRYEj9VumSm+YvgLm6afOr4XdNbiBQ==\n"
)

var setupVectorArchive = []byte("hyperdrop server setup test archive\n")

func TestTheSetupVectorIsStable(t *testing.T) {
	got, err := SignSetup(ed25519.NewKeyFromSeed(vectorSeed), setupVectorName, setupVectorBuild, setupVectorArchive)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != setupVectorSig {
		t.Fatalf("the Server Management signature format moved; update BOTH vectors:\n%s", got)
	}
}

func TestSetupStatementIsTheFourLines(t *testing.T) {
	st, err := SetupStatement("a.zip", 7, []byte("abc"))
	if err != nil {
		t.Fatal(err)
	}
	want := "hyperdrop-server-management\na.zip\n7\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"
	if st != want {
		t.Fatalf("statement = %q", st)
	}
}

func TestSetupStatementRefusesAMalformedNameOrBuild(t *testing.T) {
	for _, c := range []struct {
		name  string
		build int
	}{{"", 1}, {"a/b.zip", 1}, {`a\b.zip`, 1}, {"a\nb.zip", 1}, {".", 1}, {"..", 1}, {"a.zip", 0}, {"a.zip", -3}} {
		if _, err := SetupStatement(c.name, c.build, []byte("x")); err == nil {
			t.Errorf("signed name %q build %d", c.name, c.build)
		}
	}
}

func TestSignSetupSignsTheStatement(t *testing.T) {
	k := newKey(t)
	archive := []byte("an archive")
	sig, err := SignSetup(k, "a.zip", 3, archive)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil {
		t.Fatal(err)
	}
	st, _ := SetupStatement("a.zip", 3, archive)
	if !ed25519.Verify(k.Public().(ed25519.PublicKey), []byte(st), raw) {
		t.Fatal("the signature does not cover the statement")
	}
	if !bytes.HasSuffix(sig, []byte("\n")) {
		t.Fatal("the signature file ends without a newline")
	}
}

func TestLoadSetupKeyReadsItsOwnFile(t *testing.T) {
	key := newKey(t)
	pemBytes, err := MarshalKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "setup.key")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	env := func(name string) string {
		if name == SetupKeyEnv {
			return path
		}
		return ""
	}
	got, err := LoadSetupKey(env)
	if err != nil || !got.Equal(key) {
		t.Fatalf("LoadSetupKey = %v", err)
	}
	missing := func(name string) string {
		if name == SetupKeyEnv {
			return path + "-missing"
		}
		return ""
	}
	if _, err := LoadSetupKey(missing); err != ErrNoSetupKey {
		t.Fatalf("missing key: %v", err)
	}
	if filepath.Base(DefaultSetupKeyPath()) != "server-management-update-ed25519.key" {
		t.Fatalf("DefaultSetupKeyPath = %s", DefaultSetupKeyPath())
	}
}
