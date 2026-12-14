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

// managementVectorSig is the shared Server Management test vector: the signature file
// SignManagement writes with vectorSeed over managementVectorArchive, named
// managementVectorName, build managementVectorBuild. servermanagement/update's
// TestTheCoreManagementVectorVerifies holds the same values.
const (
	managementVectorName  = "HyperDropServerManagement-1.0.0-1-linux-amd64.tar.gz"
	managementVectorBuild = 1
	managementVectorSig   = "kjRcz8jpzpGqX8kG9vF79Xda7MyP6u6VjEUp/8sGR1FxqZWjsRrqR9Z28rfIov9m5v/nVE53kzOy8lnLVON0Bg==\n"
)

var managementVectorArchive = []byte("hyperdrop server management test archive\n")

func TestTheManagementVectorIsStable(t *testing.T) {
	got, err := SignManagement(ed25519.NewKeyFromSeed(vectorSeed), managementVectorName, managementVectorBuild, managementVectorArchive)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != managementVectorSig {
		t.Fatalf("the Server Management signature format moved; update BOTH vectors:\n%s", got)
	}
}

func TestManagementStatementIsTheFourLines(t *testing.T) {
	st, err := ManagementStatement("a.zip", 7, []byte("abc"))
	if err != nil {
		t.Fatal(err)
	}
	want := "hyperdrop-server-management\na.zip\n7\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"
	if st != want {
		t.Fatalf("statement = %q", st)
	}
}

func TestManagementStatementRefusesAMalformedNameOrBuild(t *testing.T) {
	for _, c := range []struct {
		name  string
		build int
	}{{"", 1}, {"a/b.zip", 1}, {`a\b.zip`, 1}, {"a\nb.zip", 1}, {".", 1}, {"..", 1}, {"a.zip", 0}, {"a.zip", -3}} {
		if _, err := ManagementStatement(c.name, c.build, []byte("x")); err == nil {
			t.Errorf("signed name %q build %d", c.name, c.build)
		}
	}
}

func TestSignManagementSignsTheStatement(t *testing.T) {
	k := newKey(t)
	archive := []byte("an archive")
	sig, err := SignManagement(k, "a.zip", 3, archive)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil {
		t.Fatal(err)
	}
	st, _ := ManagementStatement("a.zip", 3, archive)
	if !ed25519.Verify(k.Public().(ed25519.PublicKey), []byte(st), raw) {
		t.Fatal("the signature does not cover the statement")
	}
	if !bytes.HasSuffix(sig, []byte("\n")) {
		t.Fatal("the signature file ends without a newline")
	}
}

func TestLoadManagementKeyReadsItsOwnFile(t *testing.T) {
	key := newKey(t)
	pemBytes, err := MarshalKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "management.key")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	env := func(name string) string {
		if name == ManagementKeyEnv {
			return path
		}
		return ""
	}
	got, err := LoadManagementKey(env)
	if err != nil || !got.Equal(key) {
		t.Fatalf("LoadManagementKey = %v", err)
	}
	missing := func(name string) string {
		if name == ManagementKeyEnv {
			return path + "-missing"
		}
		return ""
	}
	if _, err := LoadManagementKey(missing); err != ErrNoManagementKey {
		t.Fatalf("missing key: %v", err)
	}
	if filepath.Base(DefaultManagementKeyPath()) != "server-management-update-ed25519.key" {
		t.Fatalf("DefaultManagementKeyPath = %s", DefaultManagementKeyPath())
	}
}
