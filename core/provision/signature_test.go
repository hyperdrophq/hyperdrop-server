package provision

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An override's signature sits beside it; without one the located binary is
// refused by name rather than sent to be refused by the box.
func TestLocateServerSignatureReadsTheOverridesSibling(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "hyperdrop-server")
	os.WriteFile(bin, []byte("bin"), 0o755)
	env := func(k string) string {
		if k == "HYPERDROP_SERVER_BIN_AMD64" {
			return bin
		}
		return ""
	}
	if _, err := LocateServerSignature(env, "amd64", nil); err == nil || !strings.Contains(err.Error(), bin+".sig") {
		t.Fatalf("no signature: %v", err)
	}
	os.WriteFile(bin+".sig", []byte("sig"), 0o644)
	if sig, err := LocateServerSignature(env, "amd64", nil); err != nil || string(sig) != "sig" {
		t.Fatalf("signature = %q, %v", sig, err)
	}
}

// A binary built from source needs the release key, which only the release
// Mac holds; without it the refusal names where the key would be.
func TestSigningFromSourceNeedsTheReleaseKey(t *testing.T) {
	env := func(k string) string {
		if k == "HYPERDROP_SERVER_SIGNING_KEY" {
			return filepath.Join(t.TempDir(), "absent.key")
		}
		return ""
	}
	if _, err := SignServerBinary(env, t.TempDir(), "amd64", []byte("x")); err == nil ||
		!strings.Contains(err.Error(), "signing key") {
		t.Fatalf("no key: %v", err)
	}
}
