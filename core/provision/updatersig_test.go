package provision

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/core/pqsig"
)

// The updater hands verify-update the staged signature file byte for byte,
// with a raw ML-DSA signature in it (server/internal/updatesig.Seal), two
// updates in a row under one script.
func TestTheUpdaterHandsOverABinarySignatureWhole(t *testing.T) {
	raw := make([]byte, pqsig.SignatureSize)
	for i := range raw {
		raw[i] = byte(i)
	}
	sig := append([]byte("hyperdrop-server-signature 3\nversion 1.20.0\narch amd64\nsha256 "+strings.Repeat("a", 64)+
		"\nsignature "+strings.Repeat("A", 86)+"==\nmldsa65 3309\n"), raw...)
	keeps := func(version string) string {
		return strings.Replace(fakeServer(version, true), "verify-update) ", "verify-update) cp \"$3\" \"$(dirname \"$0\")/../seen\"; ", 1)
	}
	b := newUpdaterBox(t, keeps("1.20.0"))
	script := updaterScript(t, b.dir)
	for _, next := range []string{"1.20.1", "1.20.2"} {
		b.write("update/staged.sig", string(sig), 0o600)
		b.write("update/staged.bin", keeps(next), 0o600)
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = append(os.Environ(), "PATH="+b.tools+":"+os.Getenv("PATH"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", next, err, out)
		}
		if b.read("bin/hyperdrop-server") != keeps(next) {
			t.Fatalf("%s was not installed", next)
		}
		seen, err := os.ReadFile(filepath.Join(b.dir, "seen"))
		if err != nil || !bytes.Equal(seen, sig) {
			t.Fatalf("%s: verify-update read %d bytes, %v; want the %d staged", next, len(seen), err, len(sig))
		}
		if err := os.Remove(filepath.Join(b.dir, "seen")); err != nil {
			t.Fatal(err)
		}
	}
}
