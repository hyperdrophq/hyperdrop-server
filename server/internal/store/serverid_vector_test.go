package store

import (
	"os"
	"path/filepath"
	"testing"
)

// The fixed vector the CLIENT also pins (core/provision/reset2fa_test.go):
// secret bytes 0x01..0x20 derive this id. The 2FA-reset-over-SSH flow
// recomputes ServerID client-side from the volume secret to verify it is
// talking to the right box, so the two derivations must never drift; if this
// test moves, the client's DeriveServerID must move with it.
func TestServerIDDerivationVector(t *testing.T) {
	dir := t.TempDir()
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	if err := os.WriteFile(filepath.Join(dir, "secret"), secret, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.ServerID(); got != "9fd50944021c8ecb" {
		t.Fatalf("ServerID = %q, want the pinned vector 9fd50944021c8ecb", got)
	}
}
