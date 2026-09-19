package dropfs

import (
	"os"
	"path/filepath"
	"testing"
)

// serverIDVector is the id server/internal/store/serverid_vector_test.go
// pins for the secret bytes 1..32 (byte(i+1)): the derivation is a published
// contract shared with every client that stores a ServerID.
const serverIDVector = "9fd50944021c8ecb"

func TestServerIDIsAStableHMACOfTheSecret(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	if err := os.WriteFile(filepath.Join(dir, secretFileName), secret, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.ServerID(); got != serverIDVector {
		t.Fatalf("ServerID = %q, want %q (the derivation is a published contract)", got, serverIDVector)
	}
	if err := f.SetSecret(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if f.ServerID() == serverIDVector {
		t.Fatal("SetSecret must change the id")
	}
	g, err := Open(dir)
	if err != nil || g.ServerID() != f.ServerID() {
		t.Fatalf("SetSecret must persist: %q vs %q, %v", g.ServerID(), f.ServerID(), err)
	}
	if err := f.SetSecret([]byte("short")); err == nil {
		t.Fatal("a short secret must be refused")
	}
}
