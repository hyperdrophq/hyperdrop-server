package users

import (
	"errors"
	"testing"
	"time"
)

// login runs Authenticate and MintToken as two separate critical sections,
// so a password change slotting between them used to mint a still-valid
// token for a caller who authenticated with the OLD password — the one the
// change exists to lock out. The mint must re-check that the password that
// authorized it is still the password.
func TestAMintCannotOutliveThePasswordThatAuthorizedIt(t *testing.T) {
	m, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Create("alice", "old-pass", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	u, err := m.Authenticate("alice", "old-pass")
	if err != nil {
		t.Fatal(err)
	}
	// The password changes between the authenticate and the mint.
	if err := m.SetPassword("alice", "new-pass"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.MintTokenIfPasswordIs("alice", "laptop", u.PasswordHash, "", time.Now()); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("mint under a replaced password = %v, want ErrBadCredentials", err)
	}
	// The ordinary path still works.
	u2, err := m.Authenticate("alice", "new-pass")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := m.MintTokenIfPasswordIs("alice", "laptop", u2.PasswordHash, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.UserByToken(tok); err != nil {
		t.Fatalf("freshly minted token refused: %v", err)
	}
}
