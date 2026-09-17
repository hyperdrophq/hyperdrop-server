package users

import (
	"testing"
	"time"
)

// ReplaceAll is the users half of a migration import: the destination must end
// up with exactly the source's accounts, and the throwaway admin it was
// provisioned with must stop working.
func TestReplaceAllDropsTheOldAccountSet(t *testing.T) {
	m, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := m.EnsureAdmin("", "destination-boot-pw"); err != nil {
		t.Fatal(err)
	}
	oldToken, err := m.MintToken(DefaultAdminName, "provisioning")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.UserByToken(oldToken); err != nil {
		t.Fatalf("seeded token should work: %v", err)
	}

	incoming := []User{{
		Username: DefaultAdminName, PasswordHash: "$2a$10$sourcehashsourcehashso",
		Role: RoleAdmin, CreatedAt: time.Now().UTC(),
		Tokens: []Token{{ID: "src", SHA256: TokenHash("hd_u_sourcetoken"), CreatedAt: time.Now().UTC()}},
	}, {
		Username: "alice", PasswordHash: "$2a$10$alicehashalicehashalic",
		Role: RoleUser, CreatedAt: time.Now().UTC(),
	}}
	if err := m.ReplaceAll(incoming); err != nil {
		t.Fatal(err)
	}

	if _, err := m.UserByToken(oldToken); err == nil {
		t.Fatal("the destination's own admin token still authenticates after the import")
	}
	if _, err := m.UserByToken("hd_u_sourcetoken"); err != nil {
		t.Fatalf("the source's device token must keep working: %v", err)
	}
	list, err := m.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("accounts = %d, want 2", len(list))
	}
}

func TestReplaceAllRefusesAnEmptySet(t *testing.T) {
	m, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := m.ReplaceAll(nil); err == nil {
		t.Fatal("ReplaceAll accepted an empty account set")
	}
}
