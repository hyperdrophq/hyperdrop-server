package users

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func loadTestManager(t *testing.T) *Manager {
	t.Helper()
	m, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := m.EnsureAdmin("", "admin-pw"); err != nil {
		t.Fatal(err)
	}
	return m
}

// A cached user is handed out as a COPY. Callers mutate what Get returns in
// place: a token's LastUsedAt is stamped on use, and a revoke filters Tokens
// through Tokens[:0]. Sharing the backing array would let a read corrupt the
// cache for every later reader.
func TestGetHandsOutACopyNotTheCachedUser(t *testing.T) {
	m := loadTestManager(t)
	if _, err := m.MintToken(DefaultAdminName, "laptop"); err != nil {
		t.Fatal(err)
	}
	first, err := m.Get(DefaultAdminName)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Tokens) == 0 {
		t.Fatal("no token to mutate")
	}
	// Mutate everything a caller can reach through the value it was given.
	first.Tokens[0].Label = "clobbered"
	first.Tokens = first.Tokens[:0]
	first.Username = "someone-else"

	second, err := m.Get(DefaultAdminName)
	if err != nil {
		t.Fatal(err)
	}
	if second.Username != DefaultAdminName {
		t.Errorf("username = %q, the cache was mutated through a caller's copy", second.Username)
	}
	if len(second.Tokens) != 1 {
		t.Fatalf("tokens = %d, want 1: the cached slice was shared", len(second.Tokens))
	}
	if second.Tokens[0].Label != "laptop" {
		t.Errorf("label = %q, the cached token was written through", second.Tokens[0].Label)
	}
}

// The second factor hangs off a pointer with its own slice, so it needs the
// same treatment as Tokens. Driven through the Manager rather than by hand,
// since there is no public setter.
func TestGetCopiesTheSecondFactor(t *testing.T) {
	m := loadTestManager(t)
	m.mu.Lock()
	u, err := m.read(DefaultAdminName)
	if err != nil {
		m.mu.Unlock()
		t.Fatal(err)
	}
	u.TwoFactor = &TwoFactor{Secret: "S", RecoveryCodes: []string{"a", "b"}}
	err = m.write(u)
	m.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.Get(DefaultAdminName)
	if err != nil {
		t.Fatal(err)
	}
	if got.TwoFactor == nil {
		t.Fatal("second factor did not persist")
	}
	got.TwoFactor.Secret = "clobbered"
	got.TwoFactor.RecoveryCodes[0] = "clobbered"

	again, err := m.Get(DefaultAdminName)
	if err != nil {
		t.Fatal(err)
	}
	if again.TwoFactor.Secret != "S" {
		t.Errorf("secret = %q, written through the cached pointer", again.TwoFactor.Secret)
	}
	if again.TwoFactor.RecoveryCodes[0] != "a" {
		t.Errorf("recovery code = %q, written through the cached slice", again.TwoFactor.RecoveryCodes[0])
	}
}

// A write must be visible to the next read, or the cache is a correctness bug
// rather than a speed-up.
func TestAWriteIsVisibleToTheNextRead(t *testing.T) {
	m := loadTestManager(t)
	if _, err := m.Get(DefaultAdminName); err != nil { // prime the cache
		t.Fatal(err)
	}
	if _, err := m.MintToken(DefaultAdminName, "phone"); err != nil {
		t.Fatal(err)
	}
	got, err := m.Get(DefaultAdminName)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Tokens) != 1 || got.Tokens[0].Label != "phone" {
		t.Fatalf("tokens = %+v, the cache served a stale user", got.Tokens)
	}
}

// A deleted user must not be served from the cache.
func TestDeleteEvictsTheCachedUser(t *testing.T) {
	m := loadTestManager(t)
	if _, err := m.Create("bob", "bob-password", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get("bob"); err != nil { // prime
		t.Fatal(err)
	}
	if err := m.Delete("bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get("bob"); err == nil {
		t.Fatal("a deleted user was served from the cache")
	}
}

// ReplaceAll swaps the whole account set, so every cached parse is about a
// user that may no longer exist.
func TestReplaceAllClearsTheCache(t *testing.T) {
	m := loadTestManager(t)
	if _, err := m.Get(DefaultAdminName); err != nil { // prime
		t.Fatal(err)
	}
	if err := m.ReplaceAll([]User{{
		Username: "carol", Role: RoleAdmin, PasswordHash: "x", CreatedAt: time.Now().UTC(),
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get(DefaultAdminName); err == nil {
		t.Fatal("an account replaced away was still served from the cache")
	}
	if _, err := m.Get("carol"); err != nil {
		t.Fatalf("the incoming account is missing: %v", err)
	}
}

// A user file this process never wrote is still read from disk once, so a
// Manager constructed over an existing directory sees what is there.
func TestAnUncachedUserIsReadFromDisk(t *testing.T) {
	dir := t.TempDir()
	m, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.EnsureAdmin("", "pw"); err != nil {
		t.Fatal(err)
	}
	// A second Manager over the same directory starts with an empty cache.
	m2, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m2.Get(DefaultAdminName); err != nil {
		t.Fatalf("admin not found by a freshly loaded manager: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, DefaultAdminName+".json")); err != nil {
		t.Fatal(err)
	}
}
