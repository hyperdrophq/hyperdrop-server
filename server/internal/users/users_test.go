package users

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func newManager(t *testing.T) *Manager {
	t.Helper()
	m, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func mustCreate(t *testing.T, m *Manager, name string) User {
	t.Helper()
	u, err := m.Create(name, "secret-pw", RoleUser, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestCreateGetList(t *testing.T) {
	m := newManager(t)
	u := mustCreate(t, m, "alice")
	if u.Username != "alice" || u.Role != RoleUser || u.PasswordHash == "" {
		t.Fatalf("unexpected user: %+v", u)
	}
	if u.PasswordHash == "secret-pw" {
		t.Fatal("password stored in the clear")
	}
	got, err := m.Get("alice")
	if err != nil || got.Username != "alice" {
		t.Fatalf("Get: %v %+v", err, got)
	}
	mustCreate(t, m, "bob")
	list, err := m.List()
	if err != nil || len(list) != 2 || list[0].Username != "alice" || list[1].Username != "bob" {
		t.Fatalf("List: %v %+v", err, list)
	}
}

func TestCreateDuplicateAndBadNames(t *testing.T) {
	m := newManager(t)
	mustCreate(t, m, "alice")
	if _, err := m.Create("alice", "x", RoleUser, Settings{}); !errors.Is(err, ErrExists) {
		t.Fatalf("want ErrExists, got %v", err)
	}
	for _, bad := range []string{"", "ab", "Alice", "a b", "a/b", "../x", strings.Repeat("a", 33)} {
		if _, err := m.Create(bad, "x", RoleUser, Settings{}); !errors.Is(err, ErrBadName) {
			t.Fatalf("name %q: want ErrBadName, got %v", bad, err)
		}
	}
	if _, err := m.Get("nope"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("want ErrUserNotFound, got %v", err)
	}
}

func TestAuthenticate(t *testing.T) {
	m := newManager(t)
	mustCreate(t, m, "alice")
	if _, err := m.Authenticate("alice", "secret-pw"); err != nil {
		t.Fatalf("good login failed: %v", err)
	}
	if _, err := m.Authenticate("alice", "wrong"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("want ErrBadCredentials, got %v", err)
	}
	// Unknown user must look exactly like a wrong password.
	if _, err := m.Authenticate("nobody", "x"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("want ErrBadCredentials for unknown user, got %v", err)
	}
}

func TestTokenRoundtripAndReload(t *testing.T) {
	m := newManager(t)
	mustCreate(t, m, "alice")
	raw, err := m.MintToken("alice", "test-device")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, "hd_u_") {
		t.Fatalf("token format: %q", raw)
	}
	u, err := m.UserByToken(raw)
	if err != nil || u.Username != "alice" {
		t.Fatalf("UserByToken: %v %+v", err, u)
	}
	for _, tok := range u.Tokens {
		if tok.SHA256 == raw || strings.Contains(tok.SHA256, raw) {
			t.Fatal("raw token persisted")
		}
	}
	// A fresh Manager over the same dir must still resolve the token.
	m2, err := Load(m.dir)
	if err != nil {
		t.Fatal(err)
	}
	if u, err := m2.UserByToken(raw); err != nil || u.Username != "alice" {
		t.Fatalf("after reload: %v %+v", err, u)
	}
	if _, err := m.UserByToken("hd_u_bogus"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("bogus token: want ErrBadCredentials, got %v", err)
	}
}

func TestSetPasswordRevokesTokens(t *testing.T) {
	m := newManager(t)
	mustCreate(t, m, "alice")
	raw, _ := m.MintToken("alice", "")
	if err := m.SetPassword("alice", "newpw"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UserByToken(raw); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("old token must be dead, got %v", err)
	}
	if _, err := m.Authenticate("alice", "newpw"); err != nil {
		t.Fatalf("new password rejected: %v", err)
	}
}

func TestRevokeToken(t *testing.T) {
	m := newManager(t)
	mustCreate(t, m, "alice")
	raw, _ := m.MintToken("alice", "")
	u, _ := m.Get("alice")
	if len(u.Tokens) != 1 {
		t.Fatalf("want 1 token, got %d", len(u.Tokens))
	}
	if err := m.RevokeToken("alice", u.Tokens[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UserByToken(raw); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("revoked token still works: %v", err)
	}
}

func TestUpdateSettings(t *testing.T) {
	m := newManager(t)
	mustCreate(t, m, "alice")
	q, ms, ttl := int64(1<<30), int64(1<<20), int64(3600)
	yes := true
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	u, err := m.Update("alice", Settings{QuotaBytes: &q, MaxDropBytes: &ms,
		MaxDropTTLSeconds: &ttl, NoEmbed: &yes, AccountExpiresAt: &exp})
	if err != nil {
		t.Fatal(err)
	}
	if u.QuotaBytes != q || u.MaxDropBytes != ms || u.MaxDropTTLSeconds != ttl ||
		!u.NoEmbed || u.AccountExpiresAt == nil || !u.AccountExpiresAt.Equal(exp) {
		t.Fatalf("update lost fields: %+v", u)
	}
	// nil pointers leave values untouched; ClearAccountExpiry drops the date.
	u, err = m.Update("alice", Settings{ClearAccountExpiry: true})
	if err != nil {
		t.Fatal(err)
	}
	if u.QuotaBytes != q || u.AccountExpiresAt != nil {
		t.Fatalf("clear/keep wrong: %+v", u)
	}
}

func TestInactiveUsers(t *testing.T) {
	m := newManager(t)
	mustCreate(t, m, "alice")
	raw, _ := m.MintToken("alice", "")
	yes := true
	if _, err := m.Update("alice", Settings{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Authenticate("alice", "secret-pw"); !errors.Is(err, ErrInactive) {
		t.Fatalf("disabled login: want ErrInactive, got %v", err)
	}
	if _, err := m.UserByToken(raw); !errors.Is(err, ErrInactive) {
		t.Fatalf("disabled token: want ErrInactive, got %v", err)
	}
	no := false
	if _, err := m.Update("alice", Settings{Disabled: &no}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UserByToken(raw); err != nil {
		t.Fatalf("re-enabled token must work: %v", err)
	}
	// Account expiry in the past behaves the same as disabled.
	past := time.Now().Add(-time.Minute)
	if _, err := m.Update("alice", Settings{AccountExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UserByToken(raw); !errors.Is(err, ErrInactive) {
		t.Fatalf("expired account: want ErrInactive, got %v", err)
	}
}

func TestDelete(t *testing.T) {
	m := newManager(t)
	mustCreate(t, m, "alice")
	raw, _ := m.MintToken("alice", "")
	if err := m.Delete("alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get("alice"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("want ErrUserNotFound, got %v", err)
	}
	if _, err := m.UserByToken(raw); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("deleted user's token must be dead, got %v", err)
	}
	if err := m.Delete("alice"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("double delete: want ErrUserNotFound, got %v", err)
	}
}

func TestEnsureAdmin(t *testing.T) {
	m := newManager(t)
	if err := m.EnsureAdmin("", ""); err == nil {
		t.Fatal("no admin and no password must error")
	}
	if err := m.EnsureAdmin("", "boot-pw"); err != nil {
		t.Fatal(err)
	}
	u, err := m.Get(DefaultAdminName)
	if err != nil || !u.IsAdmin() {
		t.Fatalf("admin missing/wrong role: %v %+v", err, u)
	}
	// Second boot with a DIFFERENT env password: existing account wins.
	if err := m.EnsureAdmin("", "other-pw"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Authenticate(DefaultAdminName, "boot-pw"); err != nil {
		t.Fatalf("original admin password must keep working: %v", err)
	}
	if err := m.EnsureAdmin("", ""); err != nil {
		t.Fatalf("admin exists, empty env must be fine: %v", err)
	}
	// A different NAME on a later boot is no reason to add a second admin.
	if err := m.EnsureAdmin("dana", "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get("dana"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("a second admin was seeded over an existing one: %v", err)
	}
}

func TestEnsureAdminSeedsTheNamedAccount(t *testing.T) {
	m := newManager(t)
	if err := m.EnsureAdmin("Bad Name", "pw"); !errors.Is(err, ErrBadName) {
		t.Fatalf("invalid HYPERDROP_ADMIN_USER: %v", err)
	}
	if err := m.EnsureAdmin("dana", "boot-pw"); err != nil {
		t.Fatal(err)
	}
	u, err := m.Get("dana")
	if err != nil || !u.IsAdmin() {
		t.Fatalf("named admin missing/wrong role: %v %+v", err, u)
	}
	if _, err := m.Get(DefaultAdminName); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("the default name was created beside the named admin: %v", err)
	}
	names, err := m.AdminNames()
	if err != nil || len(names) != 1 || names[0] != "dana" {
		t.Fatalf("AdminNames = %v, %v", names, err)
	}
}

func TestResetAdmin(t *testing.T) {
	m := newManager(t)
	if _, err := m.ResetAdmin("", ""); err == nil {
		t.Fatal("no password must error")
	}
	// No admin at all: the default name is created.
	name, err := m.ResetAdmin("", "pw1")
	if err != nil || name != DefaultAdminName {
		t.Fatalf("ResetAdmin on an empty volume = %q, %v", name, err)
	}
	tok, err := m.MintToken(DefaultAdminName, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	// One admin, no name: that admin's password is replaced and its devices
	// signed out.
	if name, err = m.ResetAdmin("", "pw2"); err != nil || name != DefaultAdminName {
		t.Fatalf("reset sole admin = %q, %v", name, err)
	}
	if _, err := m.Authenticate(DefaultAdminName, "pw2"); err != nil {
		t.Fatalf("new password refused: %v", err)
	}
	if _, err := m.UserByToken(tok); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("token survived the reset: %v", err)
	}
	// A named account that does not exist becomes a second admin.
	if name, err = m.ResetAdmin("dana", "pw3"); err != nil || name != "dana" {
		t.Fatalf("reset new name = %q, %v", name, err)
	}
	if u, err := m.Get("dana"); err != nil || !u.IsAdmin() {
		t.Fatalf("named reset did not create an admin: %v %+v", err, u)
	}
	// Two admins and no name: refused rather than guessed.
	if _, err := m.ResetAdmin("", "pw4"); err == nil || !strings.Contains(err.Error(), "several") {
		t.Fatalf("two admins, no name: %v", err)
	}
	// A plain user's name is refused, not promoted.
	if _, err := m.Create("guest", "g", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ResetAdmin("guest", "pw5"); err == nil {
		t.Fatal("a user account must not be promoted by a password reset")
	}
	if _, err := m.Authenticate("guest", "g"); err != nil {
		t.Fatalf("the refused reset changed the user's password: %v", err)
	}
}

func TestUpdateChangesTheRole(t *testing.T) {
	m := newManager(t)
	if _, err := m.Create("alice", "pw", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	admin := RoleAdmin
	u, err := m.Update("alice", Settings{Role: &admin})
	if err != nil || !u.IsAdmin() {
		t.Fatalf("promote: %v %+v", err, u)
	}
	names, _ := m.AdminNames()
	if len(names) != 1 || names[0] != "alice" {
		t.Fatalf("AdminNames after promote = %v", names)
	}
	user := RoleUser
	if u, err = m.Update("alice", Settings{Role: &user}); err != nil || u.IsAdmin() {
		t.Fatalf("demote: %v %+v", err, u)
	}
	if !ValidRole(RoleAdmin) || !ValidRole(RoleUser) || ValidRole("owner") || ValidRole("") {
		t.Fatal("ValidRole admits a third role")
	}
}

func TestGeneratePassword(t *testing.T) {
	pw := GeneratePassword()
	if len(pw) != 16 {
		t.Fatalf("len %d", len(pw))
	}
	for _, c := range pw {
		if !strings.ContainsRune("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", c) {
			t.Fatalf("unexpected char %q", c)
		}
	}
	if GeneratePassword() == pw {
		t.Fatal("two generated passwords identical")
	}
}
