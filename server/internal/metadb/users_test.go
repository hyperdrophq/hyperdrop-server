package metadb

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func ptr[T any](v T) *T { return &v }

func TestCreateUserStoresSettingsAndRejectsBadNames(t *testing.T) {
	db := openTest(t)
	exp := at.Add(48 * time.Hour)
	u, err := db.CreateUser("alice", "pw", RoleUser, Settings{
		QuotaBytes: ptr(int64(100)), NoEmbed: ptr(true), AccountExpiresAt: &exp, SourceRoots: ptr([]string{"photos", "docs"}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "alice" || u.Role != RoleUser || u.QuotaBytes != 100 || !u.NoEmbed || u.PasswordHash == "" || u.PasswordHash == "pw" {
		t.Fatalf("created user = %+v", u)
	}
	if u.AccountExpiresAt == nil || !u.AccountExpiresAt.Equal(exp) || len(u.SourceRoots) != 2 {
		t.Fatalf("expiry/roots not stored: %+v", u)
	}
	got, err := db.User("alice")
	if err != nil || got.QuotaBytes != 100 || len(got.SourceRoots) != 2 || got.SourceRoots[0] != "docs" {
		t.Fatalf("User() = %+v, %v (roots come back sorted)", got, err)
	}
	if _, err := db.CreateUser("alice", "pw", RoleUser, Settings{}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate: err = %v, want ErrExists", err)
	}
	for _, bad := range []string{"ab", "Alice", "a b", "toolongtoolongtoolongtoolongtoolong"} {
		if _, err := db.CreateUser(bad, "pw", RoleUser, Settings{}); !errors.Is(err, ErrBadName) {
			t.Errorf("%q: err = %v, want ErrBadName", bad, err)
		}
	}
	if _, err := db.User("nobody"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("missing: err = %v", err)
	}
}

func TestUpdateUserAppliesOnlyPointersAndClearsExpiry(t *testing.T) {
	db := openTest(t)
	exp := at.Add(time.Hour)
	if _, err := db.CreateUser("alice", "pw", RoleUser, Settings{QuotaBytes: ptr(int64(5)), AccountExpiresAt: &exp}); err != nil {
		t.Fatal(err)
	}
	u, err := db.UpdateUser("alice", Settings{Role: ptr(RoleAdmin), Disabled: ptr(true)})
	if err != nil || u.Role != RoleAdmin || !u.Disabled || u.QuotaBytes != 5 || u.AccountExpiresAt == nil {
		t.Fatalf("partial update: %+v, %v", u, err)
	}
	u, err = db.UpdateUser("alice", Settings{ClearAccountExpiry: true, SourceRoots: ptr([]string{})})
	if err != nil || u.AccountExpiresAt != nil || len(u.SourceRoots) != 0 {
		t.Fatalf("clear: %+v, %v", u, err)
	}
	if !u.Active(at) {
		// disabled is still true
	} else {
		t.Fatal("a disabled account must not be active")
	}
}

func TestUsersAreSortedAndDeleteIsRefusedWhileDropsExist(t *testing.T) {
	db := openTest(t)
	for _, n := range []string{"carol", "alice", "bob"} {
		if _, err := db.CreateUser(n, "pw", RoleUser, Settings{}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := db.Users()
	if err != nil || len(list) != 3 || list[0].Username != "alice" || list[2].Username != "carol" {
		t.Fatalf("Users() = %v, %v", list, err)
	}
	seedDrop(t, db, "abcdefghjk", "bob")
	if err := db.DeleteUser("bob"); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete owner of drops: err = %v, want ErrConflict", err)
	}
	if err := db.DeleteUser("carol"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.User("carol"); !errors.Is(err, ErrUserNotFound) {
		t.Fatal("carol still exists")
	}
	if err := db.DeleteUser("carol"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestEnsureAdminCreatesOnceAndResetAdminFollowsTheRules(t *testing.T) {
	db := openTest(t)
	if err := db.EnsureAdmin("", ""); err == nil {
		t.Fatal("EnsureAdmin with no password on an empty volume must fail")
	}
	if err := db.EnsureAdmin("", "secret"); err != nil {
		t.Fatal(err)
	}
	names, _ := db.AdminNames()
	if len(names) != 1 || names[0] != DefaultAdminName {
		t.Fatalf("AdminNames = %v", names)
	}
	if err := db.EnsureAdmin("other", "x"); err != nil {
		t.Fatal("EnsureAdmin must be a no-op once an admin exists")
	}
	if _, err := db.User("other"); !errors.Is(err, ErrUserNotFound) {
		t.Fatal("EnsureAdmin created a second admin")
	}
	if _, err := db.ResetAdmin("", ""); err == nil {
		t.Fatal("ResetAdmin without a password must fail")
	}
	name, err := db.ResetAdmin("", "newpw")
	if err != nil || name != DefaultAdminName {
		t.Fatalf("ResetAdmin single admin: %q, %v", name, err)
	}
	u, err := db.User(DefaultAdminName)
	if err != nil {
		t.Fatal(err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte("newpw")); err != nil {
		t.Fatalf("new password rejected: %v", err)
	}
	if _, err := db.CreateUser("bob", "pw", RoleUser, Settings{}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ResetAdmin("bob", "x"); err == nil {
		t.Fatal("resetting a non-admin must be refused")
	}
	name, err = db.ResetAdmin("fresh", "x")
	if err != nil || name != "fresh" {
		t.Fatalf("ResetAdmin new name: %q, %v", name, err)
	}
	if _, err = db.ResetAdmin("", "x"); err == nil {
		t.Fatal("two admins and no name must be refused")
	}
}
