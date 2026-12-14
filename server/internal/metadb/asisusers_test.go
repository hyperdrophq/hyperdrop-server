package metadb

import "testing"

// The operator subcommands open a volume as is, which may be one an earlier
// build of stamp 1 made and so lack the columns only the serving open adds;
// reading its accounts still works.
func TestAnAsIsOpenOfAnOlderVolumeReadsItsAccounts(t *testing.T) {
	dir, _ := olderVolume(t)
	db, err := OpenAsIs(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.MintToken("alice", "tablet"); err != nil {
		t.Fatal(err)
	}
	u, err := db.User("alice")
	if err != nil {
		t.Fatalf("User on an as-is volume: %v", err)
	}
	if len(u.Tokens) != 1 || u.Tokens[0].ViaToken != "" {
		t.Fatalf("tokens = %+v, want one with no approver", u.Tokens)
	}
	for _, name := range []string{"alice", "root"} {
		a, err := db.User(name)
		if err != nil || a.DisplayName != "" || a.SignInOffAt != nil {
			t.Fatalf("User(%q) = name %q, sign-in off %v, %v", name, a.DisplayName, a.SignInOffAt, err)
		}
	}
	if _, err := db.ResetAdmin("", "a-new-password"); err != nil {
		t.Fatalf("ResetAdmin on an as-is volume: %v", err)
	}
}

// A volume that has sign_in_off_at but not display_name (an earlier build of
// stamp 1) reads every account with its sign-in state kept and no name.
func TestAnAsIsOpenOfAVolumeWithSignInOffButNoNameReadsItsAccounts(t *testing.T) {
	dir, _ := olderVolume(t)
	raw := rawDB(t, dir)
	if _, err := raw.Exec(`ALTER TABLE users ADD COLUMN sign_in_off_at INTEGER`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`UPDATE users SET sign_in_off_at = 1700000000000000000 WHERE username = 'alice'`); err != nil {
		t.Fatal(err)
	}
	db, err := OpenAsIs(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	alice, err := db.User("alice")
	if err != nil || alice.SignInOffAt == nil || alice.DisplayName != "" {
		t.Fatalf("alice = off %v, name %q, %v", alice.SignInOffAt, alice.DisplayName, err)
	}
	root, err := db.User("root")
	if err != nil || root.SignInOffAt != nil || root.DisplayName != "" {
		t.Fatalf("root = off %v, name %q, %v", root.SignInOffAt, root.DisplayName, err)
	}
}
