package metadb

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

func tokenRows(t *testing.T, db *DB, name string) (n int) {
	t.Helper()
	err := db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM tokens WHERE username = ?`, name).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSignInOffDeletesTokensAndKeepsLinks(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	if _, err := db.MintToken("alice", "phone"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintWebSession("alice", "browser", false, at); err != nil {
		t.Fatal(err)
	}
	share := mustShare(t, db, CreateOptions{Name: "a", Owner: "alice"})
	if n := tokenRows(t, db, "alice"); n != 2 {
		t.Fatalf("tokens before = %d, want 2", n)
	}
	if err := db.SetSignInOff("alice", true, at); err != nil {
		t.Fatal(err)
	}
	if n := tokenRows(t, db, "alice"); n != 0 {
		t.Fatalf("tokens after = %d, want 0", n)
	}
	u, err := db.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	if !u.Active(at) || u.CanSignIn(at) || u.SignInOffAt == nil || !u.SignInOffAt.Equal(at) {
		t.Fatalf("Active %v, CanSignIn %v, SignInOffAt %v", u.Active(at), u.CanSignIn(at), u.SignInOffAt)
	}
	if u.PasswordHash != ProviderPasswordMarker {
		t.Fatalf("password hash = %q, want the marker", u.PasswordHash)
	}
	if _, err := db.Share(share.ID); err != nil {
		t.Fatalf("the share is gone: %v", err)
	}
}

func TestSignInOffRefusesEveryMint(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	if _, err := db.MintToken("alice", "phone"); err != nil {
		t.Fatal(err)
	}
	approver := tokenByLabel(t, db, "phone")
	invite, err := db.MintInvite("alice")
	if err != nil {
		t.Fatal(err)
	}
	link, secret, err := db.MintDeviceLink("alice", approver.ID, "m", false, at)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := db.ClaimDeviceLink(secret, "Pixel", "android", "m", at)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ApproveDeviceLink("alice", approver.ID, link.ID, claim.Number, at); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSignInOff("alice", true, at); err != nil {
		t.Fatal(err)
	}

	refused := func(err error) bool {
		return errors.Is(err, ErrSignInOff) || errors.Is(err, ErrBadCredentials) ||
			errors.Is(err, ErrInviteInvalid) || errors.Is(err, ErrDeviceLinkInvalid)
	}
	for name, err := range map[string]error{
		"MintToken":          func() error { _, e := db.MintToken("alice", "x"); return e }(),
		"MintTokenCreatedAt": func() error { _, e := db.MintTokenCreatedAt("alice", "x", at); return e }(),
		"MintWebSession":     func() error { _, e := db.MintWebSession("alice", "x", false, at); return e }(),
		"MintInvite":         func() error { _, e := db.MintInvite("alice"); return e }(),
		"SpendInvite":        func() error { _, _, e := db.SpendInvite(invite, "x", at); return e }(),
		"SpendDeviceLink": func() error {
			_, _, _, e := db.SpendDeviceLink(claim.ClaimID, claim.PollSecret, at)
			return e
		}(),
		"SetPassword": db.SetPassword("alice", "a-fine-password"),
		"SetPasswordMintingToken": func() error {
			_, e := db.SetPasswordMintingToken("alice", "a-fine-password", "x", at)
			return e
		}(),
		"SetPasswordMintingWebSession": func() error {
			_, e := db.SetPasswordMintingWebSession("alice", "a-fine-password", "x", false, at, at)
			return e
		}(),
		"Authenticate": func() error { _, e := db.Authenticate("alice", "pw"); return e }(),
	} {
		if !refused(err) {
			t.Errorf("%s: err = %v, want a refusal", name, err)
		}
	}
	// The mints that reach the token insert answer ErrSignInOff itself.
	for name, err := range map[string]error{
		"MintToken":      func() error { _, e := db.MintToken("alice", "x"); return e }(),
		"MintWebSession": func() error { _, e := db.MintWebSession("alice", "x", false, at); return e }(),
		"MintInvite":     func() error { _, e := db.MintInvite("alice"); return e }(),
	} {
		if !errors.Is(err, ErrSignInOff) {
			t.Errorf("%s: err = %v, want ErrSignInOff", name, err)
		}
	}
	if n := tokenRows(t, db, "alice"); n != 0 {
		t.Fatalf("a refused mint left %d tokens", n)
	}
}

func TestSignInOffRefusesWhatARowAlreadyInPlaceWouldMint(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	if err := db.SetSignInOff("alice", true, at); err != nil {
		t.Fatal(err)
	}
	// The rows below stand for state left in place after sign-in went off.
	execRaw(t, db, `UPDATE users SET invite_hash = ?, invite_expires_at = ? WHERE username = 'alice'`,
		TokenHash("hd_i_planted"), toNS(at.Add(time.Hour)))
	execRaw(t, db, `INSERT INTO tokens(id, username, sha256, label, created_at) VALUES('apv', 'alice', 'h-apv', 'phone', 1)`)

	if _, _, err := db.SpendInvite("hd_i_planted", "x", at); !errors.Is(err, ErrSignInOff) {
		t.Fatalf("SpendInvite: err = %v, want ErrSignInOff", err)
	}
	if _, _, err := db.MintWebSessionApprovedBy("alice", "apv", "x", at); !errors.Is(err, ErrSignInOff) {
		t.Fatalf("MintWebSessionApprovedBy: err = %v, want ErrSignInOff", err)
	}
	if _, _, err := db.MintDesktopSignIn("alice", "apv", "Mac", "macos", "m", at); !errors.Is(err, ErrSignInOff) {
		t.Fatalf("MintDesktopSignIn: err = %v, want ErrSignInOff", err)
	}
	execRaw(t, db, `INSERT INTO device_links(id, username, minted_by_token, secret_hash, minted_addr, state, expires_at,
		window_ends_at, created_at, claim_id, claim_poll_hash, claim_label, claim_platform)
		VALUES('lnk', 'alice', 'apv', 's-hash', 'm', 'approved', ?, ?, 1, 'clm', ?, 'Pixel', 'android')`,
		toNS(at.Add(time.Hour)), toNS(at.Add(time.Hour)), TokenHash("poll"))
	if _, _, _, err := db.SpendDeviceLink("clm", "poll", at); !errors.Is(err, ErrSignInOff) {
		t.Fatalf("SpendDeviceLink: err = %v, want ErrSignInOff", err)
	}
	if n := tokenRows(t, db, "alice"); n != 1 {
		t.Fatalf("a refused mint left %d tokens besides the planted one", n-1)
	}
}

func TestAnAdminWithoutAPasswordDoesNotCountAsAbleToSignIn(t *testing.T) {
	db := openTest(t)
	for _, n := range []string{"boss", "deputy"} {
		if _, _, err := db.CreateUser(n, "a-fine-password", RoleAdmin, Settings{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetSignInOff("boss", true, at); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSignInOff("deputy", true, at); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("boss holds only the marker: err = %v, want ErrLastAdmin", err)
	}
	// Turned back on without a password, boss would be an administrator with
	// none: refused, and boss stays off.
	if err := db.SetSignInOff("boss", false, at); !errors.Is(err, ErrProviderBound) {
		t.Fatalf("boss back on without a password: err = %v, want ErrProviderBound", err)
	}
	if u, err := db.User("boss"); err != nil || u.SignInOffAt == nil {
		t.Fatalf("boss = off %v, %v; want still off", u.SignInOffAt, err)
	}
	on, pw := false, "another-password"
	if _, err := db.UpdateUser("boss", Settings{SignInOff: &on, Password: &pw}); err != nil {
		t.Fatalf("boss back on with a password: %v", err)
	}
	if err := db.SetSignInOff("deputy", true, at); err != nil {
		t.Fatalf("boss has a password again: %v", err)
	}

	// An administrator whose row holds the marker with its sign-in on does
	// not count either.
	if _, _, err := db.CreateUser("third", "a-fine-password", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	execRaw(t, db, `UPDATE users SET password_hash = ? WHERE username = 'boss'`, ProviderPasswordMarker)
	if err := db.SetSignInOff("third", true, at); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("boss holds only the marker again: err = %v, want ErrLastAdmin", err)
	}
}

// A sign-in state an edit judged unchanged is refused ErrStepUpRequired
// when the row has moved by the write, and applies when it has not.
func TestAnUnsteppedSignInStateMustBeTheRows(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	off := true
	if _, err := db.UpdateUser("alice", Settings{SignInOff: &off, SignInOffUnstepped: true}); !errors.Is(err, ErrStepUpRequired) {
		t.Fatalf("an unstepped turn-off of an account that is on: err = %v, want ErrStepUpRequired", err)
	}
	if u, _ := db.User("alice"); u.SignInOffAt != nil {
		t.Fatal("the refused edit turned alice off")
	}
	if err := db.SetSignInOff("alice", true, at); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateUser("alice", Settings{SignInOff: &off, SignInOffUnstepped: true}); err != nil {
		t.Fatalf("an unstepped turn-off of an account already off: %v", err)
	}
}

func mintedToken(t *testing.T, db *DB, name string) string {
	t.Helper()
	if _, err := db.MintToken(name, "phone"); err != nil {
		t.Fatal(err)
	}
	u, err := db.User(name)
	if err != nil || len(u.Tokens) != 1 {
		t.Fatalf("tokens %+v, %v", u.Tokens, err)
	}
	return u.Tokens[0].ID
}

func TestSignInOffKeepsALastAdmin(t *testing.T) {
	db := openTest(t)
	if _, _, err := db.CreateUser("boss", "a-fine-password", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSignInOff("boss", true, at); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("only admin: err = %v, want ErrLastAdmin", err)
	}
	u, _ := db.User("boss")
	if u.SignInOffAt != nil || u.SlackOnly() {
		t.Fatalf("a refused change moved the account: %+v", u)
	}
	if _, _, err := db.CreateUser("deputy", "a-fine-password", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSignInOff("boss", true, at); err != nil {
		t.Fatalf("two admins: %v", err)
	}
	if err := db.SetSignInOff("deputy", true, at); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("the other admin: err = %v, want ErrLastAdmin", err)
	}
}

func TestSignInOnClearsOnlyTheColumn(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	if err := db.SetSignInOff("alice", true, at); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSignInOff("alice", false, at); err != nil {
		t.Fatal(err)
	}
	u, _ := db.User("alice")
	if u.SignInOffAt != nil || !u.CanSignIn(at) || !u.SlackOnly() {
		t.Fatalf("after on: %+v", u)
	}
	if _, err := db.MintInvite("alice"); err != nil {
		t.Fatalf("MintInvite for an unbound account: %v", err)
	}
}

func TestTurningSignInOnForATwoFactorAccountTakesAPassword(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	execRaw(t, db, `UPDATE users SET totp_secret = 's', totp_confirmed_at = 1 WHERE username = 'alice'`)
	if err := db.SetSignInOff("alice", true, at); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSignInOff("alice", false, at); err != nil {
		t.Fatal(err)
	}
	raw, err := db.MintInvite("alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.SpendInvite(raw, "x", at); !errors.Is(err, ErrInviteNeedsSecondFactor) {
		t.Fatalf("SpendInvite: err = %v, want ErrInviteNeedsSecondFactor", err)
	}
	pw := "a-fine-password"
	if _, err := db.UpdateUser("alice", Settings{Password: &pw}); err != nil {
		t.Fatal(err)
	}
	if u, err := db.Authenticate("alice", pw); err != nil || !u.CanSignIn(time.Now()) {
		t.Fatalf("Authenticate: %v", err)
	}
}

func TestSignInOffReadsNullAsOnAndSkipsIt(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	u, _ := db.User("alice")
	if u.SignInOffAt != nil || !u.CanSignIn(at) {
		t.Fatalf("a fresh account: %+v", u)
	}
	if err := db.SetSignInOff("nobody", true, at); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("unknown account: %v", err)
	}
}
