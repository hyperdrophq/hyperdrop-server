package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"hyperdrop/core/loginunlock"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/metadb/prevrelease"
)

// companyVolume is a volume with an administrator (dana, password "pw"),
// a company login labelled Example, and anna bound to it as person U1
// without a password of her own. It answers the volume's directory and the
// open database.
func companyVolume(t *testing.T) (string, *metadb.DB) {
	t.Helper()
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.EnsureAdmin("dana", "pw"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	p, err := db.CreateLoginProvider("slack", 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetProviderCredentials(p.ID, "client-1", "Example", "", []metadb.LoginTenant{{ID: "T1", Label: "Example"}},
		metadb.ProviderSecrets{ClientSecret: "s", RosterToken: "r"}, "", now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("anna", "anna-first-pw", metadb.RoleUser, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	// The login is on, so the account bound to it holds no password.
	if err := db.SetWhoSeesWhom(metadb.WhoEveryone, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetProviderEnabled(p.ID, true, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(metadb.Identity{ProviderID: p.ID, Subject: "U1", Username: "anna", Email: "anna@example.com"}, true, false, now); err != nil {
		t.Fatal(err)
	}
	return dir, db
}

// bindAdmin binds the administrator name to person subject at the volume's
// company login, keeping its password.
func bindAdmin(t *testing.T, db *metadb.DB, name, subject string) {
	t.Helper()
	ps, err := db.LoginProviders()
	if err != nil || len(ps) != 1 {
		t.Fatalf("providers: %v %v", ps, err)
	}
	if err := db.BindIdentity(metadb.Identity{ProviderID: ps[0].ID, Subject: subject, Username: name}, false, false, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// signIns mints a device token and a web session for name.
func signIns(t *testing.T, db *metadb.DB, name string) (token, session string) {
	t.Helper()
	token, err := db.MintToken(name, "a device")
	if err != nil {
		t.Fatal(err)
	}
	session, err = db.MintWebSession(name, "a browser", true, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return token, session
}

// signedIn reports whether the device token raw still signs its account in.
func signedIn(t *testing.T, db *metadb.DB, raw string) bool {
	t.Helper()
	_, err := db.UserByToken(raw, metadb.ClientInfo{})
	return err == nil
}

// sessionLive reports whether the web session raw still signs its account in.
func sessionLive(t *testing.T, db *metadb.DB, raw string) bool {
	t.Helper()
	_, _, err := db.UserByWebSession(raw, metadb.ClientInfo{}, time.Now(), false)
	return err == nil
}

// sign-out-all ends every device token and web session of every account
// with a company identity, an administrator's included, and prints how many.
func TestSignOutAllEndsEveryBoundSignIn(t *testing.T) {
	dir, db := companyVolume(t)
	bindAdmin(t, db, "dana", "U2")
	annaToken, annaSession := signIns(t, db, "anna")
	adminToken, adminSession := signIns(t, db, "dana")
	exit, serve := -1, true
	out, errOut := captureOutput(t, func() { exit, serve = operatorCommand(dir, []string{"company-login", "sign-out-all"}) })
	if exit != 0 || serve || errOut != "" || out != "ended 4 sign-ins of accounts with a company login\n" {
		t.Fatalf("exit %d, serve %v, stdout %q, stderr %q", exit, serve, out, errOut)
	}
	for name, live := range map[string]bool{
		"anna's device":       signedIn(t, db, annaToken),
		"anna's browser":      sessionLive(t, db, annaSession),
		"the admin's device":  signedIn(t, db, adminToken),
		"the admin's browser": sessionLive(t, db, adminSession),
	} {
		if live {
			t.Errorf("%s is still signed in", name)
		}
	}
	// The accounts and their identities stay: only the sign-ins end.
	if _, err := db.IdentityOf("anna"); err != nil {
		t.Fatalf("anna's identity: %v", err)
	}
	if _, err := db.Authenticate("dana", "pw"); err != nil {
		t.Fatalf("the admin's password: %v", err)
	}
}

// An account without a company identity keeps every sign-in.
func TestSignOutAllLeavesPasswordAccounts(t *testing.T) {
	dir, db := companyVolume(t)
	if _, _, err := db.CreateUser("bob", "bob-first-pw", metadb.RoleUser, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	bobToken, bobSession := signIns(t, db, "bob")
	adminToken, _ := signIns(t, db, "dana")
	signIns(t, db, "anna")
	exit := -1
	out, _ := captureOutput(t, func() { exit, _ = operatorCommand(dir, []string{"company-login", "sign-out-all"}) })
	if exit != 0 || out != "ended 2 sign-ins of accounts with a company login\n" {
		t.Fatalf("exit %d, stdout %q", exit, out)
	}
	if !signedIn(t, db, bobToken) || !sessionLive(t, db, bobSession) || !signedIn(t, db, adminToken) {
		t.Fatal("an account without a company identity was signed out")
	}
}

// sign-out-all on a volume that holds no company login, the previous
// release's among them, ends nothing and says so; with no database it
// creates none.
func TestSignOutAllOnAVolumeWithoutCompanyLogins(t *testing.T) {
	dir := t.TempDir()
	prev, err := prevrelease.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := prev.EnsureAdmin("dana", "pw"); err != nil {
		t.Fatal(err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}
	for name, d := range map[string]string{"previous release": dir, "no database": t.TempDir()} {
		exit := -1
		out, errOut := captureOutput(t, func() { exit, _ = operatorCommand(d, []string{"company-login", "sign-out-all"}) })
		if exit != 0 || errOut != "" || out != "ended 0 sign-ins of accounts with a company login\n" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, exit, out, errOut)
		}
	}
}

func TestCompanyLoginUsage(t *testing.T) {
	for _, args := range [][]string{
		{"company-login"}, {"company-login", "nope"}, {"company-login", "sign-out-all", "extra"},
		{"company-login", "unlock"}, {"company-login", "unlock", "a", "b"},
		{"company-login", "lock", "extra"}, {"company-login", "status", "extra"},
	} {
		exit, serve := -1, true
		out, errOut := captureOutput(t, func() { exit, serve = operatorCommand(t.TempDir(), args) })
		if exit != 2 || serve || out != "" ||
			errOut != "company-login: usage: hyperdrop-server company-login sign-out-all | unlock <code> | lock | status\n" {
			t.Errorf("%v: exit %d, serve %v, stdout %q, stderr %q", args, exit, serve, out, errOut)
		}
	}
}

// unlockKey trusts a new development key for this test's operator commands
// and answers its private half.
func unlockKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HYPERDROP_ALLOW_PRIVATE", "1")
	t.Setenv(loginUnlockDevKeysEnv, base64.StdEncoding.EncodeToString(pub))
	return priv
}

// unlockCode is a code priv signs for domain.
func unlockCode(t *testing.T, priv ed25519.PrivateKey, domain string) string {
	t.Helper()
	code, err := loginunlock.Mint(priv, domain, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// companyLogin runs `company-login args...` on the volume in dir.
func companyLogin(t *testing.T, dir string, args ...string) (exit int, out, errOut string) {
	t.Helper()
	exit = -1
	out, errOut = captureOutput(t, func() { exit, _ = operatorCommand(dir, append([]string{"company-login"}, args...)) })
	return exit, out, errOut
}

func storedUnlockCode(t *testing.T, db *metadb.DB) string {
	t.Helper()
	code, err := db.LoginUnlockCode()
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestCompanyLoginUnlockStoresAValidCode(t *testing.T) {
	dir, db := companyVolume(t)
	code := unlockCode(t, unlockKey(t), "Demo.Example.com.")
	if exit, out, errOut := companyLogin(t, dir, "status"); exit != 0 || out != "locked\n" || errOut != "" {
		t.Fatalf("status before: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	if exit, out, errOut := companyLogin(t, dir, "unlock", code); exit != 0 || out != "holds a code for demo.example.com\n" || errOut != "" {
		t.Fatalf("unlock: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	if got := storedUnlockCode(t, db); got != code {
		t.Fatalf("stored %q, want the code", got)
	}
	if exit, out, errOut := companyLogin(t, dir, "status"); exit != 0 || out != "holds a code for demo.example.com\n" || errOut != "" {
		t.Fatalf("status: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
}

func TestCompanyLoginUnlockTrimsWhitespace(t *testing.T) {
	dir, db := companyVolume(t)
	code := unlockCode(t, unlockKey(t), "demo.example.com")
	if exit, out, errOut := companyLogin(t, dir, "unlock", "  "+code+"\r\n"); exit != 0 || out != "holds a code for demo.example.com\n" || errOut != "" {
		t.Fatalf("unlock: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	if got := storedUnlockCode(t, db); got != code {
		t.Fatalf("stored %q, want the trimmed code", got)
	}
}

// A code another key signed, and one this server's keys signed that a later
// run no longer trusts, store nothing and read as locked.
func TestCompanyLoginUnlockRefusesAForeignKey(t *testing.T) {
	dir, db := companyVolume(t)
	unlockKey(t)
	_, foreign, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	exit, out, errOut := companyLogin(t, dir, "unlock", unlockCode(t, foreign, "demo.example.com"))
	if exit != 1 || out != "" || errOut != "company-login: this code was not signed by HyperDrop\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	if got := storedUnlockCode(t, db); got != "" {
		t.Fatalf("a refused code was stored: %q", got)
	}
	if err := db.SetLoginUnlockCode(unlockCode(t, foreign, "demo.example.com")); err != nil {
		t.Fatal(err)
	}
	if exit, out, _ := companyLogin(t, dir, "status"); exit != 0 || out != "locked\n" {
		t.Fatalf("status over a foreign code: exit %d, stdout %q", exit, out)
	}
}

func TestCompanyLoginUnlockRefusesWhatIsNoCode(t *testing.T) {
	dir, db := companyVolume(t)
	code := unlockCode(t, unlockKey(t), "demo.example.com")
	for _, arg := range []string{"", "hello", `"` + code + `"`, "'" + code + "'", code + " " + code, strings.Replace(code, "hdcl1.", "hdcl2.", 1)} {
		exit, out, errOut := companyLogin(t, dir, "unlock", arg)
		if exit != 1 || out != "" || errOut != "company-login: this code is not a HyperDrop unlock code\n" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", arg, exit, out, errOut)
		}
	}
	if got := storedUnlockCode(t, db); got != "" {
		t.Fatalf("a refused code was stored: %q", got)
	}
}

// An official build's operator commands take no development keys: unlock
// stores nothing and status answers no verdict, each saying why.
func TestCompanyLoginOfAnOfficialBuildRefusesDevelopmentKeys(t *testing.T) {
	dir, db := companyVolume(t)
	code := unlockCode(t, unlockKey(t), "demo.example.com")
	was := official
	official = "true"
	t.Cleanup(func() { official = was })
	const why = "an official build takes no development unlock keys"
	exit, out, errOut := companyLogin(t, dir, "unlock", code)
	if exit != 1 || out != "" || !strings.Contains(errOut, why) {
		t.Fatalf("unlock: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	if got := storedUnlockCode(t, db); got != "" {
		t.Fatalf("a refused code was stored: %q", got)
	}
	if err := db.SetLoginUnlockCode(code); err != nil {
		t.Fatal(err)
	}
	exit, out, errOut = companyLogin(t, dir, "status")
	if exit != 1 || out != "" || !strings.Contains(errOut, why) {
		t.Fatalf("status: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
}

// Without HYPERDROP_ALLOW_PRIVATE=1 the development keys are refused, so a
// code one of them signed unlocks nothing.
func TestCompanyLoginUnlockRefusesDevelopmentKeysOnAPublicServer(t *testing.T) {
	dir, db := companyVolume(t)
	code := unlockCode(t, unlockKey(t), "demo.example.com")
	t.Setenv("HYPERDROP_ALLOW_PRIVATE", "")
	exit, out, errOut := companyLogin(t, dir, "unlock", code)
	if exit != 1 || out != "" || !strings.Contains(errOut, "HYPERDROP_ALLOW_PRIVATE=1") {
		t.Fatalf("exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	if got := storedUnlockCode(t, db); got != "" {
		t.Fatalf("a refused code was stored: %q", got)
	}
}

func TestCompanyLoginLockClears(t *testing.T) {
	dir, db := companyVolume(t)
	code := unlockCode(t, unlockKey(t), "demo.example.com")
	if exit, _, errOut := companyLogin(t, dir, "unlock", code); exit != 0 {
		t.Fatalf("unlock: exit %d, stderr %q", exit, errOut)
	}
	for i := range 2 {
		if exit, out, errOut := companyLogin(t, dir, "lock"); exit != 0 || out != "locked\n" || errOut != "" {
			t.Fatalf("lock %d: exit %d, stdout %q, stderr %q", i+1, exit, out, errOut)
		}
	}
	if got := storedUnlockCode(t, db); got != "" {
		t.Fatalf("the code is still stored: %q", got)
	}
	if exit, out, _ := companyLogin(t, dir, "status"); exit != 0 || out != "locked\n" {
		t.Fatalf("status: exit %d, stdout %q", exit, out)
	}
}

// Without a database unlock stores nothing and says so; lock and status
// answer locked; none of them creates one.
func TestCompanyLoginUnlockOnNoDatabase(t *testing.T) {
	dir := t.TempDir()
	code := unlockCode(t, unlockKey(t), "demo.example.com")
	if exit, out, errOut := companyLogin(t, dir, "unlock", code); exit != 1 || out != "" || !strings.Contains(errOut, "no HyperDrop database") {
		t.Fatalf("unlock: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	for _, verb := range []string{"lock", "status"} {
		if exit, out, errOut := companyLogin(t, dir, verb); exit != 0 || out != "locked\n" || errOut != "" {
			t.Fatalf("%s: exit %d, stdout %q, stderr %q", verb, exit, out, errOut)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("the directory holds %v, %v", entries, err)
	}
}

// signOff turns name's sign-in off.
func signOff(t *testing.T, db *metadb.DB, name string) {
	t.Helper()
	if err := db.SetSignInOff(name, true, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// resetadmin is the way back in for an administrator whose sign-in is off:
// it sets the password and turns the sign-in back on in one edit.
func TestResetAdminWorksOnASignedOffAdmin(t *testing.T) {
	dir, db := companyVolume(t)
	if _, _, err := db.CreateUser("chief", "chief-first-pw", metadb.RoleAdmin, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	signOff(t, db, "chief")
	exit := -1
	out, errOut := captureOutput(t, func() { exit = runResetAdmin(dir, "chief", writeSeed(t, "chief-new-password")) })
	if exit != 0 || out != "admin password reset for chief\n" || errOut != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	u, err := db.Authenticate("chief", "chief-new-password")
	if err != nil {
		t.Fatalf("the new password: %v", err)
	}
	if u.SignInOffAt != nil || !u.CanSignIn(time.Now()) {
		t.Fatalf("the sign-in is still off: %v", u.SignInOffAt)
	}
}

// setpassword gives an administrator whose sign-in is off a password and
// turns the sign-in back on, as resetadmin does.
func TestSetPasswordTurnsASignedOffAdminBackOn(t *testing.T) {
	dir, db := companyVolume(t)
	if _, _, err := db.CreateUser("chief", "chief-first-pw", metadb.RoleAdmin, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	signOff(t, db, "chief")
	exit := -1
	out, errOut := captureOutput(t, func() { exit = runSetPassword(dir, []string{"chief"}, writeSeed(t, "chief-new-password")) })
	if exit != 0 || out != "SETPASSWORD-DONE\n" || errOut != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	u, err := db.Authenticate("chief", "chief-new-password")
	if err != nil || u.SignInOffAt != nil {
		t.Fatalf("authenticate: %v, sign-in off at %v", err, u.SignInOffAt)
	}
}

// setpassword refuses an account that signs in with a company login alone,
// naming the code and the login, and leaves it without a password.
func TestSetPasswordRefusesAPasswordlessAccount(t *testing.T) {
	dir, db := companyVolume(t)
	seed := writeSeed(t, "anna-new-password")
	exit := -1
	out, errOut := captureOutput(t, func() { exit = runSetPassword(dir, []string{"anna"}, seed) })
	if exit != 1 || out != "" || errOut != "setpassword: provider-bound: This account signs in with Example.\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	wantSeedGone(t, seed)
	if _, err := db.Authenticate("anna", "anna-new-password"); !errors.Is(err, metadb.ErrBadCredentials) {
		t.Fatalf("the refused password signs in: %v", err)
	}
}

// setpassword refuses an ordinary account whose sign-in is off: an
// administrator turns it back on first.
func TestSetPasswordRefusesASignedOffUser(t *testing.T) {
	dir, db := companyVolume(t)
	if _, _, err := db.CreateUser("bob", "bob-first-pw", metadb.RoleUser, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	signOff(t, db, "bob")
	exit := -1
	_, errOut := captureOutput(t, func() { exit = runSetPassword(dir, []string{"bob"}, writeSeed(t, "bob-new-password")) })
	if exit != 1 || errOut != "setpassword: sign-in-off: Sign-in is off for this account. Turn it back on first.\n" {
		t.Fatalf("exit %d, stderr %q", exit, errOut)
	}
}

// --long adds whether each account's sign-in is on and the company login it
// signs in with ("-" for none); without it each line keeps its fields, which
// released readers count.
func TestAccountsAndAdminsLongShowSignInAndIdentity(t *testing.T) {
	dir, db := companyVolume(t)
	bindAdmin(t, db, "dana", "U2")
	if _, _, err := db.CreateUser("chief", "chief-first-pw", metadb.RoleAdmin, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	signOff(t, db, "chief")
	exit := -1
	out, errOut := captureOutput(t, func() { exit = runAccounts(dir, []string{"--long"}) })
	want := "anna\tuser\tactive\toff\ton\tExample anna@example.com\n" +
		"chief\tadmin\tactive\toff\toff\t-\n" +
		"dana\tadmin\tactive\toff\ton\tExample U2\n"
	if exit != 0 || out != want || errOut != "" {
		t.Fatalf("accounts --long: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	out, errOut = captureOutput(t, func() { exit = runAccounts(dir, nil) })
	if want := "anna\tuser\tactive\toff\nchief\tadmin\tactive\toff\ndana\tadmin\tactive\toff\n"; exit != 0 || out != want || errOut != "" {
		t.Fatalf("accounts: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	for _, args := range [][]string{{"--standing", "--long"}, {"--long", "--standing"}} {
		out, errOut = captureOutput(t, func() { exit = runAdmins(dir, args) })
		if want := "chief\tactive\toff\t-\ndana\tactive\ton\tExample U2\n"; exit != 0 || out != want || errOut != "" {
			t.Fatalf("admins %v: exit %d, stdout %q, stderr %q", args, exit, out, errOut)
		}
	}
	out, _ = captureOutput(t, func() { exit = runAdmins(dir, []string{"--long"}) })
	if exit != 2 || out != "" {
		t.Fatalf("admins --long alone: exit %d, stdout %q", exit, out)
	}
}

// --long reads a volume the previous release made, which has no company
// logins: every sign-in is on and no account has an identity.
func TestAccountsLongOnAPrevReleaseVolume(t *testing.T) {
	dir := t.TempDir()
	prev, err := prevrelease.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := prev.EnsureAdmin("dana", "pw"); err != nil {
		t.Fatal(err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}
	exit := -1
	out, errOut := captureOutput(t, func() { exit = runAccounts(dir, []string{"--long"}) })
	if want := "dana\tadmin\tactive\toff\ton\t-\n"; exit != 0 || out != want || errOut != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
}
