package metadb

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"hyperdrop/server/internal/volsecret"
)

var loginNow = time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)

func newProvider(t *testing.T, db *DB) LoginProvider {
	t.Helper()
	p, err := db.CreateLoginProvider("slack", 1<<30, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func provisioned(t *testing.T, db *DB) LoginProvider {
	t.Helper()
	p := newProvider(t, db)
	err := db.SetProviderCredentials(p.ID, "client-1", "Example", "", []LoginTenant{{ID: "T1", Label: "Example"}},
		ProviderSecrets{ClientSecret: "the-client-secret", RosterToken: "the-roster-token"}, "", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// bindIdentity gives name an identity at the provider; markerOnly also sets
// the password marker.
func bindIdentity(t *testing.T, db *DB, providerID, name string, markerOnly bool) {
	t.Helper()
	mustUser(t, db, name)
	if markerOnly {
		execRaw(t, db, `UPDATE users SET password_hash = ? WHERE username = ?`, ProviderPasswordMarker, name)
	}
	execRaw(t, db, `INSERT INTO user_identities(provider_id, subject, username, bound_at) VALUES(?, ?, ?, 1)`,
		providerID, "sub-"+name, name)
}

func providerTokenCount(t *testing.T, db *DB, name string) int {
	t.Helper()
	var n int
	if err := db.r.QueryRow(`SELECT count(*) FROM tokens WHERE username = ?`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestProviderSecretsAreSealedAndBound(t *testing.T) {
	db := openTest(t)
	p := provisioned(t, db)
	var secretCol, rosterCol []byte
	if err := db.r.QueryRow(`SELECT client_secret_sealed, roster_token_sealed FROM login_providers WHERE id = ?`, p.ID).
		Scan(&secretCol, &rosterCol); err != nil {
		t.Fatal(err)
	}
	if len(secretCol) == 0 || bytes.Contains(secretCol, []byte("the-client-secret")) || bytes.Contains(rosterCol, []byte("the-roster-token")) {
		t.Fatal("the stored columns are not sealed")
	}
	got, err := db.ProviderSecrets(p.ID)
	if err != nil || got.ClientSecret != "the-client-secret" || got.RosterToken != "the-roster-token" {
		t.Fatalf("secrets = %+v, %v", got, err)
	}
	other := "other-provider"
	execRaw(t, db, `INSERT INTO login_providers(id, kind, label, issuer, default_quota_bytes, created_at, client_secret_sealed, roster_token_sealed)
		VALUES(?, 'slack', '', 'https://slack.com', 0, 1, ?, ?)`, other, secretCol, rosterCol)
	if _, err := db.ProviderSecrets(other); !errors.Is(err, volsecret.ErrUnreadable) {
		t.Fatalf("copied seal: err = %v, want ErrUnreadable", err)
	}
}

func TestProviderSealsNeedTheVolumeKey(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := provisioned(t, db)
	db.Close()
	as, err := OpenAsIs(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer as.Close()
	if _, err := as.ProviderSecrets(p.ID); !errors.Is(err, ErrNoVolumeKey) {
		t.Fatalf("err = %v, want ErrNoVolumeKey", err)
	}
	if err := as.SetProviderCredentials(p.ID, "c", "l", "", []LoginTenant{{ID: "T1"}}, ProviderSecrets{ClientSecret: "x"}, "", loginNow); !errors.Is(err, ErrNoVolumeKey) {
		t.Fatalf("seal: err = %v, want ErrNoVolumeKey", err)
	}
}

func TestOneProviderInReleaseOne(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	if p.Kind != "slack" || p.Issuer != "https://slack.com" || p.Label != "" || p.Enabled || p.HasCredentials {
		t.Fatalf("new provider = %+v", p)
	}
	if _, err := db.CreateLoginProvider("slack", 0, loginNow); !errors.Is(err, ErrProviderExists) {
		t.Fatalf("second: err = %v, want ErrProviderExists", err)
	}
	if _, err := db.LoginProvider("missing"); !errors.Is(err, ErrNoSuchProvider) {
		t.Fatalf("err = %v, want ErrNoSuchProvider", err)
	}
	list, err := db.LoginProviders()
	if err != nil || len(list) != 1 || list[0].ID != p.ID {
		t.Fatalf("list = %+v, %v", list, err)
	}
	db2 := openTest(t)
	if _, err := db2.CreateLoginProvider("other", 0, loginNow); err == nil {
		t.Fatal("an unknown kind was accepted")
	}
}

func TestTurningOffSignsOutSlackOnlyAccountsNotAdmins(t *testing.T) {
	db := openTest(t)
	p := provisioned(t, db)
	bindIdentity(t, db, p.ID, "alice", true)
	bindIdentity(t, db, p.ID, "carol", false)
	bindIdentity(t, db, p.ID, "boss", false)
	execRaw(t, db, `UPDATE users SET role = 'admin' WHERE username = 'boss'`)
	for _, n := range []string{"alice", "carol", "boss"} {
		if _, err := db.MintToken(n, "dev"); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := db.ProviderAccountCount(p.ID); err != nil || n != 1 {
		t.Fatalf("count = %d, %v, want 1", n, err)
	}
	if n, err := db.ProviderPasswordCount(p.ID); err != nil || n != 1 {
		t.Fatalf("bound accounts with a password = %d, %v, want carol alone", n, err)
	}
	if err := db.TurnTeamsOn(false, nil, "boss", loginNow); err != nil {
		t.Fatal(err)
	}
	// Turning the login on takes the password of carol, linked while it was
	// off, and signs nobody out; an administrator keeps the password.
	if n, err := db.SetProviderEnabled(p.ID, true); err != nil || n != 0 {
		t.Fatalf("on: %d, %v", n, err)
	}
	if u, _ := db.User("carol"); !u.SlackOnly() {
		t.Fatal("turning the login on left a bound account its password")
	}
	if u, _ := db.User("boss"); u.SlackOnly() {
		t.Fatal("turning the login on took an administrator's password")
	}
	if n, err := db.ProviderPasswordCount(p.ID); err != nil || n != 0 {
		t.Fatalf("bound accounts with a password once it is on = %d, %v, want 0", n, err)
	}
	if providerTokenCount(t, db, "carol") != 1 {
		t.Fatal("turning the login on signed a linked account out")
	}
	n, err := db.SetProviderEnabled(p.ID, false)
	if err != nil || n != 2 {
		t.Fatalf("off: %d, %v, want 2", n, err)
	}
	if providerTokenCount(t, db, "alice") != 0 || providerTokenCount(t, db, "carol") != 0 || providerTokenCount(t, db, "boss") != 1 {
		t.Fatal("tokens after turning off: want only the slack-only accounts signed out")
	}
	if got, _ := db.LoginProvider(p.ID); got.Enabled {
		t.Fatal("still enabled")
	}
	if _, err := db.MintToken("alice", "dev"); err != nil {
		t.Fatal(err)
	}
	signedOut, err := db.ClearProviderCredentials(p.ID)
	if err != nil || signedOut != 2 || providerTokenCount(t, db, "alice") != 0 || providerTokenCount(t, db, "boss") != 1 {
		t.Fatalf("clear: %d, %v", signedOut, err)
	}
	got, _ := db.LoginProvider(p.ID)
	if got.HasCredentials || got.ClientID != "" || got.VerifiedAt != nil || len(got.Tenants) != 1 {
		t.Fatalf("after clear = %+v", got)
	}
}

func TestDifferentWorkspaceRefusedWhileIdentitiesExist(t *testing.T) {
	db := openTest(t)
	p := provisioned(t, db)
	s := ProviderSecrets{ClientSecret: "s", RosterToken: "r"}
	same := []LoginTenant{{ID: "T1", Label: "Renamed"}, {ID: "T2", Label: "Second"}}
	if err := db.SetProviderCredentials(p.ID, "c2", "L", "", same, s, "", loginNow); err != nil {
		t.Fatalf("no identities, overlapping: %v", err)
	}
	if err := db.SetProviderCredentials(p.ID, "c2", "L", "", []LoginTenant{{ID: "T9", Label: "x"}}, s, "", loginNow); err != nil {
		t.Fatalf("no identities, different: %v", err)
	}
	bindIdentity(t, db, p.ID, "alice", true)
	if err := db.SetProviderCredentials(p.ID, "c3", "L", "", []LoginTenant{{ID: "T1", Label: "x"}}, s, "", loginNow); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("different team: err = %v, want ErrTenantMismatch", err)
	}
	if err := db.SetProviderCredentials(p.ID, "c3", "L", "", []LoginTenant{{ID: "T9", Label: "x"}, {ID: "T5", Label: "y"}}, s, "", loginNow); err != nil {
		t.Fatalf("shared tenant: %v", err)
	}
	if err := db.SetProviderCredentials(p.ID, "c3", "L", "E1", []LoginTenant{{ID: "T9", Label: "x"}}, s, "", loginNow); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("different enterprise: err = %v, want ErrTenantMismatch", err)
	}
}

func TestDeleteRefusedWhileIdentitiesExist(t *testing.T) {
	db := openTest(t)
	p := provisioned(t, db)
	bindIdentity(t, db, p.ID, "alice", true)
	if err := db.DeleteLoginProvider(p.ID); !errors.Is(err, ErrProviderInUse) {
		t.Fatalf("err = %v, want ErrProviderInUse", err)
	}
	execRaw(t, db, `DELETE FROM user_identities`)
	if err := db.DeleteLoginProvider(p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.LoginProvider(p.ID); !errors.Is(err, ErrNoSuchProvider) {
		t.Fatalf("err = %v", err)
	}
	if err := db.DeleteLoginProvider(p.ID); !errors.Is(err, ErrNoSuchProvider) {
		t.Fatalf("again: err = %v", err)
	}
}

func TestSetupLinkIsOneUseAndExpiresAfterSevenDays(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	raw, err := db.MintSetupLink(p.ID, loginNow)
	if err != nil || raw == "" {
		t.Fatal(raw, err)
	}
	var hash string
	if err := db.r.QueryRow(`SELECT setup_link_hash FROM login_providers WHERE id = ?`, p.ID).Scan(&hash); err != nil || hash == raw {
		t.Fatalf("the raw link is stored: %q, %v", hash, err)
	}
	week := 7 * 24 * time.Hour
	if got, err := db.SetupLinkProvider(raw, loginNow.Add(week-time.Second)); err != nil || got.ID != p.ID {
		t.Fatalf("before expiry: %+v, %v", got, err)
	}
	if _, err := db.SetupLinkProvider(raw, loginNow.Add(week)); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("at expiry: err = %v", err)
	}
	if _, err := db.SetupLinkProvider("nonsense", loginNow); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("unknown link: err = %v", err)
	}
	raw2, err := db.MintSetupLink(p.ID, loginNow)
	if err != nil || raw2 == raw {
		t.Fatal(err)
	}
	if _, err := db.SetupLinkProvider(raw, loginNow); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("replaced link: err = %v", err)
	}
	if err := db.StorePendingCredentials(raw2, PendingCredentials{ClientID: "c", ClientSecret: "s", RosterToken: "r"}, loginNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetupLinkProvider(raw2, loginNow); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("spent link: err = %v", err)
	}
	if err := db.StorePendingCredentials(raw2, PendingCredentials{}, loginNow); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("spent link stores again: err = %v", err)
	}
}

func TestPendingCredentialsWaitForTheAdmin(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	raw, _ := db.MintSetupLink(p.ID, loginNow)
	ws := PendingWorkspace{TeamID: "T1", Name: "Acme", EnterpriseID: "E1", EnterpriseName: "Acme Org"}
	if err := db.StorePendingCredentials(raw, PendingCredentials{ClientID: "c", ClientSecret: "s", RosterToken: "r", Workspace: ws}, loginNow); err != nil {
		t.Fatal(err)
	}
	got, err := db.LoginProvider(p.ID)
	if err != nil || !got.HasPending || got.HasCredentials {
		t.Fatalf("provider = %+v, %v", got, err)
	}
	if s, err := db.ProviderSecrets(p.ID); err != nil || s != (ProviderSecrets{}) {
		t.Fatalf("secrets = %+v, %v", s, err)
	}
	pc, err := db.PendingCredentials(p.ID)
	if err != nil || pc.ClientID != "c" || pc.ClientSecret != "s" || pc.RosterToken != "r" || pc.Workspace != ws || !pc.At.Equal(loginNow) {
		t.Fatalf("pending = %+v, %v", pc, err)
	}
	if err := db.DropPendingCredentials(p.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.LoginProvider(p.ID); got.HasPending {
		t.Fatal("still pending")
	}
	raw, _ = db.MintSetupLink(p.ID, loginNow)
	if err := db.StorePendingCredentials(raw, PendingCredentials{ClientID: "c"}, loginNow); err != nil {
		t.Fatal(err)
	}
	if err := db.SetProviderCredentials(p.ID, "c", "L", "", []LoginTenant{{ID: "T1", Label: "x"}}, ProviderSecrets{ClientSecret: "s"}, "", loginNow); err != nil {
		t.Fatal(err)
	}
	got, _ = db.LoginProvider(p.ID)
	if got.HasPending || !got.HasCredentials || got.VerifiedAt == nil || got.Label != "L" || len(got.Tenants) != 1 {
		t.Fatalf("after set = %+v", got)
	}
}

func TestProviderSettings(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	if err := db.SetProviderAdmission(p.ID, true, 42); err != nil {
		t.Fatal(err)
	}
	if err := db.SetNeedsRedirect(p.ID, "https://x.test/cb"); err != nil {
		t.Fatal(err)
	}
	at := loginNow.Add(time.Hour)
	if err := db.SetProviderUnknownSince(p.ID, &at); err != nil {
		t.Fatal(err)
	}
	got, _ := db.LoginProvider(p.ID)
	if !got.AutoCreate || got.DefaultQuotaBytes != 42 || got.NeedsRedirect != "https://x.test/cb" || got.UnknownSince == nil || !got.UnknownSince.Equal(at) {
		t.Fatalf("provider = %+v", got)
	}
	_ = db.SetNeedsRedirect(p.ID, "")
	_ = db.SetProviderUnknownSince(p.ID, nil)
	got, _ = db.LoginProvider(p.ID)
	if got.NeedsRedirect != "" || got.UnknownSince != nil {
		t.Fatalf("not cleared: %+v", got)
	}
	for _, err := range []error{db.SetProviderAdmission("x", true, 1), db.SetNeedsRedirect("x", ""), db.SetProviderUnknownSince("x", nil)} {
		if !errors.Is(err, ErrNoSuchProvider) {
			t.Fatalf("err = %v, want ErrNoSuchProvider", err)
		}
	}
}

// The mark of the address last told to the admins goes whenever the
// verified redirect address is written: a new one, credentials saved, or
// credentials cleared.
func TestWritingTheVerifiedRedirectClearsTheMark(t *testing.T) {
	db := openTest(t)
	p := provisioned(t, db)
	mark := func() {
		t.Helper()
		if err := db.SetNeedsRedirect(p.ID, "https://new.test/cb"); err != nil {
			t.Fatal(err)
		}
	}
	mark()
	if err := db.SetProviderRedirect(p.ID, "https://new.test/cb"); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.LoginProvider(p.ID); got.RedirectURL != "https://new.test/cb" || got.NeedsRedirect != "" {
		t.Fatalf("after SetProviderRedirect: verified %q, mark %q", got.RedirectURL, got.NeedsRedirect)
	}
	mark()
	if err := db.SetProviderCredentials(p.ID, "c", "L", "", []LoginTenant{{ID: "T1", Label: "x"}},
		ProviderSecrets{ClientSecret: "s"}, "https://other.test/cb", loginNow); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.LoginProvider(p.ID); got.RedirectURL != "https://other.test/cb" || got.NeedsRedirect != "" {
		t.Fatalf("after SetProviderCredentials: verified %q, mark %q", got.RedirectURL, got.NeedsRedirect)
	}
	mark()
	if _, err := db.ClearProviderCredentials(p.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.LoginProvider(p.ID); got.RedirectURL != "" || got.NeedsRedirect != "" {
		t.Fatalf("after ClearProviderCredentials: verified %q, mark %q", got.RedirectURL, got.NeedsRedirect)
	}
	if err := db.SetProviderRedirect("x", "https://new.test/cb"); !errors.Is(err, ErrNoSuchProvider) {
		t.Fatalf("an unknown provider: %v, want ErrNoSuchProvider", err)
	}
}

func TestClearedProviderKeepsItsWorkspace(t *testing.T) {
	db := openTest(t)
	p := provisioned(t, db)
	bindIdentity(t, db, p.ID, "alice", true)
	if _, err := db.ClearProviderCredentials(p.ID); err != nil {
		t.Fatal(err)
	}
	s := ProviderSecrets{ClientSecret: "s", RosterToken: "r"}
	if err := db.SetProviderCredentials(p.ID, "c", "L", "", []LoginTenant{{ID: "T9", Label: "x"}}, s, "", loginNow); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("different team: err = %v, want ErrTenantMismatch", err)
	}
	if err := db.SetProviderCredentials(p.ID, "c", "L", "", []LoginTenant{{ID: "T1", Label: "x"}}, s, "", loginNow); err != nil {
		t.Fatalf("same team: %v", err)
	}
	if err := db.SetProviderCredentials(p.ID, "c", "L", "", nil, s, "", loginNow); err == nil {
		t.Fatal("an empty tenant set was accepted")
	}
}

func TestClearingTheCredentialsTurnsTheLoginOff(t *testing.T) {
	db := openTest(t)
	p := provisioned(t, db)
	if err := db.TurnTeamsOn(false, nil, "admin", loginNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetProviderEnabled(p.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ClearProviderCredentials(p.ID); err != nil {
		t.Fatal(err)
	}
	got, err := db.LoginProvider(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Enabled || got.HasCredentials {
		t.Fatalf("after the clear: enabled = %v, credentials = %v, want neither", got.Enabled, got.HasCredentials)
	}
	s := ProviderSecrets{ClientSecret: "s", RosterToken: "r"}
	if err := db.SetProviderCredentials(p.ID, "c", "L", "", []LoginTenant{{ID: "T1", Label: "x"}}, s, "", loginNow); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.LoginProvider(p.ID); got.Enabled {
		t.Fatal("new credentials turned the login on by themselves")
	}
}

func TestProviderWithoutCredentialsCannotBeTurnedOn(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	if err := db.TurnTeamsOn(false, nil, "admin", loginNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetProviderEnabled(p.ID, true); !errors.Is(err, ErrProviderNotReady) {
		t.Fatalf("err = %v, want ErrProviderNotReady", err)
	}
}

func TestAProviderNeedsTeamsToBeTurnedOn(t *testing.T) {
	db := openTest(t)
	p := provisioned(t, db)
	if _, err := db.SetProviderEnabled(p.ID, true); !errors.Is(err, ErrTeamsOff) {
		t.Fatalf("on while Teams is off: err = %v, want ErrTeamsOff", err)
	}
	if _, err := db.SetProviderEnabled(p.ID, false); err != nil {
		t.Fatalf("off while Teams is off: %v", err)
	}
	if err := db.TurnTeamsOn(false, nil, "admin", loginNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetProviderEnabled(p.ID, true); err != nil {
		t.Fatalf("on with Teams on: %v", err)
	}
}

func TestProviderRedirectAndMatchStep(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	if p.RedirectURL != "" || p.MatchDone {
		t.Fatalf("new provider = %+v", p)
	}
	redirect := "https://x.test/login/" + p.ID + "/callback"
	if err := db.SetProviderCredentials(p.ID, "c", "L", "", []LoginTenant{{ID: "T1", Label: "x"}},
		ProviderSecrets{ClientSecret: "s", RosterToken: "r"}, redirect, loginNow); err != nil {
		t.Fatal(err)
	}
	if err := db.SetProviderMatchDone(p.ID, true); err != nil {
		t.Fatal(err)
	}
	got, _ := db.LoginProvider(p.ID)
	if got.RedirectURL != redirect || !got.MatchDone {
		t.Fatalf("provider = %+v", got)
	}
	if err := db.SetProviderMatchDone(p.ID, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.LoginProvider(p.ID); got.MatchDone {
		t.Fatal("match step still done")
	}
	if _, err := db.ClearProviderCredentials(p.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.LoginProvider(p.ID); got.RedirectURL != "" {
		t.Fatalf("the redirect address outlived the credentials: %q", got.RedirectURL)
	}
	if err := db.SetProviderMatchDone("x", true); !errors.Is(err, ErrNoSuchProvider) {
		t.Fatalf("err = %v, want ErrNoSuchProvider", err)
	}
}

// The match step counts the non-administrators of the Everyone group that
// no company login identity binds yet.
func TestUnmatchedTeamAccounts(t *testing.T) {
	db := openTest(t)
	p := provisioned(t, db)
	count := func() int {
		t.Helper()
		n, err := db.UnmatchedTeamAccounts()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(); n != 0 {
		t.Fatalf("before Teams: %d, want 0", n)
	}
	mustUser(t, db, "alice")
	mustUser(t, db, "carol")
	mustUser(t, db, "dave")
	boss := mustUser(t, db, "boss")
	execRaw(t, db, `UPDATE users SET role = 'admin' WHERE username = ?`, boss.Username)
	if err := db.TurnTeamsOn(false, []string{"alice", "carol"}, "boss", loginNow); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Fatalf("two ticked accounts: %d, want 2", n)
	}
	execRaw(t, db, `INSERT INTO user_identities(provider_id, subject, username, bound_at) VALUES(?, 'sub-alice', 'alice', 1)`, p.ID)
	if n := count(); n != 1 {
		t.Fatalf("one of them bound: %d, want 1", n)
	}
	if n, err := db.ProviderIdentityCount(p.ID); err != nil || n != 1 {
		t.Fatalf("identity count = %d, %v, want 1", n, err)
	}
	subjects, err := db.ProviderSubjects(p.ID)
	if err != nil || len(subjects) != 1 || subjects["sub-alice"] != "alice" {
		t.Fatalf("subjects = %v, %v", subjects, err)
	}
}

// readyProvider turns the provider on with credentials and a verified
// stamp, as a login that signs people in is.
func readyProvider(t *testing.T, db *DB, id string) {
	t.Helper()
	execRaw(t, db, `UPDATE login_providers SET enabled = 1, client_secret_sealed = coalesce(client_secret_sealed, x'00'),
		verified_at = coalesce(verified_at, 1), needs_redirect = NULL WHERE id = ?`, id)
}
