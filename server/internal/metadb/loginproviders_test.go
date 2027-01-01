package metadb

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"slices"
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
	// Turning the login on takes the password of carol, linked while it was
	// off, and signs nobody out; an administrator keeps the password.
	if n, err := db.SetProviderEnabled(p.ID, true, nil, time.Time{}); err != nil || n != 0 {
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
	n, err := db.SetProviderEnabled(p.ID, false, nil, time.Time{})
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
	signedOut, err := db.ClearProviderCredentials(p.ID, time.Now())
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
	if _, err := db.ClearProviderCredentials(p.ID, time.Now()); err != nil {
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
	if _, err := db.ClearProviderCredentials(p.ID, time.Now()); err != nil {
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
	if _, err := db.SetProviderEnabled(p.ID, true, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ClearProviderCredentials(p.ID, time.Now()); err != nil {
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
	if _, err := db.SetProviderEnabled(p.ID, true, nil, time.Time{}); !errors.Is(err, ErrProviderNotReady) {
		t.Fatalf("err = %v, want ErrProviderNotReady", err)
	}
}

func TestAProviderTurnsOnWhateverWhoSeesWhomSays(t *testing.T) {
	db := openTest(t)
	p := provisioned(t, db)
	for _, mode := range []WhoSeesWhom{WhoNobody, WhoGroup, WhoEveryone} {
		if err := db.SetWhoSeesWhom(mode, loginNow); err != nil {
			t.Fatal(err)
		}
		if _, err := db.SetProviderEnabled(p.ID, true, nil, time.Time{}); err != nil {
			t.Fatalf("on under %s: %v", mode, err)
		}
		if _, err := db.SetProviderEnabled(p.ID, false, nil, time.Time{}); err != nil {
			t.Fatalf("off under %s: %v", mode, err)
		}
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
	if _, err := db.ClearProviderCredentials(p.ID, time.Now()); err != nil {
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
		t.Fatalf("with no account: %d, want 0", n)
	}
	mustUser(t, db, "alice")
	mustUser(t, db, "carol")
	boss := mustUser(t, db, "boss")
	execRaw(t, db, `UPDATE users SET role = 'admin' WHERE username = ?`, boss.Username)
	if n := count(); n != 2 {
		t.Fatalf("two accounts and an admin: %d, want 2", n)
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

func createKind(t *testing.T, db *DB, kind string) LoginProvider {
	t.Helper()
	p, err := db.CreateLoginProvider(kind, 1<<30, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func oidcPending() PendingCredentials {
	return PendingCredentials{
		ClientID: "oidc-client", ClientSecret: "oidc-secret", Issuer: "https://idp.example.com", Label: "Example IdP",
		Tenants:  []LoginTenant{{ID: "t1", Label: "One"}, {ID: "t2", Label: "Two"}},
		Settings: ProviderSettings{RequiredClaim: "groups", RequiredValue: "hyperdrop"},
	}
}

func TestCreateLoginProviderKinds(t *testing.T) {
	for _, kind := range []string{"slack", "google", "microsoft", "okta", "oidc", "keycloak", "authentik", "saml"} {
		db := openTest(t)
		if _, err := db.CreateLoginProvider(kind, 1, loginNow); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
	}
	db := openTest(t)
	if _, err := db.CreateLoginProvider("x", 1, loginNow); err == nil {
		t.Error("x created")
	}
	if p := createKind(t, openTest(t), "saml"); p.Issuer != "" {
		t.Errorf("saml issuer = %q, want the entity id the details supply", p.Issuer)
	}
	if p := createKind(t, openTest(t), "google"); p.Issuer != "https://accounts.google.com" {
		t.Errorf("google issuer = %q", p.Issuer)
	}
}

func TestSavePendingCredentials(t *testing.T) {
	db := openTest(t)
	live := provisioned(t, db)
	beforeP, _ := db.LoginProvider(live.ID)
	beforeS, _ := db.ProviderSecrets(live.ID)
	want := oidcPending()
	if err := db.SavePendingCredentials(live.ID, want); err != nil {
		t.Fatal(err)
	}
	got, err := db.PendingCredentials(live.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !pendingEqual(got, want) {
		t.Fatalf("read back %+v, want %+v", got, want)
	}
	p, _ := db.LoginProvider(live.ID)
	if !p.HasPending {
		t.Error("HasPending false")
	}
	s, _ := db.ProviderSecrets(live.ID)
	if p.ClientID != beforeP.ClientID || !p.VerifiedAt.Equal(*beforeP.VerifiedAt) || s != beforeS {
		t.Errorf("a save touched the live credentials: %+v %+v", p, s)
	}
	if err := db.SavePendingCredentials("nope", want); !errors.Is(err, ErrNoSuchProvider) {
		t.Errorf("unknown id: %v", err)
	}
}

// A save answers the digest PendingSlot reads while the slot holds it, and
// a later save of the same values replaces it with another.
func TestSavePendingSlotAnswersItsDigest(t *testing.T) {
	db := openTest(t)
	p := createKind(t, db, "oidc")
	first, err := db.SavePendingSlot(p.ID, oidcPending())
	if err != nil {
		t.Fatal(err)
	}
	if _, digest, err := db.PendingSlot(p.ID); err != nil || first == "" || digest != first {
		t.Fatalf("the slot's digest = %q, %v; want the save's %q", digest, err, first)
	}
	second, err := db.SavePendingSlot(p.ID, oidcPending())
	if err != nil {
		t.Fatal(err)
	}
	_, digest, err := db.PendingSlot(p.ID)
	if err != nil || digest != second || digest == first {
		t.Fatalf("after a second save of the same values the slot's digest = %q, %v; want %q, not the first save's %q",
			digest, err, second, first)
	}
	if d, err := db.SavePendingSlot("nope", oidcPending()); !errors.Is(err, ErrNoSuchProvider) || d != "" {
		t.Errorf("unknown id: %q, %v", d, err)
	}
}

// savedOIDC is a login of kind oidc holding oidcPending in its pending slot.
func savedOIDC(t *testing.T, db *DB) LoginProvider {
	t.Helper()
	p := createKind(t, db, "oidc")
	if err := db.SavePendingCredentials(p.ID, oidcPending()); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAdoptPendingCredentials(t *testing.T) {
	db := openTest(t)
	p := savedOIDC(t, db)
	mustUser(t, db, "zed")
	proven, _ := db.PendingCredentials(p.ID)
	now := loginNow.Add(time.Hour)
	err := db.AdoptPendingCredentials(p.ID, Adoption{Proven: proven, RedirectURL: "https://hd/cb",
		Bind: &Identity{Subject: "sub-1", Username: "zed", Email: "z@e.test"}}, now)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := db.LoginProvider(p.ID)
	want := oidcPending()
	if got.ClientID != want.ClientID || got.Issuer != want.Issuer || got.Label != want.Label ||
		got.Settings != want.Settings || got.RedirectURL != "https://hd/cb" || len(got.Tenants) != 2 ||
		got.VerifiedAt == nil || !got.VerifiedAt.Equal(now) || !got.HasCredentials || got.HasPending {
		t.Errorf("adopted row = %+v", got)
	}
	if s, _ := db.ProviderSecrets(p.ID); s.ClientSecret != want.ClientSecret || s.RosterToken != "" {
		t.Errorf("secrets = %+v", s)
	}
	ids, err := db.IdentitiesOf(p.ID)
	if err != nil || len(ids) != 1 || ids[0].Username != "zed" || ids[0].LastCheck != "member" ||
		ids[0].LastCheckAt == nil || !ids[0].LastCheckAt.Equal(now) {
		t.Errorf("identities = %+v, %v", ids, err)
	}
}

// rowState is the provider, its secrets and its identities, for comparing
// before and after a refusal.
func rowState(t *testing.T, db *DB, id string) string {
	t.Helper()
	var parts []string
	for _, q := range []string{
		`SELECT quote(id)||quote(kind)||quote(label)||quote(issuer)||quote(client_id)||quote(client_secret_sealed)||quote(roster_token_sealed)||quote(enterprise_id)||quote(verified_at)||quote(pending_credentials_sealed)||quote(redirect_url)||quote(needs_redirect)||quote(setup_link_hash)||quote(settings) FROM login_providers`,
		`SELECT quote(provider_id)||quote(tenant)||quote(label) FROM login_provider_tenants ORDER BY tenant`,
		`SELECT quote(provider_id)||quote(subject)||quote(username)||quote(bound_at)||quote(last_check_at)||quote(last_check) FROM user_identities ORDER BY subject`,
		`SELECT quote(provider_id)||quote(subject) FROM login_picks ORDER BY subject`,
	} {
		r, err := db.w.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		for r.Next() {
			var s string
			if err := r.Scan(&s); err != nil {
				t.Fatal(err)
			}
			parts = append(parts, s)
		}
		r.Close()
	}
	return fmt.Sprint(parts)
}

func TestAdoptRefusals(t *testing.T) {
	now := loginNow.Add(time.Hour)
	type tc struct {
		name  string
		setup func(t *testing.T, db *DB, p LoginProvider) Adoption
		want  func(error) bool
	}
	is := func(target error) func(error) bool { return func(err error) bool { return errors.Is(err, target) } }
	cases := []tc{
		{"proven differs", func(t *testing.T, db *DB, p LoginProvider) Adoption {
			pr := oidcPending()
			pr.Label = "Other"
			return Adoption{Proven: pr}
		}, is(ErrLoginExpired)},
		{"proven tenants differ", func(t *testing.T, db *DB, p LoginProvider) Adoption {
			pr := oidcPending()
			pr.Tenants = pr.Tenants[:1]
			return Adoption{Proven: pr}
		}, is(ErrLoginExpired)},
		{"no pending", func(t *testing.T, db *DB, p LoginProvider) Adoption {
			execRaw(t, db, `UPDATE login_providers SET pending_credentials_sealed = NULL WHERE id = ?`, p.ID)
			return Adoption{Proven: oidcPending()}
		}, is(ErrLoginExpired)},
		{"subject taken", func(t *testing.T, db *DB, p LoginProvider) Adoption {
			mustUser(t, db, "zed")
			mustUser(t, db, "amy")
			execRaw(t, db, `UPDATE login_providers SET issuer = 'https://idp.example.com' WHERE id = ?`, p.ID)
			execRaw(t, db, `INSERT INTO login_provider_tenants(provider_id, tenant, label) VALUES(?, 't1', 'One')`, p.ID)
			execRaw(t, db, `INSERT INTO user_identities(provider_id, subject, username, bound_at) VALUES(?, 'sub-1', 'amy', 1)`, p.ID)
			return Adoption{Proven: oidcPending(), Bind: &Identity{Subject: "sub-1", Username: "zed"}}
		}, is(ErrIdentityTaken)},
		{"issuer mismatch", func(t *testing.T, db *DB, p LoginProvider) Adoption {
			mustUser(t, db, "amy")
			execRaw(t, db, `UPDATE login_providers SET issuer = 'https://other.example.com' WHERE id = ?`, p.ID)
			execRaw(t, db, `INSERT INTO login_provider_tenants(provider_id, tenant, label) VALUES(?, 't1', 'One')`, p.ID)
			execRaw(t, db, `INSERT INTO user_identities(provider_id, subject, username, bound_at) VALUES(?, 'a', 'amy', 1)`, p.ID)
			return Adoption{Proven: oidcPending()}
		}, is(ErrTenantMismatch)},
		{"tenants share nothing", func(t *testing.T, db *DB, p LoginProvider) Adoption {
			mustUser(t, db, "amy")
			execRaw(t, db, `UPDATE login_providers SET issuer = 'https://idp.example.com' WHERE id = ?`, p.ID)
			execRaw(t, db, `INSERT INTO login_provider_tenants(provider_id, tenant, label) VALUES(?, 'zzz', 'Z')`, p.ID)
			execRaw(t, db, `INSERT INTO user_identities(provider_id, subject, username, bound_at) VALUES(?, 'a', 'amy', 1)`, p.ID)
			return Adoption{Proven: oidcPending()}
		}, is(ErrTenantMismatch)},
		{"no tenants", func(t *testing.T, db *DB, p LoginProvider) Adoption {
			pr := oidcPending()
			pr.Tenants = nil
			if err := db.SavePendingCredentials(p.ID, pr); err != nil {
				t.Fatal(err)
			}
			return Adoption{Proven: pr}
		}, is(ErrNoTenants)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db := openTest(t)
			p := savedOIDC(t, db)
			a := c.setup(t, db, p)
			before := rowState(t, db, p.ID)
			err := db.AdoptPendingCredentials(p.ID, a, now)
			if err == nil || !c.want(err) {
				t.Fatalf("err = %v", err)
			}
			if after := rowState(t, db, p.ID); after != before {
				t.Errorf("a refusal changed the row:\nbefore %s\nafter  %s", before, after)
			}
		})
	}
}

func TestHasCredentialsWithoutARosterToken(t *testing.T) {
	db := openTest(t)
	p := savedOIDC(t, db)
	if err := db.AdoptPendingCredentials(p.ID, Adoption{Proven: oidcPending()}, loginNow); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.LoginProvider(p.ID); !got.HasCredentials {
		t.Fatal("no credentials after adoption")
	}
	if _, err := db.SetProviderEnabled(p.ID, true, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func pendingEqual(a, b PendingCredentials) bool {
	a.At, b.At = time.Time{}, time.Time{}
	return reflect.DeepEqual(a, b)
}

func TestSetProviderCredentialsRefusesNoTenants(t *testing.T) {
	db := openTest(t)
	p := savedOIDC(t, db)
	if err := db.SetProviderCredentials(p.ID, "c2", "L", "", nil, ProviderSecrets{ClientSecret: "s"}, "", loginNow); !errors.Is(err, ErrNoTenants) {
		t.Fatalf("no tenants = %v, want ErrNoTenants", err)
	}
}

const samlEntity = "https://idp.example.test/saml"

// samlPending is the details of a SAML login as its pending slot holds them:
// the entity id as issuer and only tenant, no client secret, the SCIM match
// and the provider's metadata.
func samlPending() PendingCredentials {
	return PendingCredentials{
		Issuer: samlEntity, Label: "Example SAML",
		Tenants: []LoginTenant{{ID: samlEntity, Label: "Example SAML"}},
		Settings: ProviderSettings{RequiredClaim: "groups", RequiredValue: "hyperdrop", SCIMMatch: SCIMMatchUserName,
			SAML: &SAMLSettings{MetadataURL: "https://idp.example.test/metadata", SSOURL: "https://idp.example.test/sso",
				Certificates: []string{"Y2VydC1vbmU=", "Y2VydC10d28="}, EmailAttribute: "mail", NameAttribute: "displayName",
				FetchedAt: 1795000000}},
	}
}

// adoptedSAML is a login of kind saml that adopted samlPending at loginNow.
func adoptedSAML(t *testing.T, db *DB) LoginProvider {
	t.Helper()
	p := createKind(t, db, "saml")
	if err := db.SavePendingCredentials(p.ID, samlPending()); err != nil {
		t.Fatal(err)
	}
	proven, err := db.PendingCredentials(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AdoptPendingCredentials(p.ID, Adoption{Proven: proven}, loginNow); err != nil {
		t.Fatal(err)
	}
	got, err := db.LoginProvider(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestASAMLLoginAdopts(t *testing.T) {
	db := openTest(t)
	got := adoptedSAML(t, db)
	want := samlPending()
	if !got.HasCredentials || got.HasPending || got.VerifiedAt == nil || !got.VerifiedAt.Equal(loginNow) ||
		got.Issuer != samlEntity || got.ClientID != "" || len(got.Tenants) != 1 || got.Tenants[0].ID != samlEntity {
		t.Fatalf("adopted row = %+v", got)
	}
	if !reflect.DeepEqual(got.Settings, want.Settings) {
		t.Fatalf("settings = %+v (saml %+v), want %+v (saml %+v)", got.Settings, got.Settings.SAML, want.Settings, want.Settings.SAML)
	}
	if got.Settings.SCIMMatch != SCIMMatchUserName {
		t.Fatalf("scim match = %q", got.Settings.SCIMMatch)
	}
	if s, err := db.ProviderSecrets(got.ID); err != nil || s.ClientSecret != "" || s.RosterToken != "" {
		t.Fatalf("secrets = %+v, %v", s, err)
	}
}

func TestRefreshSAMLMetadata(t *testing.T) {
	db := openTest(t)
	p := adoptedSAML(t, db)
	waiting := samlPending()
	waiting.Label = "Waiting"
	if err := db.SavePendingCredentials(p.ID, waiting); err != nil {
		t.Fatal(err)
	}
	_, slot, err := db.PendingSlot(p.ID)
	if err != nil || slot == "" {
		t.Fatalf("the waiting slot: %q, %v", slot, err)
	}

	read := SAMLSettings{MetadataURL: "https://elsewhere.test/metadata", SSOURL: "https://idp.example.test/sso2",
		Certificates: []string{"Y2VydC10d28=", "Y2VydC10aHJlZQ=="}, EmailAttribute: "email", NameAttribute: "name",
		FetchedAt: 1795086400, FailedAt: 1795080000, FailingSince: 1795070000, Failure: "the address answered 503"}

	before := rowState(t, db, p.ID)
	if err := db.RefreshSAMLMetadata(p.ID, loginNow.Add(time.Second), samlEntity, read, nil); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("another verified_at: err = %v, want ErrLoginExpired", err)
	}
	if err := db.RefreshSAMLMetadata(p.ID, loginNow, "https://other.example.test/saml", read, nil); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("another entity id: err = %v, want ErrLoginExpired", err)
	}
	if after := rowState(t, db, p.ID); after != before {
		t.Fatalf("a refused refresh wrote:\nbefore %s\nafter  %s", before, after)
	}
	if err := db.RefreshSAMLMetadata("nope", loginNow, samlEntity, read, nil); !errors.Is(err, ErrNoSuchProvider) {
		t.Fatalf("unknown id: err = %v, want ErrNoSuchProvider", err)
	}

	if err := db.RefreshSAMLMetadata(p.ID, *p.VerifiedAt, samlEntity, read, nil); err != nil {
		t.Fatal(err)
	}
	got, err := db.LoginProvider(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	stored := samlPending().Settings
	want := *stored.SAML
	want.SSOURL, want.Certificates, want.FetchedAt = read.SSOURL, read.Certificates, read.FetchedAt
	want.FailedAt, want.FailingSince, want.Failure = read.FailedAt, read.FailingSince, read.Failure
	stored.SAML = &want
	if !reflect.DeepEqual(got.Settings, stored) {
		t.Fatalf("settings after the refresh = %+v (saml %+v), want %+v (saml %+v)", got.Settings, got.Settings.SAML, stored, stored.SAML)
	}
	if !got.VerifiedAt.Equal(loginNow) || got.Issuer != samlEntity || !got.HasCredentials {
		t.Fatalf("the refresh touched the row: %+v", got)
	}
	pend, again, err := db.PendingSlot(p.ID)
	if err != nil || again != slot || !pendingEqual(pend, waiting) {
		t.Fatalf("the waiting slot after the refresh = %+v, %q, %v; want the same save %q", pend, again, err, slot)
	}
}

// A read with no sign-in address or no certificate is refused, so no refresh
// ever empties the last good details.
func TestRefreshSAMLMetadataKeepsTheLastGood(t *testing.T) {
	db := openTest(t)
	p := adoptedSAML(t, db)
	before := rowState(t, db, p.ID)
	good := *samlPending().Settings.SAML
	for _, c := range []struct {
		what string
		edit func(*SAMLSettings)
	}{
		{"no sign-in address", func(s *SAMLSettings) { s.SSOURL = "" }},
		{"no certificate", func(s *SAMLSettings) { s.Certificates = nil }},
		{"an empty certificate list", func(s *SAMLSettings) { s.Certificates = []string{} }},
	} {
		read := good
		read.Certificates = slices.Clone(good.Certificates)
		read.FailedAt, read.FailingSince, read.Failure = 1795090000, 1795090000, "The metadata address did not answer."
		c.edit(&read)
		if err := db.RefreshSAMLMetadata(p.ID, *p.VerifiedAt, samlEntity, read, nil); !errors.Is(err, ErrEmptyMetadataRead) {
			t.Fatalf("%s: err = %v, want ErrEmptyMetadataRead", c.what, err)
		}
		if after := rowState(t, db, p.ID); after != before {
			t.Fatalf("%s: a refused refresh wrote:\nbefore %s\nafter  %s", c.what, before, after)
		}
	}
}

// A good read handed after failing ones clears what the failures recorded.
func TestAGoodReadClearsTheFailure(t *testing.T) {
	db := openTest(t)
	p := adoptedSAML(t, db)
	failing := *samlPending().Settings.SAML
	failing.FailedAt, failing.FailingSince, failing.Failure = 1795090000, 1795080000, "The metadata address did not answer."
	if err := db.RefreshSAMLMetadata(p.ID, *p.VerifiedAt, samlEntity, failing, nil); err != nil {
		t.Fatal(err)
	}
	got, err := db.LoginProvider(p.ID)
	if err != nil || got.Settings.SAML.FailingSince != 1795080000 || got.Settings.SAML.Failure == "" {
		t.Fatalf("after a failure = %+v, %v", got.Settings.SAML, err)
	}
	good := *samlPending().Settings.SAML
	good.FetchedAt = 1795100000
	if err := db.RefreshSAMLMetadata(p.ID, *p.VerifiedAt, samlEntity, good, nil); err != nil {
		t.Fatal(err)
	}
	if got, err = db.LoginProvider(p.ID); err != nil {
		t.Fatal(err)
	}
	if s := got.Settings.SAML; s.FailedAt != 0 || s.FailingSince != 0 || s.Failure != "" || s.FetchedAt != 1795100000 {
		t.Fatalf("after a good read = %+v, want the failure cleared", s)
	}
}

// A login that holds no SAML details has no metadata to refresh.
func TestRefreshSAMLMetadataNeedsSAMLDetails(t *testing.T) {
	db := openTest(t)
	p := savedOIDC(t, db)
	if err := db.AdoptPendingCredentials(p.ID, Adoption{Proven: oidcPending()}, loginNow); err != nil {
		t.Fatal(err)
	}
	before := rowState(t, db, p.ID)
	err := db.RefreshSAMLMetadata(p.ID, loginNow, oidcPending().Issuer, SAMLSettings{SSOURL: "https://x.test/sso"}, nil)
	if !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("refresh of an oidc login: err = %v, want ErrLoginExpired", err)
	}
	if after := rowState(t, db, p.ID); after != before {
		t.Fatalf("a refused refresh wrote:\nbefore %s\nafter  %s", before, after)
	}

	db = openTest(t)
	s := adoptedSAML(t, db)
	if _, err := db.ClearProviderCredentials(s.ID, loginNow); err != nil {
		t.Fatal(err)
	}
	if err := db.RefreshSAMLMetadata(s.ID, loginNow, samlEntity, SAMLSettings{SSOURL: "https://x.test/sso"}, nil); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("refresh of a cleared login: err = %v, want ErrLoginExpired", err)
	}
}
