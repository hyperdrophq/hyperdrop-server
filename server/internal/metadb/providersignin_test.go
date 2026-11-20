package metadb

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// readyLogin is a server with Teams on and an enabled, verified provider,
// with anna bound to it as subject U1 and keeping her password.
func readyLogin(t *testing.T) (*DB, LoginProvider) {
	t.Helper()
	db := openTest(t)
	if _, err := db.CreateUser("root", "pw-root", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "anna")
	if err := db.TurnTeamsOn(true, []string{"anna"}, "root", loginNow); err != nil {
		t.Fatal(err)
	}
	p := provisioned(t, db)
	if _, err := db.SetProviderEnabled(p.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "anna"}, false, loginNow); err != nil {
		t.Fatal(err)
	}
	return db, p
}

// tokenRow reads the stamps a mint wrote on the token whose raw value is raw.
func tokenRow(t *testing.T, db *DB, raw string) (label, method, platform string) {
	t.Helper()
	if err := db.r.QueryRow(`SELECT label, coalesce(sign_in_method, ''), coalesce(client_platform, '') FROM tokens
		WHERE sha256 = ?`, TokenHash(raw)).Scan(&label, &method, &platform); err != nil {
		t.Fatal(err)
	}
	return label, method, platform
}

func TestProviderMintStampsTheMethod(t *testing.T) {
	db, p := readyLogin(t)
	u, raw, err := db.MintProviderSignIn("anna", p.ID, "U1", "Anna's MacBook", "macos", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "anna" || len(u.Tokens) != 1 || !strings.HasPrefix(raw, "hd_u_") {
		t.Fatalf("mint = %+v, %q", u, raw)
	}
	if got, err := db.UserByToken(raw, ClientInfo{}); err != nil || got.Username != "anna" {
		t.Fatalf("UserByToken = %q, %v", got.Username, err)
	}
	label, method, platform := tokenRow(t, db, raw)
	if label != "Anna's MacBook" || method != "provider" || platform != "macos" {
		t.Fatalf("token row = %q %q %q", label, method, platform)
	}
	if u.Tokens[0].SignInMethod != SignInMethodProvider || u.Tokens[0].Kind != "" {
		t.Fatalf("answered token = %+v", u.Tokens[0])
	}

	_, raw, err = db.MintProviderSignIn("anna", p.ID, "U1", "Linux box", "bad platform", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, method, platform := tokenRow(t, db, raw); method != SignInMethodProvider || platform != "" {
		t.Fatalf("a malformed platform: method %q platform %q", method, platform)
	}
}

// Every change since the browser vouched for the person refuses the mint
// and writes nothing.
func TestProviderMintRefusesAChangedAccount(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(t *testing.T, db *DB, p LoginProvider)
		want   error
	}{
		{"suspended", func(t *testing.T, db *DB, _ LoginProvider) {
			off := true
			if _, err := db.UpdateUser("anna", Settings{Disabled: &off}); err != nil {
				t.Fatal(err)
			}
		}, ErrInactive},
		{"expired", func(t *testing.T, db *DB, _ LoginProvider) {
			execRaw(t, db, `UPDATE users SET account_expires_at = ? WHERE username = 'anna'`, toNS(loginNow.Add(-time.Hour)))
		}, ErrInactive},
		{"sign-in off", func(t *testing.T, db *DB, _ LoginProvider) {
			if err := db.SetSignInOff("anna", true, loginNow); err != nil {
				t.Fatal(err)
			}
		}, ErrSignInOff},
		{"unbound", func(t *testing.T, db *DB, _ LoginProvider) {
			if err := db.UnbindIdentity("anna"); err != nil {
				t.Fatal(err)
			}
		}, ErrNoSuchIdentity},
		{"bound to another account", func(t *testing.T, db *DB, p LoginProvider) {
			if err := db.UnbindIdentity("anna"); err != nil {
				t.Fatal(err)
			}
			mustUser(t, db, "bob")
			if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "bob"}, false, loginNow); err != nil {
				t.Fatal(err)
			}
		}, ErrNoSuchIdentity},
		{"login off", func(t *testing.T, db *DB, p LoginProvider) {
			if _, err := db.SetProviderEnabled(p.ID, false); err != nil {
				t.Fatal(err)
			}
		}, ErrProviderNotReady},
		{"credentials cleared", func(t *testing.T, db *DB, p LoginProvider) {
			if _, err := db.ClearProviderCredentials(p.ID); err != nil {
				t.Fatal(err)
			}
		}, ErrProviderNotReady},
		{"owes a redirect address", func(t *testing.T, db *DB, p LoginProvider) {
			if err := db.SetNeedsRedirect(p.ID, "https://new.example.test/login/callback"); err != nil {
				t.Fatal(err)
			}
		}, ErrProviderNotReady},
	} {
		t.Run(c.name, func(t *testing.T) {
			db, p := readyLogin(t)
			if _, err := db.MintToken("anna", "phone"); err != nil {
				t.Fatal(err)
			}
			c.change(t, db, p)
			before := providerTokenCount(t, db, "anna")
			if _, _, err := db.MintProviderSignIn("anna", p.ID, "U1", "MacBook", "macos", loginNow); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if after := providerTokenCount(t, db, "anna"); after != before {
				t.Fatalf("tokens %d -> %d across a refused mint", before, after)
			}
		})
	}
}

func TestProviderMintNeverTrims(t *testing.T) {
	defer func(n int) { MaxTokensPerAccount = n }(MaxTokensPerAccount)
	MaxTokensPerAccount = 3
	db, p := readyLogin(t)
	var ids []string
	for i := range 3 {
		if _, err := db.MintToken("anna", "device "+string(rune('a'+i))); err != nil {
			t.Fatal(err)
		}
	}
	u, err := db.User("anna")
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range u.Tokens {
		ids = append(ids, tok.ID)
	}
	if _, _, err := db.MintProviderSignIn("anna", p.ID, "U1", "MacBook", "macos", loginNow); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("err = %v, want ErrTooManyDevices", err)
	}
	u, err = db.User("anna")
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Tokens) != 3 {
		t.Fatalf("anna holds %d tokens, want the 3 she had", len(u.Tokens))
	}
	for i, tok := range u.Tokens {
		if tok.ID != ids[i] {
			t.Fatalf("token %d is %s, want %s", i, tok.ID, ids[i])
		}
	}
}

func TestProviderMintAdmitsAnAdmin(t *testing.T) {
	db, p := readyLogin(t)
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U9", Username: "root"}, true, loginNow); err != nil {
		t.Fatal(err)
	}
	u, raw, err := db.MintProviderSignIn("root", p.ID, "U9", "Admin's Mac", "macos", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if !u.IsAdmin() || raw == "" {
		t.Fatalf("mint = %+v, %q", u, raw)
	}
	if _, method, _ := tokenRow(t, db, raw); method != SignInMethodProvider {
		t.Fatalf("method = %q", method)
	}
}

func TestADeviceStartMovesThroughItsSteps(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	mustUser(t, db, "anna")
	created, err := db.CreateLoginStart(LoginStart{ProviderID: p.ID, Nonce: "n-1", Purpose: "device", DeviceRequest: "r1"},
		"state-1", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	s, err := db.ConsumeLoginStart("state-1", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if s.Purpose != "device" || s.DeviceRequest != "r1" {
		t.Fatalf("consumed start = %+v", s)
	}
	if err := db.ParkLoginStart(s, "code", loginNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := db.MoveLoginStart(s.ID, "choose", "device", "anna", loginNow.Add(2*time.Minute)); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("a move from the wrong step: err = %v, want ErrLoginExpired", err)
	}
	moved := loginNow.Add(2 * time.Minute)
	if err := db.MoveLoginStart(s.ID, "code", "device", "anna", moved); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ParkedStart("state-1", "code", moved); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("the start still reads at code: err = %v", err)
	}
	for i := 0; i < 2; i++ {
		got, err := db.ParkedStart("state-1", "device", moved)
		if err != nil {
			t.Fatalf("read %d: %v", i+1, err)
		}
		if got.ID != created.ID || got.DeviceRequest != "r1" || got.Username != "anna" || got.NextStep != "device" ||
			got.Purpose != "device" || !got.ExpiresAt.Equal(created.ExpiresAt) || !got.StoredAt().Equal(moved) {
			t.Fatalf("read %d = %+v stored at %v", i+1, got, got.StoredAt())
		}
	}
	if _, err := db.ParkedStart("state-1", "device", created.ExpiresAt); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("read at the expiry: err = %v, want ErrLoginExpired", err)
	}
	if _, err := db.TakeParkedStart("state-1", "device", moved); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ParkedStart("state-1", "device", moved); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("read after the take: err = %v, want ErrLoginExpired", err)
	}
	if err := db.MoveLoginStart(s.ID, "device", "code", "anna", moved); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("a move of a taken start: err = %v, want ErrLoginExpired", err)
	}

	// The callback parks a device start at device itself, and an expired
	// start does not move.
	if _, err := db.CreateLoginStart(LoginStart{ProviderID: p.ID, Nonce: "n-2", Purpose: "device", DeviceRequest: "r2"},
		"state-2", loginNow); err != nil {
		t.Fatal(err)
	}
	s2, err := db.ConsumeLoginStart("state-2", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	s2.Username = "anna"
	if err := db.ParkLoginStart(s2, "device", loginNow); err != nil {
		t.Fatal(err)
	}
	if got, err := db.ParkedStart("state-2", "device", loginNow); err != nil || got.DeviceRequest != "r2" {
		t.Fatalf("the parked device start = %+v, %v", got, err)
	}
	if err := db.MoveLoginStart(s2.ID, "device", "code", "anna", s2.ExpiresAt); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("a move at the expiry: err = %v, want ErrLoginExpired", err)
	}
	if _, err := db.ParkedStart("state-2", "", loginNow); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("a read of no step: err = %v, want ErrLoginExpired", err)
	}
}

func TestNoSessionAccountMintsNothing(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	if _, err := db.PutPick(Pick{ProviderID: p.ID, Subject: "U1", DisplayName: "Anna Smith", PickedBy: "admin",
		QuotaBytes: 1 << 20, PickedAt: loginNow}); err != nil {
		t.Fatal(err)
	}
	u, raw, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, PickKey: "U1", QuotaBytes: 1 << 20,
		Identity: Identity{Subject: "U1", DisplayName: "Anna Smith"}, Session: nil}, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if raw != "" || len(u.Tokens) != 0 || providerTokenCount(t, db, u.Username) != 0 {
		t.Fatalf("account %+v, session %q", u, raw)
	}
	if id, err := db.IdentityBySubject(p.ID, "U1"); err != nil || id.Username != u.Username {
		t.Fatalf("identity = %+v, %v", id, err)
	}
	if picks, err := db.Picks(p.ID); err != nil || len(picks) != 0 {
		t.Fatalf("picks = %v, %v; want none", picks, err)
	}
}
