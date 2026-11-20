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

// An account with a confirmed second factor gets an app token only when the
// browser flow passed that factor: the plain mint refuses it and writes
// nothing, the mint past the factor admits it.
func TestProviderMintNeedsThePassedFactor(t *testing.T) {
	db, p := readyLogin(t)
	secret, err := db.StartTOTP("anna")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ConfirmTOTP("anna", codeAt(t, secret, loginNow), loginNow); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.MintProviderSignIn("anna", p.ID, "U1", "MacBook", "macos", loginNow); !errors.Is(err, ErrTOTPRequired) {
		t.Fatalf("a mint the factor was not passed for: err = %v, want ErrTOTPRequired", err)
	}
	if n := tokenRows(t, db, "anna"); n != 0 {
		t.Fatalf("anna holds %d tokens after the refusal", n)
	}
	u, raw, err := db.MintProviderSignInAs(ProviderSignIn{Username: "anna", ProviderID: p.ID, Subject: "U1", Label: "MacBook",
		Platform: "macos", FactorPassed: true}, loginNow)
	if err != nil || raw == "" || u.Username != "anna" {
		t.Fatalf("the mint past the factor = %q %q, %v", u.Username, raw, err)
	}
	if _, method, _ := tokenRow(t, db, raw); method != SignInMethodProvider {
		t.Fatalf("method = %q", method)
	}
	// The factor passed admits an account without one as well.
	mustUser(t, db, "bob")
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U2", Username: "bob"}, false, loginNow); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.MintProviderSignInAs(ProviderSignIn{Username: "bob", ProviderID: p.ID, Subject: "U2", Label: "MacBook",
		Platform: "macos", FactorPassed: true}, loginNow); err != nil {
		t.Fatal(err)
	}
}

// parkedDeviceCode parks a start of purpose for alice (bound to U1) at
// "code" under the state raw and answers it.
func parkedDeviceCode(t *testing.T, db *DB, providerID, purpose, raw string) LoginStart {
	t.Helper()
	if _, err := db.CreateLoginStart(LoginStart{ProviderID: providerID, Nonce: "n-1", Purpose: purpose, DeviceRequest: "r1"},
		raw, loginNow); err != nil {
		t.Fatal(err)
	}
	s, err := db.ConsumeLoginStart(raw, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	s.Username, s.VerifiedSubject = "alice", "U1"
	if err := db.ParkLoginStart(s, "code", loginNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	return s
}

// The code step of an app's sign-in: the account's second factor is checked
// as a web sign-in's is, and the right code moves the device start on to
// "device" in the same transaction, minting nothing. A wrong code, or an
// account that can no longer sign in, leaves the start at "code"; a start
// that is not an app's, or one already moved, spends no code.
func TestADeviceCodeMovesTheStartOn(t *testing.T) {
	db := openTest(t)
	p, secret, codes := boundAlice(t, db, true)
	s := parkedDeviceCode(t, db, p.ID, "device", "state-1")
	at := loginNow.Add(time.Minute)
	in := IdentitySignIn{ProviderID: p.ID, Subject: "U1", Username: "alice", StartID: s.ID}
	if _, err := db.PassDeviceCode(in, at); !errors.Is(err, ErrTOTPRequired) {
		t.Fatalf("no code: err = %v, want ErrTOTPRequired", err)
	}
	in.Code = "000000"
	if _, err := db.PassDeviceCode(in, at); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("a wrong code: err = %v, want ErrTOTPInvalid", err)
	}
	if err := db.SetSignInOff("alice", true, at); err != nil {
		t.Fatal(err)
	}
	in.Code = codes[0]
	if _, err := db.PassDeviceCode(in, at); !errors.Is(err, ErrSignInOff) {
		t.Fatalf("an account signed off: err = %v, want ErrSignInOff", err)
	}
	if err := db.SetSignInOff("alice", false, at); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ParkedStart("state-1", "code", at); err != nil {
		t.Fatalf("the start after the refusals: %v", err)
	}

	in.Code = codeAt(t, secret, at)
	moved := at.Add(time.Second)
	u, err := db.PassDeviceCode(in, moved)
	if err != nil || u.Username != "alice" {
		t.Fatalf("the right code = %q, %v", u.Username, err)
	}
	got, err := db.ParkedStart("state-1", "device", moved)
	if err != nil || got.Username != "alice" || got.DeviceRequest != "r1" || got.VerifiedSubject != "U1" ||
		!got.StoredAt().Equal(moved) {
		t.Fatalf("the moved start = %+v, %v", got, err)
	}
	if _, err := db.ParkedStart("state-1", "code", moved); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("the start still at code: err = %v", err)
	}
	if len(u.Tokens) != 0 {
		t.Fatalf("the code step minted %d tokens", len(u.Tokens))
	}
	in.Code = codes[1]
	if _, err := db.PassDeviceCode(in, moved); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("a second right code: err = %v, want ErrLoginExpired", err)
	}
	if err := db.VerifySecondFactor("alice", codes[1], moved); err != nil {
		t.Fatalf("the recovery code the refused step sent is spent: %v", err)
	}

	web := parkedDeviceCode(t, db, p.ID, "sign-in", "state-2")
	in.StartID, in.Code = web.ID, codes[2]
	if _, err := db.PassDeviceCode(in, moved); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("a web sign-in's start: err = %v, want ErrLoginExpired", err)
	}
	if err := db.VerifySecondFactor("alice", codes[2], moved); err != nil {
		t.Fatalf("the recovery code a web start's refusal sent is spent: %v", err)
	}
	if _, err := db.ParkedStart("state-2", "code", moved); err != nil {
		t.Fatalf("the web start after the refusal: %v", err)
	}
}

// A mint naming its approver stamps it on the token as a phone-approved
// sign-in's approver is stamped; one naming none leaves it empty.
func TestProviderMintStampsItsApprover(t *testing.T) {
	db, p := readyLogin(t)
	_, raw, err := db.MintProviderSignInAs(ProviderSignIn{Username: "anna", ProviderID: p.ID, Subject: "U1", Label: "Pi",
		Platform: "linux", ApprovedBy: "a browser with a typed code"}, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	_, plain, err := db.MintProviderSignIn("anna", p.ID, "U1", "MacBook", "macos", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	u, err := db.User("anna")
	if err != nil {
		t.Fatal(err)
	}
	approvers := map[string]string{}
	for _, tok := range u.Tokens {
		approvers[tok.Label] = tok.ApprovedByLabel
	}
	if approvers["Pi"] != "a browser with a typed code" || approvers["MacBook"] != "" {
		t.Fatalf("approvers = %v", approvers)
	}
	var stored any
	if err := db.r.QueryRow(`SELECT approved_by_label FROM tokens WHERE sha256 = ?`, TokenHash(plain)).Scan(&stored); err != nil ||
		stored != nil {
		t.Fatalf("a mint naming no approver stored %v, %v; want NULL", stored, err)
	}
	if _, method, _ := tokenRow(t, db, raw); method != SignInMethodProvider {
		t.Fatalf("method = %q", method)
	}
}
