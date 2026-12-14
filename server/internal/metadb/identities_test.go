package metadb

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func identityCount(t *testing.T, db *DB) int {
	t.Helper()
	var n int
	if err := db.r.QueryRow(`SELECT count(*) FROM user_identities`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCollisionGetsASuffix(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	readyProvider(t, db, p.ID)
	mustUser(t, db, "anna-smith")
	mustUser(t, db, "anna-smith-2")
	u, raw, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID,
		Identity: Identity{Subject: "U1", DisplayName: "Anna Smith", Email: "anna@example.test"}, QuotaBytes: 5 << 20}, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "anna-smith-3" {
		t.Fatalf("created %q, want anna-smith-3", u.Username)
	}
	if u.Role != RoleUser || !u.SlackOnly() || u.QuotaBytes != 5<<20 || raw != "" || len(u.Tokens) != 0 {
		t.Fatalf("created account = %+v, session %q", u, raw)
	}
	id, err := db.IdentityOf("anna-smith-3")
	if err != nil {
		t.Fatal(err)
	}
	if id.ProviderID != p.ID || id.Subject != "U1" || id.Email != "anna@example.test" || id.DisplayName != "Anna Smith" ||
		!id.BoundAt.Equal(loginNow) || id.LastCheckAt != nil {
		t.Fatalf("identity = %+v", id)
	}

	long := strings.Repeat("b", 32)
	mustUser(t, db, long)
	u, _, err = db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID,
		Identity: Identity{Subject: "U2", DisplayName: strings.Repeat("b", 40)}}, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Repeat("b", 30) + "-2"; u.Username != want {
		t.Fatalf("created %q, want %q", u.Username, want)
	}
}

func TestCreateBoundAccountMintsTheSession(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	readyProvider(t, db, p.ID)
	u, raw, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, Identity: Identity{Subject: "U1", DisplayName: "Anna"},
		Session: &NewWebSession{Label: "Safari", Keep: true}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, WebTokenPrefix) || len(u.Tokens) != 1 || u.Tokens[0].Kind != TokenKindWeb || !u.Tokens[0].Keep {
		t.Fatalf("account %+v, session %q", u, raw)
	}
	if got, _, err := db.UserByWebSession(raw, ClientInfo{}, time.Now(), false); err != nil || got.Username != u.Username {
		t.Fatalf("UserByWebSession = %q, %v", got.Username, err)
	}
	if _, _, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, Identity: Identity{Subject: "U1", DisplayName: "Anna"}},
		time.Now()); !errors.Is(err, ErrIdentityTaken) {
		t.Fatalf("second account for the subject: err = %v, want ErrIdentityTaken", err)
	}
}

func TestTwoFinishesOfOnePickMakeOneAccount(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	readyProvider(t, db, p.ID)
	if _, err := db.PutPick(Pick{ProviderID: p.ID, Subject: "U1", DisplayName: "Anna Smith", PickedBy: "admin",
		QuotaBytes: 1 << 20, PickedAt: loginNow}); err != nil {
		t.Fatal(err)
	}
	before, err := db.Users()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _, errs[i] = db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, PickKey: "U1", QuotaBytes: 1 << 20,
				Identity: Identity{Subject: "U1", DisplayName: "Anna Smith"}, Session: &NewWebSession{Label: "Safari"}}, loginNow.Add(time.Minute))
		}(i)
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrIdentityTaken), errors.Is(err, ErrNoAccess):
		default:
			t.Fatalf("unexpected error %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d finishes succeeded (%v), want 1", ok, errs)
	}
	after, err := db.Users()
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before)+1 || identityCount(t, db) != 1 {
		t.Fatalf("users %d -> %d, identities %d; want one of each", len(before), len(after), identityCount(t, db))
	}
	if picks, err := db.Picks(p.ID); err != nil || len(picks) != 0 {
		t.Fatalf("picks after the finish = %v, %v; want none", picks, err)
	}
}

func TestAMissingPickGivesNoAccess(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	readyProvider(t, db, p.ID)
	if _, _, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, PickKey: "U1",
		Identity: Identity{Subject: "U1", DisplayName: "Anna"}}, loginNow); !errors.Is(err, ErrNoAccess) {
		t.Fatalf("err = %v, want ErrNoAccess", err)
	}
	if identityCount(t, db) != 0 {
		t.Fatal("an identity was stored")
	}
}

func TestAPickIsListedMessagedAndDeleted(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	want := Pick{ProviderID: p.ID, Subject: "U1", DisplayName: "Anna", Email: "anna@example.test", PickedBy: "admin",
		QuotaBytes: 7, PickedAt: loginNow}
	if inserted, err := db.PutPick(want); err != nil || !inserted {
		t.Fatalf("PutPick = %v, %v, want inserted", inserted, err)
	}
	if _, claimed, err := db.ClaimPickMessage(p.ID, "U1", nil, loginNow.Add(time.Hour)); err != nil || !claimed {
		t.Fatalf("ClaimPickMessage = %v, %v", claimed, err)
	}
	picks, err := db.Picks(p.ID)
	if err != nil || len(picks) != 1 {
		t.Fatalf("Picks = %v, %v", picks, err)
	}
	got := picks[0]
	if got.MessagedAt == nil || !got.MessagedAt.Equal(loginNow.Add(time.Hour)) {
		t.Fatalf("MessagedAt = %v", got.MessagedAt)
	}
	got.MessagedAt = nil
	if got != want {
		t.Fatalf("pick = %+v, want %+v", got, want)
	}
	one, err := db.PickOf(p.ID, "U1")
	if err != nil || one.MessagedAt == nil || one.Subject != "U1" || one.QuotaBytes != 7 {
		t.Fatalf("PickOf = %+v, %v", one, err)
	}
	if err := db.DeletePick(p.ID, "U1"); err != nil {
		t.Fatal(err)
	}
	if picks, _ := db.Picks(p.ID); len(picks) != 0 {
		t.Fatalf("picks after delete = %v", picks)
	}
	if _, err := db.PickOf(p.ID, "U1"); !errors.Is(err, ErrNoSuchPick) {
		t.Fatalf("PickOf after delete: err = %v, want ErrNoSuchPick", err)
	}
}

func TestBindDropsTheNonAdminPassword(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	execRaw(t, db, `UPDATE login_providers SET enabled = 1 WHERE id = ?`, p.ID)
	mustUser(t, db, "bob")
	if _, err := db.MintToken("bob", "Mac"); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "bob"}, true, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	u, err := db.User("bob")
	if err != nil {
		t.Fatal(err)
	}
	if !u.SlackOnly() || len(u.Tokens) != 1 {
		t.Fatalf("bound account: marker %v, tokens %d; want the marker and the token kept", u.SlackOnly(), len(u.Tokens))
	}
}

func TestBindKeepsTheAdminPassword(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	before, _, err := db.CreateUser("root", "a-long-password", RoleAdmin, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "root"}, true, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	u, err := db.User("root")
	if err != nil {
		t.Fatal(err)
	}
	if u.PasswordHash != before.PasswordHash {
		t.Fatal("binding an administrator replaced its password")
	}
}

func TestASubjectBindsOnce(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	mustUser(t, db, "alice")
	mustUser(t, db, "bob")
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "alice", Email: "a@example.test"}, false, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "bob"}, false, nil, loginNow); !errors.Is(err, ErrIdentityTaken) {
		t.Fatalf("subject on a second account: err = %v, want ErrIdentityTaken", err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U2", Username: "alice"}, false, nil, loginNow); !errors.Is(err, ErrIdentityTaken) {
		t.Fatalf("second subject on the account: err = %v, want ErrIdentityTaken", err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "alice", Email: "new@example.test"}, true, nil,
		loginNow.Add(time.Hour)); err != nil {
		t.Fatalf("binding the same subject again: %v", err)
	}
	id, err := db.IdentityBySubject(p.ID, "U1")
	if err != nil {
		t.Fatal(err)
	}
	if id.Username != "alice" || id.Email != "a@example.test" || !id.BoundAt.Equal(loginNow) {
		t.Fatalf("identity after the repeat = %+v, want it unchanged", id)
	}
	if u, _ := db.User("alice"); u.SlackOnly() {
		t.Fatal("the repeat bind dropped the password")
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U3", Username: "nobody"}, false, nil, loginNow); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("bind to an unknown account: err = %v, want ErrUserNotFound", err)
	}
	if err := db.UnbindIdentity("alice", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.IdentityBySubject(p.ID, "U1"); !errors.Is(err, ErrNoSuchIdentity) {
		t.Fatalf("after unbind: err = %v, want ErrNoSuchIdentity", err)
	}
	if _, err := db.IdentityOf("alice"); !errors.Is(err, ErrNoSuchIdentity) {
		t.Fatalf("IdentityOf after unbind: err = %v, want ErrNoSuchIdentity", err)
	}
}

func TestUnbindSignsAPasswordlessAccountOut(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	execRaw(t, db, `UPDATE login_providers SET enabled = 1 WHERE id = ?`, p.ID)
	mustUser(t, db, "alice")
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "alice"}, true, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintToken("alice", "Mac"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintWebSession("alice", "Safari", false, loginNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	share := mustShare(t, db, CreateOptions{Name: "report", Owner: "alice"})
	if err := db.UnbindIdentity("alice", time.Now()); err != nil {
		t.Fatal(err)
	}
	if n := providerTokenCount(t, db, "alice"); n != 0 {
		t.Fatalf("tokens left after the unbind = %d, want 0", n)
	}
	if _, err := db.Share(share.ID); err != nil {
		t.Fatalf("the share: %v", err)
	}
}

func TestUnbindEndsOnlyTheLoginsSignInsOfAnAccountWithAPassword(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	if _, _, err := db.CreateUser("root", "a-long-password", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "bob")
	for _, name := range []string{"root", "bob"} {
		if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U-" + name, Username: name}, false, nil, loginNow); err != nil {
			t.Fatal(err)
		}
		if _, err := db.MintToken(name, "Mac"); err != nil {
			t.Fatal(err)
		}
		raw, err := db.MintWebSession(name, "Safari", false, loginNow.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		execRaw(t, db, `UPDATE tokens SET sign_in_method = ? WHERE sha256 = ?`, SignInMethodProvider, WebSessionHash(raw))
		if err := db.UnbindIdentity(name, time.Now()); err != nil {
			t.Fatal(err)
		}
		if n := providerTokenCount(t, db, name); n != 1 {
			t.Fatalf("%s: tokens left after the unbind = %d, want the password sign-in alone", name, n)
		}
	}
}

func TestNotAMemberRevokes(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	execRaw(t, db, `UPDATE login_providers SET enabled = 1 WHERE id = ?`, p.ID)
	mustUser(t, db, "alice")
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "alice"}, true, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintToken("alice", "Mac"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintWebSession("alice", "Safari", false, loginNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	share := mustShare(t, db, CreateOptions{Name: "report", Owner: "alice"})
	if err := db.RecordCheck(p.ID, "U1", "deactivated", true, loginNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := providerTokenCount(t, db, "alice"); n != 0 {
		t.Fatalf("tokens left = %d, want 0", n)
	}
	u, err := db.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	if !u.Active(loginNow.Add(time.Hour)) {
		t.Fatal("the account is no longer active")
	}
	if _, err := db.Share(share.ID); err != nil {
		t.Fatalf("the share: %v", err)
	}
	id, err := db.IdentityOf("alice")
	if err != nil {
		t.Fatal(err)
	}
	if id.LastCheck != "deactivated" || id.LastCheckAt == nil || !id.LastCheckAt.Equal(loginNow.Add(time.Hour)) {
		t.Fatalf("identity = %+v", id)
	}
}

func TestDueForCheckSkipsAccountsWithoutSessions(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	now := time.Now()
	bind := func(name, subject string) {
		t.Helper()
		mustUser(t, db, name)
		if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: subject, Username: name}, true, nil, now); err != nil {
			t.Fatal(err)
		}
	}
	bind("alice", "U1") // a device token, never checked
	if _, err := db.MintToken("alice", "Mac"); err != nil {
		t.Fatal(err)
	}
	bind("bob", "U2")   // nothing signed in
	bind("carol", "U3") // only a web session past its limits
	if _, err := db.MintWebSession("carol", "Safari", false, now.Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	bind("dave", "U4") // a live web session, checked long ago
	if _, err := db.MintWebSession("dave", "Safari", false, now); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordCheck(p.ID, "U4", "ok", false, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	bind("erin", "U5") // a device token, checked recently
	if _, err := db.MintToken("erin", "Mac"); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordCheck(p.ID, "U5", "ok", false, now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}

	due, err := db.DueForCheck(p.ID, now.Add(-time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, id := range due {
		names = append(names, id.Username)
	}
	if strings.Join(names, ",") != "alice,dave" {
		t.Fatalf("due = %v, want [alice dave]", names)
	}
	if due, err := db.DueForCheck(p.ID, now.Add(-time.Hour), 1); err != nil || len(due) != 1 || due[0].Username != "alice" {
		t.Fatalf("limit 1: %v, %v", due, err)
	}
}

// boundAlice is alice bound to subject U1 at a provider, keeping her
// password, with a confirmed second factor when withFactor (confirmed at
// loginNow); it answers the provider, the factor's secret and its recovery
// codes.
func boundAlice(t *testing.T, db *DB, withFactor bool) (LoginProvider, string, []string) {
	t.Helper()
	p := newProvider(t, db)
	mustUser(t, db, "alice")
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "alice"}, false, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	if !withFactor {
		return p, "", nil
	}
	secret, err := db.StartTOTP("alice")
	if err != nil {
		t.Fatal(err)
	}
	codes, err := db.ConfirmTOTP("alice", codeAt(t, secret, loginNow), loginNow)
	if err != nil {
		t.Fatal(err)
	}
	return p, secret, codes
}

func TestAnIdentitySignInNeedsTheBindingAndAnAccountThatSignsIn(t *testing.T) {
	db := openTest(t)
	p, _, _ := boundAlice(t, db, false)
	readyProvider(t, db, p.ID)
	mustUser(t, db, "bob")
	in := IdentitySignIn{ProviderID: p.ID, Subject: "U1", Username: "alice", Label: "Web browser · Safari", Keep: true}
	u, raw, err := db.MintWebSessionForIdentity(in, time.Now())
	if err != nil || u.Username != "alice" || !strings.HasPrefix(raw, WebTokenPrefix) {
		t.Fatalf("mint = %q %q, %v", u.Username, raw, err)
	}
	if got, tok, err := db.UserByWebSession(raw, ClientInfo{}, time.Now(), false); err != nil || got.Username != "alice" || !tok.Keep {
		t.Fatalf("UserByWebSession = %q keep %v, %v", got.Username, tok.Keep, err)
	}

	other := in
	other.Username = "bob"
	if _, _, err := db.MintWebSessionForIdentity(other, time.Now()); !errors.Is(err, ErrNoAccess) {
		t.Fatalf("the identity bound to another account: err = %v, want ErrNoAccess", err)
	}
	other = in
	other.ProviderID = "another"
	if _, _, err := db.MintWebSessionForIdentity(other, time.Now()); !errors.Is(err, ErrProviderNotReady) {
		t.Fatalf("another provider: err = %v, want ErrProviderNotReady", err)
	}
	// A login turned off while the sign-in was under way signs nobody in.
	execRaw(t, db, `UPDATE login_providers SET enabled = 0 WHERE id = ?`, p.ID)
	if _, _, err := db.MintWebSessionForIdentity(in, time.Now()); !errors.Is(err, ErrProviderNotReady) {
		t.Fatalf("a login turned off: err = %v, want ErrProviderNotReady", err)
	}
	if _, _, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, Identity: Identity{Subject: "U9"},
		Session: &NewWebSession{Label: "x"}}, time.Now()); !errors.Is(err, ErrProviderNotReady) {
		t.Fatalf("an account made through a login turned off: err = %v, want ErrProviderNotReady", err)
	}
	readyProvider(t, db, p.ID)

	off := true
	if _, err := db.UpdateUser("alice", Settings{Disabled: &off}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.MintWebSessionForIdentity(in, time.Now()); !errors.Is(err, ErrInactive) {
		t.Fatalf("a suspended account: err = %v, want ErrInactive", err)
	}
	on := false
	if _, err := db.UpdateUser("alice", Settings{Disabled: &on}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSignInOff("alice", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.MintWebSessionForIdentity(in, time.Now()); !errors.Is(err, ErrSignInOff) {
		t.Fatalf("an account signed off: err = %v, want ErrSignInOff", err)
	}
	if err := db.SetSignInOff("alice", false, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := db.UnbindIdentity("alice", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.MintWebSessionForIdentity(in, time.Now()); !errors.Is(err, ErrNoAccess) {
		t.Fatalf("an unbound account: err = %v, want ErrNoAccess", err)
	}
}

// The code step's mint: a wrong code leaves the parked start for another
// try, the right one spends it, and a second right code finds it spent and
// spends nothing of its own.
func TestAnIdentitySignInSpendsItsParkedStartOnce(t *testing.T) {
	db := openTest(t)
	p, secret, codes := boundAlice(t, db, true)
	readyProvider(t, db, p.ID)
	newStart(t, db, p.ID, "state-1")
	s, err := db.ConsumeLoginStart("state-1", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	s.Username, s.VerifiedSubject = "alice", "U1"
	if err := db.ParkLoginStart(s, "code", loginNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	in := IdentitySignIn{ProviderID: p.ID, Subject: "U1", Username: "alice", StartID: s.ID, Label: "web"}
	if _, _, err := db.MintWebSessionForIdentity(in, loginNow.Add(time.Minute)); !errors.Is(err, ErrTOTPRequired) {
		t.Fatalf("no code: err = %v, want ErrTOTPRequired", err)
	}
	in.Code = "000000"
	if _, _, err := db.MintWebSessionForIdentity(in, loginNow.Add(time.Minute)); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("a wrong code: err = %v, want ErrTOTPInvalid", err)
	}
	if _, err := db.TakeParkedStart("state-1", "code", loginNow.Add(time.Minute)); err != nil {
		t.Fatalf("the start after a wrong code: %v", err)
	}
	in.Code = codeAt(t, secret, loginNow.Add(time.Minute))
	if _, raw, err := db.MintWebSessionForIdentity(in, loginNow.Add(time.Minute)); err != nil || raw == "" {
		t.Fatalf("the right code: %q, %v", raw, err)
	}
	in.Code = codes[0]
	if _, _, err := db.MintWebSessionForIdentity(in, loginNow.Add(time.Minute)); !errors.Is(err, ErrLoginExpired) {
		t.Fatalf("a second right code: err = %v, want ErrLoginExpired", err)
	}
	if err := db.VerifySecondFactor("alice", codes[0], loginNow.Add(time.Minute)); err != nil {
		t.Fatalf("the recovery code the refused sign-in sent is spent: %v", err)
	}
	u, err := db.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Tokens) != 1 {
		t.Fatalf("alice holds %d sessions, want 1", len(u.Tokens))
	}
}

// A bind reads in its own transaction whether the account can sign in, so a
// suspension or a sign-in turned off just before it refuses the bind.
func TestBindRefusesAnAccountThatCannotSignIn(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	mustUser(t, db, "alice")
	mustUser(t, db, "bob")
	off := true
	if _, err := db.UpdateUser("alice", Settings{Disabled: &off}); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "alice"}, true, nil, loginNow); !errors.Is(err, ErrInactive) {
		t.Fatalf("bind to a suspended account: err = %v, want ErrInactive", err)
	}
	if err := db.SetSignInOff("bob", true, loginNow); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U2", Username: "bob"}, true, nil, loginNow); !errors.Is(err, ErrSignInOff) {
		t.Fatalf("bind to an account signed off: err = %v, want ErrSignInOff", err)
	}
	for _, name := range []string{"alice", "bob"} {
		if _, err := db.IdentityOf(name); !errors.Is(err, ErrNoSuchIdentity) {
			t.Fatalf("%s is bound after a refused bind: %v", name, err)
		}
	}
	if u, _ := db.User("alice"); u.SlackOnly() {
		t.Fatal("a refused bind dropped the password")
	}
}

// A second pick of the same person is not stored over the first.
func TestAPickIsStoredOnce(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	first := Pick{ProviderID: p.ID, Subject: "U1", PickedBy: "admin", QuotaBytes: 7, PickedAt: loginNow}
	if inserted, err := db.PutPick(first); err != nil || !inserted {
		t.Fatalf("first PutPick = %v, %v, want inserted", inserted, err)
	}
	second := first
	second.QuotaBytes, second.PickedBy = 9, "other"
	if inserted, err := db.PutPick(second); err != nil || inserted {
		t.Fatalf("second PutPick = %v, %v, want not inserted", inserted, err)
	}
	if got, err := db.PickOf(p.ID, "U1"); err != nil || got.QuotaBytes != 7 || got.PickedBy != "admin" {
		t.Fatalf("pick = %+v, %v, want the first", got, err)
	}
	if _, err := db.PutPick(Pick{ProviderID: "missing", Subject: "U1", PickedAt: loginNow}); !errors.Is(err, ErrNoSuchProvider) {
		t.Fatalf("a pick of an unknown login: err = %v", err)
	}
}

// Sending a picked person the link is claimed first: of two claims one
// wins, a released claim can be claimed again, and a resend claim waits for
// the last send to be older than the limit.
func TestAPickMessageIsClaimedOnce(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	if _, err := db.PutPick(Pick{ProviderID: p.ID, Subject: "U1", PickedBy: "admin", PickedAt: loginNow}); err != nil {
		t.Fatal(err)
	}
	claim := func(olderThan *time.Time, now time.Time) bool {
		t.Helper()
		_, ok, err := db.ClaimPickMessage(p.ID, "U1", olderThan, now)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	var wg sync.WaitGroup
	wins := make([]bool, 2)
	for i := range wins {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, ok, err := db.ClaimPickMessage(p.ID, "U1", nil, loginNow)
			wins[i] = ok && err == nil
		}(i)
	}
	wg.Wait()
	if wins[0] == wins[1] {
		t.Fatalf("two first claims: %v, want exactly one", wins)
	}
	if err := db.ReleasePickMessage(p.ID, "U1", PickClaim{At: loginNow.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	if claim(nil, loginNow.Add(2*time.Second)) {
		t.Fatal("a release naming another claim freed the pick")
	}
	if err := db.ReleasePickMessage(p.ID, "U1", PickClaim{At: loginNow}); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.PickOf(p.ID, "U1"); got.MessagedAt != nil {
		t.Fatalf("after the release: messaged %v", got.MessagedAt)
	}
	if !claim(nil, loginNow) {
		t.Fatal("a released pick cannot be claimed again")
	}
	inside := loginNow.Add(30 * time.Second)
	if claim(ptrTime(inside.Add(-time.Minute)), inside) {
		t.Fatal("a resend 30 s after the last send was claimed")
	}
	after := loginNow.Add(61 * time.Second)
	if !claim(ptrTime(after.Add(-time.Minute)), after) {
		t.Fatal("a resend past the limit was not claimed")
	}
	if _, ok, err := db.ClaimPickMessage(p.ID, "U9", nil, loginNow); err != nil || ok {
		t.Fatalf("a claim on someone not picked = %v, %v", ok, err)
	}
}

// A resend's claim carries the send it replaced, and giving it back restores
// that send's time: a person already sent the link never reads as unsent
// because a later resend failed.
func TestAFailedResendKeepsTheEarlierSend(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	if _, err := db.PutPick(Pick{ProviderID: p.ID, Subject: "U1", PickedBy: "admin", PickedAt: loginNow}); err != nil {
		t.Fatal(err)
	}
	first, ok, err := db.ClaimPickMessage(p.ID, "U1", nil, loginNow)
	if err != nil || !ok || first.Previous != nil || !first.At.Equal(loginNow) {
		t.Fatalf("the first claim = %+v, %v, %v; want claimed with no earlier send", first, ok, err)
	}
	later := loginNow.Add(2 * time.Minute)
	resend, ok, err := db.ClaimPickMessage(p.ID, "U1", ptrTime(later.Add(-time.Minute)), later)
	if err != nil || !ok || resend.Previous == nil || !resend.Previous.Equal(loginNow) {
		t.Fatalf("the resend's claim = %+v, %v, %v; want claimed over the first send", resend, ok, err)
	}
	if err := db.ReleasePickMessage(p.ID, "U1", resend); err != nil {
		t.Fatal(err)
	}
	if got, err := db.PickOf(p.ID, "U1"); err != nil || got.MessagedAt == nil || !got.MessagedAt.Equal(loginNow) {
		t.Fatalf("after the failed resend: messaged %v, %v; want the first send's time", got.MessagedAt, err)
	}
	// A release that no longer holds the row changes nothing.
	if err := db.ReleasePickMessage(p.ID, "U1", resend); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.PickOf(p.ID, "U1"); got.MessagedAt == nil || !got.MessagedAt.Equal(loginNow) {
		t.Fatalf("a stale release moved the send to %v", got.MessagedAt)
	}
}

// AccountIdentities reads the named accounts' identities, or every
// account's, with their provider's kind and label.
func TestAccountIdentitiesCarryTheirProvider(t *testing.T) {
	db := openTest(t)
	p := provisioned(t, db)
	for _, name := range []string{"alice", "bob", "carol"} {
		mustUser(t, db, name)
	}
	for _, b := range []struct{ subject, name string }{{"U1", "alice"}, {"U2", "bob"}} {
		if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: b.subject, Username: b.name, DisplayName: b.name + " at work"},
			false, nil,
			loginNow); err != nil {
			t.Fatal(err)
		}
	}
	all, err := db.AccountIdentities()
	if err != nil || len(all) != 2 || len(all["alice"]) != 1 || len(all["bob"]) != 1 || all["carol"] != nil {
		t.Fatalf("every account's identities = %+v, %v; want alice's and bob's", all, err)
	}
	a := all["alice"][0]
	if a.ProviderID != p.ID || a.Subject != "U1" || a.Kind != "slack" || a.Label != "Example" || a.DisplayName != "alice at work" {
		t.Fatalf("alice's identity = %+v", a)
	}
	some, err := db.AccountIdentities("bob", "carol")
	if err != nil || len(some) != 1 || len(some["bob"]) != 1 {
		t.Fatalf("bob's and carol's identities = %+v, %v; want bob's alone", some, err)
	}
}

// The people a recheck probes: the provider's bound people outside the ones
// it skips, those last answered a member first, most recently checked first,
// then the rest; another provider's never.
func TestProbeCandidatesPutRecentMembersFirst(t *testing.T) {
	db := openTest(t)
	p := provisioned(t, db)
	for _, name := range []string{"ann", "ben", "cat", "dan", "eve"} {
		bindIdentity(t, db, p.ID, name, true)
	}
	for _, c := range []struct {
		name, status string
		at           time.Duration
	}{{"ann", "member", time.Hour}, {"ben", "member", 3 * time.Hour}, {"cat", "deactivated", 4 * time.Hour}} {
		if err := db.RecordCheck(p.ID, "sub-"+c.name, c.status, false, loginNow.Add(c.at)); err != nil {
			t.Fatal(err)
		}
	}
	names := func(skip []string, limit int) []string {
		t.Helper()
		ids, err := db.ProbeCandidates(p.ID, skip, limit)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, id := range ids {
			out = append(out, id.Username)
		}
		return out
	}
	if got := names(nil, 3); !slices.Equal(got, []string{"ben", "ann", "cat"}) {
		t.Fatalf("probes = %v, want ben, ann, cat", got)
	}
	if got := names([]string{"sub-ben", "sub-cat"}, 3); !slices.Equal(got, []string{"ann", "dan", "eve"}) {
		t.Fatalf("probes skipping ben and cat = %v, want ann, dan, eve", got)
	}
	if got := names(nil, 1); !slices.Equal(got, []string{"ben"}) {
		t.Fatalf("one probe = %v, want ben", got)
	}
	if got, err := db.ProbeCandidates("other", nil, 3); err != nil || len(got) != 0 {
		t.Fatalf("another provider's probes = %v, %v", got, err)
	}
}

// A person bound by any route holds no pick: binding them (an admin's link,
// a connect) and creating their account without the pick (auto-create)
// each delete it in the binding's own transaction, so an unlink later finds
// no pick to re-admit them with.
func TestABindingDeletesThePersonsPick(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	readyProvider(t, db, p.ID)
	mustUser(t, db, "anna")
	for _, subject := range []string{"U1", "U2"} {
		if _, err := db.PutPick(Pick{ProviderID: p.ID, Subject: subject, DisplayName: subject, PickedBy: "admin",
			QuotaBytes: 1 << 20, PickedAt: loginNow}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "anna"}, true, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PickOf(p.ID, "U1"); !errors.Is(err, ErrNoSuchPick) {
		t.Fatalf("U1's pick after the binding: err = %v, want ErrNoSuchPick", err)
	}
	if err := db.UnbindIdentity("anna", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PickOf(p.ID, "U1"); !errors.Is(err, ErrNoSuchPick) {
		t.Fatalf("U1's pick after the unlink: err = %v, want ErrNoSuchPick", err)
	}

	if _, _, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID,
		Identity: Identity{Subject: "U2", DisplayName: "Bob"}}, loginNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PickOf(p.ID, "U2"); !errors.Is(err, ErrNoSuchPick) {
		t.Fatalf("U2's pick after an account made without it: err = %v, want ErrNoSuchPick", err)
	}

	// A refused binding keeps the pick.
	if _, err := db.PutPick(Pick{ProviderID: p.ID, Subject: "U3", DisplayName: "U3", PickedBy: "admin", PickedAt: loginNow}); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U3", Username: "nobody"}, true, nil, loginNow); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("binding to no account: err = %v", err)
	}
	if _, err := db.PickOf(p.ID, "U3"); err != nil {
		t.Fatalf("U3's pick after a refused binding: %v", err)
	}
}

// A pick marked left is refused a message claim, and one back again is
// claimed.
func TestAPickWhoLeftClaimsNoMessage(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	if _, err := db.PutPick(Pick{ProviderID: p.ID, Subject: "U1", PickedBy: "admin", PickedAt: loginNow}); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkPicks(p.ID, []string{"U1"}, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	if _, claimed, err := db.ClaimPickMessage(p.ID, "U1", nil, loginNow); claimed || !errors.Is(err, ErrPickLeft) {
		t.Fatalf("a claim for a pick who left = %v, %v; want ErrPickLeft", claimed, err)
	}
	if k, err := db.PickOf(p.ID, "U1"); err != nil || k.MessagedAt != nil {
		t.Fatalf("the pick after the refused claim = %+v, %v", k, err)
	}
	if err := db.MarkPicks(p.ID, nil, []string{"U1"}, loginNow); err != nil {
		t.Fatal(err)
	}
	if _, claimed, err := db.ClaimPickMessage(p.ID, "U1", nil, loginNow); !claimed || err != nil {
		t.Fatalf("a claim for a pick back again = %v, %v", claimed, err)
	}
}

// An answer read before the one recorded changes nothing: a leaver's answer
// from a pass that began before the person signed in again neither replaces
// the newer member answer nor ends the session that sign-in made.
func TestAnOlderAnswerDoesNotUndoANewerOne(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	readyProvider(t, db, p.ID)
	mustUser(t, db, "alice")
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "alice"}, true, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	passBegan, signedIn := loginNow.Add(time.Hour), loginNow.Add(time.Hour+time.Minute)
	if err := db.RecordCheck(p.ID, "U1", "member", false, signedIn); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintToken("alice", "Mac"); err != nil {
		t.Fatal(err)
	}
	ended, err := db.RecordCheckEnded(p.ID, "U1", "deactivated", true, passBegan)
	if err != nil || ended {
		t.Fatalf("an older leaver's answer: ended %v, %v; want nothing ended", ended, err)
	}
	if n := providerTokenCount(t, db, "alice"); n != 1 {
		t.Fatalf("tokens after the older answer = %d, want the session kept", n)
	}
	if id, _ := db.IdentityOf("alice"); id.LastCheck != "member" || !id.LastCheckAt.Equal(signedIn) {
		t.Fatalf("the recorded answer = %q at %v, want the newer member answer", id.LastCheck, id.LastCheckAt)
	}
	if ended, err := db.RecordCheckEnded(p.ID, "U1", "deactivated", true, signedIn.Add(time.Minute)); err != nil || !ended {
		t.Fatalf("a newer leaver's answer: ended %v, %v; want the session ended", ended, err)
	}
}

func TestIdentityNamesAnswersOnlyBoundAccounts(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	mustUser(t, db, "alice")
	mustUser(t, db, "bob")
	mustUser(t, db, "carol")
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "alice", DisplayName: "Anna P."}, false, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U2", Username: "bob"}, false, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	got, err := db.IdentityNames([]string{"alice", "bob", "carol", "nobody"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["alice"] != "Anna P." {
		t.Fatalf("IdentityNames = %v, want alice bound with her name and bob with an empty one", got)
	}
	if name, ok := got["bob"]; !ok || name != "" {
		t.Fatalf("bob = %q, %v; want present and empty", name, ok)
	}
	if empty, err := db.IdentityNames(nil); err != nil || len(empty) != 0 {
		t.Fatalf("no names: %v, %v", empty, err)
	}
}

func TestAPersonsNameIsTheProvidersThenTheAdmins(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	mustUser(t, db, "anna")
	mustUser(t, db, "bob")
	mustUser(t, db, "cyd")
	typed := "Anna Admin-Typed"
	if _, err := db.UpdateUser("anna", Settings{DisplayName: &typed}); err != nil {
		t.Fatal(err)
	}
	cyName := "Cy Admin"
	if _, err := db.UpdateUser("cyd", Settings{DisplayName: &cyName}); err != nil {
		t.Fatal(err)
	}
	want := func(user, name string) {
		t.Helper()
		got, err := db.DisplayNameOf(user)
		if err != nil || got != name {
			t.Fatalf("DisplayNameOf(%q) = %q, %v; want %q", user, got, err, name)
		}
	}
	want("anna", typed)
	want("bob", "")
	want("nobody", "")
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "anna", DisplayName: "Anna Provider"}, false, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	want("anna", "Anna Provider")
	// An identity with no name does not hide the administrator's.
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U2", Username: "cyd"}, false, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	want("cyd", cyName)
	got, err := db.DisplayNames([]string{"anna", "bob", "cyd"})
	if err != nil {
		t.Fatal(err)
	}
	if got["anna"] != "Anna Provider" || got["bob"] != "" || got["cyd"] != cyName {
		t.Fatalf("DisplayNames = %v", got)
	}
	// IdentityNames stays identity-only.
	in, err := db.IdentityNames([]string{"anna", "bob", "cyd"})
	if err != nil {
		t.Fatal(err)
	}
	if _, bound := in["bob"]; bound || in["anna"] != "Anna Provider" || in["cyd"] != "" {
		t.Fatalf("IdentityNames = %v", in)
	}
	if err := db.UnbindIdentity("anna", time.Now()); err != nil {
		t.Fatal(err)
	}
	want("anna", typed)
}
