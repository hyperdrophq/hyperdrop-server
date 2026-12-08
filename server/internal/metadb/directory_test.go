package metadb

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// directorySignIns is a verified, enabled google login whose sign-ins end
// on a schedule, with two accounts bound to it holding sign-ins minted at t0
// through the login, each limited: mia, holding the marker, a phone and a
// kept web session; boss, an administrator with a password of its own, a
// password device token (given an end of its own at t0+10 days), a phone the
// login signed in and a phone added through that phone's device link.
type directorySignIns struct {
	db                         *DB
	p                          LoginProvider
	miaPhone, miaKept          string
	bossPassword, bossProvider string
	bossProviderID, bossLinked string
	t0                         time.Time
}

func newDirectorySignIns(t *testing.T) directorySignIns {
	t.Helper()
	db := openTest(t)
	t0 := loginNow
	if _, _, err := db.CreateUser("root", "pw-root", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	p, err := db.CreateLoginProvider("google", 0, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetProviderCredentials(p.ID, "client-1", "Acme", "", []LoginTenant{{ID: "acme.example", Label: "acme.example"}},
		ProviderSecrets{ClientSecret: "the-client-secret"}, "", t0); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetProviderEnabled(p.ID, true, limitedIf(true), t0); err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "mia")
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "M1", Username: "mia"}, true, limitedIf(true), t0); err != nil {
		t.Fatal(err)
	}
	if !mustUserRow(t, db, "mia").SlackOnly() {
		t.Fatal("mia kept her password")
	}
	if _, _, err := db.CreateUser("boss", "pw-boss", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "B1", Username: "boss"}, true, limitedIf(true), t0); err != nil {
		t.Fatal(err)
	}
	s := directorySignIns{db: db, p: p, t0: t0}
	_, s.miaPhone, err = db.MintProviderSignInAs(ProviderSignIn{Username: "mia", ProviderID: p.ID, Subject: "M1",
		Label: "Mia's iPhone", Platform: "ios", Limited: limitedIf(true)}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, s.miaKept, err = db.MintWebSessionForIdentity(IdentitySignIn{ProviderID: p.ID, Subject: "M1", Username: "mia",
		Label: "Web browser", Keep: true, Limited: limitedIf(true)}, t0); err != nil {
		t.Fatal(err)
	}
	if s.bossPassword, err = db.MintTokenCreatedAt("boss", "Boss's laptop", t0); err != nil {
		t.Fatal(err)
	}
	execRaw(t, db, `UPDATE tokens SET expires_at = ? WHERE sha256 = ?`, toNS(t0.Add(10*24*time.Hour)), TokenHash(s.bossPassword))
	u, raw, err := db.MintProviderSignInAs(ProviderSignIn{Username: "boss", ProviderID: p.ID, Subject: "B1",
		Label: "Boss's iPhone", Platform: "ios", Limited: limitedIf(true)}, t0)
	if err != nil {
		t.Fatal(err)
	}
	s.bossProvider, s.bossProviderID = raw, tokenNamedIn(t, u, TokenHash(raw)).ID
	_, secret, err := db.MintDeviceLink("boss", s.bossProviderID, "mark", false, t0)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := db.ClaimDeviceLink(secret, "Pixel 9", "android", "mark", t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ApproveDeviceLink("boss", s.bossProviderID, claim.LinkID, claim.Number, t0); err != nil {
		t.Fatal(err)
	}
	if _, s.bossLinked, _, err = db.SpendDeviceLink(claim.ClaimID, claim.PollSecret, t0); err != nil {
		t.Fatal(err)
	}
	return s
}

// token is name's token whose hash is hash, as the list reads it.
func (s directorySignIns) token(t *testing.T, name, hash string) Token {
	t.Helper()
	return tokenNamedIn(t, mustUserRow(t, s.db, name), hash)
}

func (s directorySignIns) set(t *testing.T, state string, at time.Time) {
	t.Helper()
	if err := s.db.SetDirectoryState(s.p.ID, state, at); err != nil {
		t.Fatalf("SetDirectoryState(%q) = %v", state, err)
	}
}

func TestTheDirectoryStateIsStored(t *testing.T) {
	t.Parallel()
	s := newDirectorySignIns(t)
	if p, err := s.db.LoginProvider(s.p.ID); err != nil || p.DirectoryState != "" {
		t.Fatalf("a new login's directory state = %q, %v; want none", p.DirectoryState, err)
	}
	for _, state := range []string{DirectoryConnecting, DirectoryActive, ""} {
		s.set(t, state, s.t0)
		if p, err := s.db.LoginProvider(s.p.ID); err != nil || p.DirectoryState != state {
			t.Fatalf("after %q the state reads %q, %v", state, p.DirectoryState, err)
		}
	}
	if err := s.db.SetDirectoryState(s.p.ID, "none", s.t0); err == nil {
		t.Fatal("an unknown state was taken")
	}
	if err := s.db.SetDirectoryState("nosuchlogin", DirectoryActive, s.t0); !errors.Is(err, ErrNoSuchProvider) {
		t.Fatalf("an unknown login = %v, want ErrNoSuchProvider", err)
	}
}

func TestActivatingClearsTheEnds(t *testing.T) {
	t.Parallel()
	s := newDirectorySignIns(t)
	used := s.t0.Add(12 * time.Hour)
	if _, _, err := s.db.UserByWebSession(s.miaKept, ClientInfo{}, used, true); err != nil {
		t.Fatal(err)
	}
	t1 := s.t0.Add(24 * time.Hour)
	s.set(t, DirectoryActive, t1)

	if u, err := s.db.userByToken(s.miaPhone, ClientInfo{}, s.t0.Add(31*24*time.Hour)); err != nil || u.Username != "mia" {
		t.Fatalf("mia's phone 31 days after its mint = %q, %v", u.Username, err)
	}
	unused := t1.Add(LimitedWebIdle + time.Hour)
	if _, tok, err := s.db.UserByWebSession(s.miaKept, ClientInfo{}, unused, false); err != nil {
		t.Fatalf("mia's kept session unused for a day and an hour after the activation: %v", err)
	} else if tok.Limited || tok.RenewAt != nil || !tok.ExpiresAt.Equal(used.Add(WebKeepFor)) {
		t.Fatalf("mia's kept session: limited %v, renewAt %v, expires %v; want an unlimited kept session's end from its last use",
			tok.Limited, tok.RenewAt, tok.ExpiresAt)
	}
	wantRenewAt(t, "boss's phone the login signed in", s.token(t, "boss", TokenHash(s.bossProvider)), nil)
	wantRenewAt(t, "the phone that phone added", s.token(t, "boss", TokenHash(s.bossLinked)), nil)
	passwordEnd := s.t0.Add(10 * 24 * time.Hour)
	wantRenewAt(t, "boss's password sign-in", s.token(t, "boss", TokenHash(s.bossPassword)), &passwordEnd)
}

func TestActivatingRevivesNothingEnded(t *testing.T) {
	t.Parallel()
	s := newDirectorySignIns(t)
	at := s.t0.Add(31 * 24 * time.Hour)
	s.set(t, DirectoryActive, at)
	if _, err := s.db.userByToken(s.miaPhone, ClientInfo{}, at); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("mia's phone, ended at 30 days, after the activation = %v, want ErrBadCredentials", err)
	}
	if _, _, err := s.db.UserByWebSession(s.miaKept, ClientInfo{}, at, false); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("mia's kept session, idle past 24 hours, after the activation = %v, want ErrBadCredentials", err)
	}
	if _, err := s.db.userByToken(s.bossProvider, ClientInfo{}, at); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("boss's ended phone after the activation = %v, want ErrBadCredentials", err)
	}
}

func TestLeavingActiveStampsTheEnds(t *testing.T) {
	t.Parallel()
	for _, to := range []string{"", DirectoryConnecting} {
		s := newDirectorySignIns(t)
		s.set(t, DirectoryActive, s.t0)
		t1 := s.t0.Add(2 * time.Hour)
		s.set(t, to, t1)
		wantSignInsEnd(t, s.db, "mia", s.miaPhone, s.miaKept, t1)
		providerEnd := t1.Add(LimitedDeviceFor)
		wantRenewAt(t, "boss's phone the login signed in", s.token(t, "boss", TokenHash(s.bossProvider)), &providerEnd)
		wantRenewAt(t, "the phone that phone added", s.token(t, "boss", TokenHash(s.bossLinked)), &providerEnd)
		passwordEnd := s.t0.Add(10 * 24 * time.Hour)
		wantRenewAt(t, "boss's password sign-in", s.token(t, "boss", TokenHash(s.bossPassword)), &passwordEnd)
		if p, err := s.db.LoginProvider(s.p.ID); err != nil || p.DirectoryState != to {
			t.Fatalf("the state after leaving for %q = %q, %v", to, p.DirectoryState, err)
		}
	}
}

func TestTheSameStateTwiceChangesNothing(t *testing.T) {
	t.Parallel()
	s := newDirectorySignIns(t)
	rows := func() []string { return append(signInRows(t, s.db, "mia"), signInRows(t, s.db, "boss")...) }

	before := rows()
	s.set(t, "", s.t0.Add(time.Hour))
	s.set(t, DirectoryConnecting, s.t0.Add(time.Hour))
	if after := rows(); !slices.Equal(before, after) {
		t.Fatalf("none, then connecting, changed the sign-ins:\n before %q\n after  %q", before, after)
	}

	s.set(t, DirectoryActive, s.t0.Add(2*time.Hour))
	first := rows()
	s.set(t, DirectoryActive, s.t0.Add(3*time.Hour))
	if again := rows(); !slices.Equal(first, again) {
		t.Fatalf("active twice changed the sign-ins:\n first %q\n again %q", first, again)
	}
}

func TestClearingTheCredentialsEndsTheDirectory(t *testing.T) {
	t.Parallel()
	s := newDirectorySignIns(t)
	s.set(t, DirectoryActive, s.t0)
	t1 := s.t0.Add(time.Hour)
	if _, err := s.db.ClearProviderCredentials(s.p.ID, t1); err != nil {
		t.Fatal(err)
	}
	if p, err := s.db.LoginProvider(s.p.ID); err != nil || p.DirectoryState != "" {
		t.Fatalf("the state after clearing the credentials = %q, %v; want none", p.DirectoryState, err)
	}
	providerEnd := t1.Add(LimitedDeviceFor)
	wantRenewAt(t, "boss's phone the login signed in", s.token(t, "boss", TokenHash(s.bossProvider)), &providerEnd)
	if n := countRows(t, s.db, `SELECT count(*) FROM tokens WHERE username = 'mia'`); n != 0 {
		t.Fatalf("mia, signing in with the login alone, kept %d sign-ins", n)
	}
}
