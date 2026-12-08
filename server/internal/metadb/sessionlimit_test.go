package metadb

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// limitedDevice mints anna, bound at p, a device token through the login,
// limited when limited, at now, and answers its raw value and id.
func limitedDevice(t *testing.T, db *DB, p LoginProvider, label string, limited bool, now time.Time) (raw, id string) {
	t.Helper()
	u, raw, err := db.MintProviderSignInAs(ProviderSignIn{Username: "anna", ProviderID: p.ID, Subject: "U1", Label: label,
		Platform: "ios", Limited: limitedIf(limited)}, now)
	if err != nil {
		t.Fatal(err)
	}
	return raw, tokenNamedIn(t, u, TokenHash(raw)).ID
}

// limitedSession mints anna a web session through the login at now.
func limitedSession(t *testing.T, db *DB, p LoginProvider, keep, limited bool, now time.Time) string {
	t.Helper()
	_, raw, err := db.MintWebSessionForIdentity(IdentitySignIn{ProviderID: p.ID, Subject: "U1", Username: "anna",
		Label: "Web browser", Keep: keep, Limited: limitedIf(limited)}, now)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// tokenNamedIn is u's token whose hash is hash.
func tokenNamedIn(t *testing.T, u User, hash string) Token {
	t.Helper()
	for _, tok := range u.Tokens {
		if tok.SHA256 == hash {
			return tok
		}
	}
	t.Fatalf("%s holds no such token among %d", u.Username, len(u.Tokens))
	return Token{}
}

// annaToken is anna's token whose hash is hash, as the list reads it.
func annaToken(t *testing.T, db *DB, hash string) Token {
	t.Helper()
	u, err := db.User("anna")
	if err != nil {
		t.Fatal(err)
	}
	return tokenNamedIn(t, u, hash)
}

func wantRenewAt(t *testing.T, what string, tok Token, want *time.Time) {
	t.Helper()
	switch {
	case want == nil && tok.RenewAt != nil:
		t.Fatalf("%s: renewAt %v, want none", what, *tok.RenewAt)
	case want != nil && (tok.RenewAt == nil || !tok.RenewAt.Equal(*want)):
		t.Fatalf("%s: renewAt %v, want %v", what, tok.RenewAt, *want)
	}
}

func TestALimitedDeviceTokenEnds(t *testing.T) {
	db, p := readyLogin(t)
	t0 := loginNow
	raw, id := limitedDevice(t, db, p, "Anna's iPhone", true, t0)
	end := t0.Add(LimitedDeviceFor)

	if u, err := db.userByToken(raw, ClientInfo{}, end.Add(-time.Second)); err != nil || u.Username != "anna" {
		t.Fatalf("a second before its end = %q, %v", u.Username, err)
	}
	if name, _, live, err := db.TokenHolder(id, end.Add(-time.Second)); err != nil || !live || name != "anna" {
		t.Fatalf("TokenHolder a second before its end = %q %v, %v", name, live, err)
	}
	if _, live, err := db.TokenLive("anna", id, end); err != nil || live {
		t.Fatalf("TokenLive at its end = %v, %v; want absent", live, err)
	}
	if _, _, live, err := db.TokenHolder(id, end); err != nil || live {
		t.Fatalf("TokenHolder at its end = %v, %v; want absent", live, err)
	}
	if n := countRows(t, db, `SELECT count(*) FROM tokens WHERE id = ?`, id); n != 1 {
		t.Fatalf("the holder's reads deleted the row: %d rows", n)
	}
	if _, err := db.userByToken(raw, ClientInfo{}, end); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("at its end = %v, want ErrBadCredentials", err)
	}
	if n := countRows(t, db, `SELECT count(*) FROM tokens WHERE id = ?`, id); n != 0 {
		t.Fatal("the bearer lookup kept the ended token's row")
	}

	open, _ := limitedDevice(t, db, p, "Anna's Mac", false, t0)
	if u, err := db.userByToken(open, ClientInfo{}, t0.Add(365*24*time.Hour)); err != nil || u.Username != "anna" {
		t.Fatalf("an unlimited token a year later = %q, %v", u.Username, err)
	}
}

func TestALimitedWebSession(t *testing.T) {
	db, p := readyLogin(t)
	t0 := loginNow
	fixedEnd := t0.Add(LimitedWebFor)

	kept := limitedSession(t, db, p, true, true, t0)
	at := t0
	for ; at.Add(23 * time.Hour).Before(fixedEnd); at = at.Add(23 * time.Hour) {
		_, tok, err := db.UserByWebSession(kept, ClientInfo{}, at.Add(23*time.Hour), true)
		if err != nil {
			t.Fatalf("used %v after its sign-in: %v", at.Add(23*time.Hour).Sub(t0), err)
		}
		wantIdle := at.Add(23 * time.Hour).Add(LimitedWebIdle)
		if wantIdle.After(fixedEnd) {
			wantIdle = fixedEnd
		}
		if !tok.ExpiresAt.Equal(fixedEnd) || tok.Slid || !tok.IdleUntil.Equal(wantIdle) {
			t.Fatalf("after a use: expires %v (slid %v), idle until %v", tok.ExpiresAt, tok.Slid, tok.IdleUntil)
		}
	}
	if _, _, err := db.UserByWebSession(kept, ClientInfo{}, fixedEnd.Add(-time.Second), true); err != nil {
		t.Fatalf("a second before 7 days: %v", err)
	}
	if _, _, err := db.UserByWebSession(kept, ClientInfo{}, fixedEnd, true); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("at 7 days, used all along = %v, want ErrBadCredentials", err)
	}

	idle := limitedSession(t, db, p, true, true, t0)
	if _, _, err := db.UserByWebSession(idle, ClientInfo{}, t0.Add(time.Hour), true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.UserByWebSession(idle, ClientInfo{}, t0.Add(time.Hour+LimitedWebIdle), true); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("24 hours idle = %v, want ErrBadCredentials", err)
	}

	public := limitedSession(t, db, p, false, true, t0)
	if _, _, err := db.UserByWebSession(public, ClientInfo{}, t0.Add(WebIdle), false); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("a public limited session 30 minutes idle = %v, want ErrBadCredentials", err)
	}
	public = limitedSession(t, db, p, false, true, t0)
	at = t0
	for ; at.Add(29 * time.Minute).Before(t0.Add(WebAbsolute)); at = at.Add(29 * time.Minute) {
		if _, _, err := db.UserByWebSession(public, ClientInfo{}, at.Add(29*time.Minute), true); err != nil {
			t.Fatalf("a public limited session used %v after its sign-in: %v", at.Add(29*time.Minute).Sub(t0), err)
		}
	}
	if _, _, err := db.UserByWebSession(public, ClientInfo{}, t0.Add(WebAbsolute), true); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("a public limited session at 12 hours = %v, want ErrBadCredentials", err)
	}
}

func TestTheEndIsInherited(t *testing.T) {
	db, p := readyLogin(t)
	t0 := loginNow
	_, phone := limitedDevice(t, db, p, "Anna's iPhone", true, t0)
	end := t0.Add(LimitedDeviceFor)

	u, raw, err := db.MintDesktopSignIn("anna", phone, "Mac", "macos", "m", t0.Add(29*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	wantRenewAt(t, "a computer the phone signed in", tokenNamedIn(t, u, TokenHash(raw)), &end)

	u, raw, err = db.MintWebSessionApprovedBy("anna", phone, "Web browser", end.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if tok := tokenNamedIn(t, u, WebSessionHash(raw)); !tok.ExpiresAt.Equal(end) || !tok.Limited {
		t.Fatalf("a browser the phone approved an hour before its end: expires %v, limited %v", tok.ExpiresAt, tok.Limited)
	}
	approved := t0.Add(29 * 24 * time.Hour)
	u, raw, err = db.MintWebSessionApprovedBy("anna", phone, "Web browser", approved)
	if err != nil {
		t.Fatal(err)
	}
	if tok := tokenNamedIn(t, u, WebSessionHash(raw)); !tok.ExpiresAt.Equal(approved.Add(WebAbsolute)) || !tok.Limited {
		t.Fatalf("a browser the phone approved a day before its end: expires %v, limited %v", tok.ExpiresAt, tok.Limited)
	}

	spend := func(minter string, at time.Time) (User, string, error) {
		t.Helper()
		_, secret, err := db.MintDeviceLink("anna", minter, "mark", false, at)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := db.ClaimDeviceLink(secret, "Pixel 9", "android", "mark", at)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.ApproveDeviceLink("anna", minter, claim.LinkID, claim.Number, at); err != nil {
			t.Fatal(err)
		}
		u, raw, _, err := db.SpendDeviceLink(claim.ClaimID, claim.PollSecret, at.Add(time.Minute))
		return u, raw, err
	}
	u, raw, err = spend(phone, t0.Add(29*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	wantRenewAt(t, "a phone added through the phone's link", tokenNamedIn(t, u, TokenHash(raw)), &end)

	if _, _, err := db.MintDesktopSignIn("anna", phone, "Mac", "macos", "m", end); !errors.Is(err, ErrNoSuchToken) {
		t.Fatalf("a computer approved at the phone's end = %v, want ErrNoSuchToken", err)
	}
	if _, _, err := db.MintWebSessionApprovedBy("anna", phone, "Web browser", end); !errors.Is(err, ErrNoSuchToken) {
		t.Fatalf("a browser approved at the phone's end = %v, want ErrNoSuchToken", err)
	}
	if _, _, err := spend(phone, end.Add(-30*time.Second)); !errors.Is(err, ErrDeviceLinkInvalid) {
		t.Fatalf("a link spent after the phone's end = %v, want ErrDeviceLinkInvalid", err)
	}

	_, open := limitedDevice(t, db, p, "Anna's Mac", false, t0)
	u, raw, err = db.MintDesktopSignIn("anna", open, "Mac", "macos", "m", t0)
	if err != nil {
		t.Fatal(err)
	}
	wantRenewAt(t, "a computer an unlimited device signed in", tokenNamedIn(t, u, TokenHash(raw)), nil)
	u, raw, err = db.MintWebSessionApprovedBy("anna", open, "Web browser", t0)
	if err != nil {
		t.Fatal(err)
	}
	if tok := tokenNamedIn(t, u, WebSessionHash(raw)); tok.Limited || tok.RenewAt != nil || !tok.ExpiresAt.Equal(t0.Add(WebAbsolute)) {
		t.Fatalf("a browser an unlimited device approved: %+v", tok)
	}
	u, raw, err = spend(open, t0)
	if err != nil {
		t.Fatal(err)
	}
	wantRenewAt(t, "a phone added through an unlimited device's link", tokenNamedIn(t, u, TokenHash(raw)), nil)

	raw, err = db.SetPasswordMintingToken("anna", "a new password 1", "Anna's iPhone", t0, &end)
	if err != nil {
		t.Fatal(err)
	}
	wantRenewAt(t, "a limited device's replacement after a password change", annaToken(t, db, TokenHash(raw)), &end)
	raw, err = db.SetPasswordMintingToken("anna", "a new password 2", "Anna's Mac", t0, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantRenewAt(t, "an unlimited device's replacement after a password change", annaToken(t, db, TokenHash(raw)), nil)
}

func TestRenewAtInTheList(t *testing.T) {
	db, p := readyLogin(t)
	t0 := loginNow
	limited, _ := limitedDevice(t, db, p, "Anna's iPhone", true, t0)
	open, _ := limitedDevice(t, db, p, "Anna's Mac", false, t0)
	kept := limitedSession(t, db, p, true, true, t0)
	plain := limitedSession(t, db, p, true, false, t0)

	deviceEnd, webEnd := t0.Add(LimitedDeviceFor), t0.Add(LimitedWebFor)
	wantRenewAt(t, "a limited device token", annaToken(t, db, TokenHash(limited)), &deviceEnd)
	wantRenewAt(t, "an unlimited device token", annaToken(t, db, TokenHash(open)), nil)
	wantRenewAt(t, "a limited kept session", annaToken(t, db, WebSessionHash(kept)), &webEnd)
	wantRenewAt(t, "an unlimited kept session", annaToken(t, db, WebSessionHash(plain)), nil)
}

func TestPruneEndedTokens(t *testing.T) {
	db, p := readyLogin(t)
	t0 := loginNow
	_, ended := limitedDevice(t, db, p, "ended", true, t0)
	_, later := limitedDevice(t, db, p, "later", true, t0.Add(24*time.Hour))
	_, open := limitedDevice(t, db, p, "open", false, t0)
	limitedSession(t, db, p, true, true, t0)
	at := t0.Add(LimitedDeviceFor)

	n, err := db.PruneEndedTokens(at)
	if err != nil || n != 1 {
		t.Fatalf("PruneEndedTokens = %d, %v; want 1", n, err)
	}
	for id, want := range map[string]int{ended: 0, later: 1, open: 1} {
		if got := countRows(t, db, `SELECT count(*) FROM tokens WHERE id = ?`, id); got != want {
			t.Fatalf("token %s: %d rows, want %d", id, got, want)
		}
	}
	if got := countRows(t, db, `SELECT count(*) FROM tokens WHERE kind = ?`, TokenKindWeb); got != 1 {
		t.Fatalf("%d web sessions after the prune, want the ended one left to PruneWebSessions", got)
	}
	if n, err := db.PruneWebSessions(at); err != nil || n != 1 {
		t.Fatalf("PruneWebSessions = %d, %v", n, err)
	}
}

// signInRows is every sign-in row of name as stored: id, kind, ends and the
// limited mark.
func signInRows(t *testing.T, db *DB, name string) []string {
	t.Helper()
	r, err := db.w.Query(`SELECT quote(id)||quote(kind)||quote(expires_at)||quote(idle_until)||quote(limited)||quote(keep)
		FROM tokens WHERE username = ? ORDER BY id`, name)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var out []string
	for r.Next() {
		var s string
		if err := r.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		t.Fatalf("%s holds no sign-ins", name)
	}
	return out
}

// A bind that drops a non-administrator's password at a limited login gives
// every sign-in the account already holds an end counted from the bind,
// never a later one than it had; a bind that keeps the password, or at a
// login that is not limited, changes none of them.
func TestABindStampsTheAccountsSignIns(t *testing.T) {
	db, p := readyLogin(t)
	t0 := loginNow
	t1 := t0.Add(2 * time.Hour)
	held := func(name string) (device, sooner, keptUsed, keptIdle, public string) {
		t.Helper()
		mustUser(t, db, name)
		var err error
		if device, err = db.MintTokenCreatedAt(name, "Mac", t0); err != nil {
			t.Fatal(err)
		}
		if sooner, err = db.MintTokenCreatedAt(name, "iPhone", t0); err != nil {
			t.Fatal(err)
		}
		execRaw(t, db, `UPDATE tokens SET expires_at = ? WHERE sha256 = ?`, toNS(t1.Add(24*time.Hour)), TokenHash(sooner))
		if keptUsed, err = db.MintWebSession(name, "Kept", true, t0); err != nil {
			t.Fatal(err)
		}
		if keptIdle, err = db.MintWebSession(name, "Kept idle", true, t0); err != nil {
			t.Fatal(err)
		}
		if public, err = db.MintWebSession(name, "Public", false, t1.Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
		return
	}

	device, sooner, keptUsed, keptIdle, public := held("carl")
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U2", Username: "carl"}, true, limitedIf(true), t1); err != nil {
		t.Fatal(err)
	}
	carl := func(hash string) Token {
		t.Helper()
		u, err := db.User("carl")
		if err != nil {
			t.Fatal(err)
		}
		return tokenNamedIn(t, u, hash)
	}
	deviceEnd, soonerEnd, webEnd := t1.Add(LimitedDeviceFor), t1.Add(24*time.Hour), t1.Add(LimitedWebFor)
	wantRenewAt(t, "the device token", carl(TokenHash(device)), &deviceEnd)
	wantRenewAt(t, "a token ending sooner", carl(TokenHash(sooner)), &soonerEnd)
	if tok := carl(WebSessionHash(keptUsed)); !tok.Limited || !tok.ExpiresAt.Equal(webEnd) || !tok.IdleUntil.Equal(t1.Add(LimitedWebIdle)) {
		t.Fatalf("the kept session after the bind: limited %v, expires %v, idle until %v", tok.Limited, tok.ExpiresAt, tok.IdleUntil)
	}
	publicEnd := t1.Add(-time.Minute).Add(WebAbsolute)
	if tok := carl(WebSessionHash(public)); !tok.Limited || !tok.ExpiresAt.Equal(publicEnd) ||
		!tok.IdleUntil.Equal(t1.Add(-time.Minute).Add(WebIdle)) {
		t.Fatalf("the public session after the bind: limited %v, expires %v, idle until %v", tok.Limited, tok.ExpiresAt, tok.IdleUntil)
	}

	if u, err := db.userByToken(device, ClientInfo{}, deviceEnd.Add(-time.Second)); err != nil || u.Username != "carl" {
		t.Fatalf("the device token a second before its end = %q, %v", u.Username, err)
	}
	if _, err := db.userByToken(device, ClientInfo{}, deviceEnd); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("the device token at its end = %v, want ErrBadCredentials", err)
	}
	for at := t1.Add(23 * time.Hour); at.Before(webEnd); at = at.Add(23 * time.Hour) {
		if _, _, err := db.UserByWebSession(keptUsed, ClientInfo{}, at, true); err != nil {
			t.Fatalf("the kept session used %v after the bind: %v", at.Sub(t1), err)
		}
	}
	if _, _, err := db.UserByWebSession(keptUsed, ClientInfo{}, webEnd, true); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("the kept session 7 days after the bind = %v, want ErrBadCredentials", err)
	}
	if _, _, err := db.UserByWebSession(keptIdle, ClientInfo{}, t1.Add(LimitedWebIdle-time.Second), false); err != nil {
		t.Fatalf("the idle kept session a second before 24 hours: %v", err)
	}
	if _, _, err := db.UserByWebSession(keptIdle, ClientInfo{}, t1.Add(LimitedWebIdle), false); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("the kept session 24 hours idle after the bind = %v, want ErrBadCredentials", err)
	}

	for _, c := range []struct {
		name          string
		drop, limited bool
		role          string
	}{
		{"dave", true, false, RoleUser},
		{"erin", false, true, RoleUser},
		{"fred", true, true, RoleAdmin},
	} {
		held(c.name)
		if c.role == RoleAdmin {
			execRaw(t, db, `UPDATE users SET role = ? WHERE username = ?`, RoleAdmin, c.name)
		}
		before := signInRows(t, db, c.name)
		if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "S-" + c.name, Username: c.name}, c.drop, limitedIf(c.limited), t1); err != nil {
			t.Fatal(err)
		}
		if after := signInRows(t, db, c.name); !slices.Equal(before, after) {
			t.Fatalf("%s (drop %v, limited %v, %s): the bind changed the sign-ins:\n before %q\n after  %q",
				c.name, c.drop, c.limited, c.role, before, after)
		}
	}
}

// boundAdmin makes name an administrator bound at the login p holding a
// device token and a kept web session minted at t0, and answers their raw
// values.
func boundAdmin(t *testing.T, db *DB, p LoginProvider, name string, t0 time.Time) (device, kept string) {
	t.Helper()
	if _, _, err := db.CreateUser(name, "pw-"+name, RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "S-" + name, Username: name}, true, limitedIf(true), t0); err != nil {
		t.Fatal(err)
	}
	var err error
	if device, err = db.MintTokenCreatedAt(name, "Mac", t0); err != nil {
		t.Fatal(err)
	}
	if kept, err = db.MintWebSession(name, "Kept", true, t0); err != nil {
		t.Fatal(err)
	}
	return device, kept
}

// wantSignInsEnd fails unless name's device token ends at from+30 days and
// its kept session, limited, at from+7 days.
func wantSignInsEnd(t *testing.T, db *DB, name, device, kept string, from time.Time) {
	t.Helper()
	u, err := db.User(name)
	if err != nil {
		t.Fatal(err)
	}
	deviceEnd := from.Add(LimitedDeviceFor)
	wantRenewAt(t, name+"'s device token", tokenNamedIn(t, u, TokenHash(device)), &deviceEnd)
	if tok := tokenNamedIn(t, u, WebSessionHash(kept)); !tok.Limited || !tok.ExpiresAt.Equal(from.Add(LimitedWebFor)) {
		t.Fatalf("%s's kept session: limited %v, expires %v, want limited and %v", name, tok.Limited, tok.ExpiresAt, from.Add(LimitedWebFor))
	}
}

// limitedAll judges every login limited; limitedNone judges none.
func limitedAll(LoginProvider) bool  { return true }
func limitedNone(LoginProvider) bool { return false }

// Demoting a bound administrator while its login is on writes the marker
// over its password, and when the caller judges that login limited, gives
// every sign-in the account holds an end counted from the demotion. A login
// judged not limited, or one that is off (the password is kept), changes no
// sign-in.
func TestADemotionStampsTheAccountsSignIns(t *testing.T) {
	db, p := readyLogin(t)
	t0 := loginNow
	t1 := t0.Add(2 * time.Hour)
	user := RoleUser

	device, kept := boundAdmin(t, db, p, "boss", t0)
	if _, err := db.UpdateUser("boss", Settings{Role: &user, LimitedLogin: limitedAll, Now: t1}); err != nil {
		t.Fatal(err)
	}
	if u := mustUserRow(t, db, "boss"); !u.SlackOnly() {
		t.Fatal("the demotion left boss its password")
	}
	wantSignInsEnd(t, db, "boss", device, kept, t1)

	for _, limited := range []func(LoginProvider) bool{limitedNone, nil} {
		name := "chief"
		if limited == nil {
			name = "chair"
		}
		boundAdmin(t, db, p, name, t0)
		before := signInRows(t, db, name)
		if _, err := db.UpdateUser(name, Settings{Role: &user, LimitedLogin: limited, Now: t1}); err != nil {
			t.Fatal(err)
		}
		if u := mustUserRow(t, db, name); !u.SlackOnly() {
			t.Fatalf("the demotion left %s its password", name)
		}
		if after := signInRows(t, db, name); !slices.Equal(before, after) {
			t.Fatalf("demoting %s at a login not judged limited changed its sign-ins:\n before %q\n after  %q", name, before, after)
		}
	}

	if _, err := db.SetProviderEnabled(p.ID, false, nil, t1); err != nil {
		t.Fatal(err)
	}
	boundAdmin(t, db, p, "dean", t0)
	before := signInRows(t, db, "dean")
	if _, err := db.UpdateUser("dean", Settings{Role: &user, LimitedLogin: limitedAll, Now: t1}); err != nil {
		t.Fatal(err)
	}
	if u := mustUserRow(t, db, "dean"); u.SlackOnly() || u.IsAdmin() {
		t.Fatalf("dean demoted while the login is off: role %q, marker %v; want a user keeping the password", u.Role, u.SlackOnly())
	}
	if after := signInRows(t, db, "dean"); !slices.Equal(before, after) {
		t.Fatalf("demoting dean while the login is off changed its sign-ins:\n before %q\n after  %q", before, after)
	}
}

// Turning a limited login on writes the marker over the password of every
// bound account that is not an administrator, and gives each one's sign-ins
// an end counted from that moment; an administrator bound there keeps its
// password and its sign-ins. A login turned on not limited writes the marker
// and changes no sign-in.
func TestTurningALimitedLoginOnStampsBoundAccounts(t *testing.T) {
	for _, limited := range []bool{true, false} {
		db := openTest(t)
		if _, _, err := db.CreateUser("root", "pw-root", RoleAdmin, Settings{}); err != nil {
			t.Fatal(err)
		}
		p := provisioned(t, db)
		t0 := loginNow
		t1, t2 := t0.Add(2*time.Hour), t0.Add(5*time.Hour)
		user := RoleUser

		device, kept := boundAdmin(t, db, p, "boss", t0)
		if _, err := db.UpdateUser("boss", Settings{Role: &user, LimitedLogin: limitedAll, Now: t1}); err != nil {
			t.Fatal(err)
		}
		if u := mustUserRow(t, db, "boss"); u.SlackOnly() {
			t.Fatal("boss, demoted while the login is off, lost its password")
		}
		boundAdmin(t, db, p, "chief", t0)
		bossBefore, chiefBefore := signInRows(t, db, "boss"), signInRows(t, db, "chief")

		if _, err := db.SetProviderEnabled(p.ID, true, limitedIf(limited), t2); err != nil {
			t.Fatal(err)
		}
		if u := mustUserRow(t, db, "boss"); !u.SlackOnly() {
			t.Fatalf("limited %v: turning the login on left boss its password", limited)
		}
		if limited {
			wantSignInsEnd(t, db, "boss", device, kept, t2)
		} else if after := signInRows(t, db, "boss"); !slices.Equal(bossBefore, after) {
			t.Fatalf("turning the login on not limited changed boss's sign-ins:\n before %q\n after  %q", bossBefore, after)
		}
		if u := mustUserRow(t, db, "chief"); u.SlackOnly() {
			t.Fatalf("limited %v: turning the login on took the administrator's password", limited)
		}
		if after := signInRows(t, db, "chief"); !slices.Equal(chiefBefore, after) {
			t.Fatalf("limited %v: turning the login on changed the administrator's sign-ins:\n before %q\n after  %q", limited, chiefBefore, after)
		}
	}
}

// A use decides how it moves a session from a read that ends before its
// write. A bind that limits the session between the two leaves the session
// limited, ending 7 days after the bind, and idle no later than that end:
// the touch, still holding the read of an unlimited kept session, writes
// nothing it would have written to one.
func TestATouchNeverLengthensAnEndStampedBesideIt(t *testing.T) {
	db, p := readyLogin(t)
	t0 := loginNow
	t1 := t0.Add(2 * time.Hour)
	mustUser(t, db, "carl")
	kept, err := db.MintWebSession("carl", "Kept", true, t0)
	if err != nil {
		t.Fatal(err)
	}
	h := WebSessionHash(kept)
	seen := webSeen{keep: true, limited: false, idleUntil: t0.Add(WebKeepFor)}
	use := t1.Add(time.Hour)
	if !seen.due(use) {
		t.Fatal("the read does not move the session at the use; the test proves nothing")
	}

	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U2", Username: "carl"}, true, limitedIf(true), t1); err != nil {
		t.Fatal(err)
	}
	var moved webMove
	if err := db.write(func(tx *sql.Tx) error {
		var err error
		moved, err = touchWebSessionTx(tx, h, seen, use)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	u, err := db.User("carl")
	if err != nil {
		t.Fatal(err)
	}
	tok := tokenNamedIn(t, u, h)
	end := t1.Add(LimitedWebFor)
	if !tok.Limited || !tok.ExpiresAt.Equal(end) || tok.IdleUntil.After(tok.ExpiresAt) {
		t.Fatalf("after the stale touch: limited %v, expires %v (want %v), idle until %v", tok.Limited, tok.ExpiresAt, end, tok.IdleUntil)
	}
	if moved.done && (moved.slid || moved.expiresAt.After(end)) {
		t.Fatalf("the touch answers %+v, past the stamped end %v", moved, end)
	}

	// The next use reads the session limited and moves its idle limit by
	// the limited rule, never past the fixed end.
	near := end.Add(-time.Hour)
	execRaw(t, db, `UPDATE tokens SET idle_until = ? WHERE sha256 = ?`, toNS(near), h)
	if _, got, err := db.UserByWebSession(kept, ClientInfo{}, near.Add(-30*time.Minute), true); err != nil {
		t.Fatal(err)
	} else if !got.IdleUntil.Equal(end) || !got.ExpiresAt.Equal(end) || got.Slid {
		t.Fatalf("a use near the end: idle until %v, expires %v, slid %v; want both %v", got.IdleUntil, got.ExpiresAt, got.Slid, end)
	}
	if tok := tokenNamedIn(t, mustUserRow(t, db, "carl"), h); !tok.IdleUntil.Equal(end) || !tok.ExpiresAt.Equal(end) {
		t.Fatalf("the row after a use near the end: idle until %v, expires %v; want both %v", tok.IdleUntil, tok.ExpiresAt, end)
	}
}

// An ended device token is pushed nothing, even before the prune deletes
// its row: PushTargets and PushUsers skip it, and PrunePushState forgets
// the account it was the last registered device of.
func TestAnEndedDeviceTokenIsPushedNothing(t *testing.T) {
	db, p := readyLogin(t)
	raw, _ := limitedDevice(t, db, p, "Anna's iPhone", true, time.Now().Add(-LimitedDeviceFor-time.Minute))
	must(t, db.SetPush(TokenHash(raw), reg(strings.Repeat("a", 32))))
	must(t, db.SetPushState("anna", "inboxes", "1"))

	if targets, err := db.PushTargets("anna"); err != nil || len(targets) != 0 {
		t.Fatalf("PushTargets = %+v, %v; want none for an ended token", targets, err)
	}
	if users, err := db.PushUsers(); err != nil || len(users) != 0 {
		t.Fatalf("PushUsers = %v, %v; want none", users, err)
	}
	must(t, db.PrunePushState())
	if n := countRows(t, db, `SELECT count(*) FROM push_state WHERE owner = 'anna'`); n != 0 {
		t.Fatalf("anna's push state kept after her only device ended: %d rows", n)
	}

	live, _ := limitedDevice(t, db, p, "Anna's iPad", true, time.Now())
	must(t, db.SetPush(TokenHash(live), reg(strings.Repeat("b", 32))))
	if targets, err := db.PushTargets("anna"); err != nil || len(targets) != 1 || targets[0].Handle != strings.Repeat("b", 32) {
		t.Fatalf("PushTargets = %+v, %v; want the live token alone", targets, err)
	}
}

// An ended sign-in still on its row counts toward no device cap.
func TestAnEndedSignInCountsTowardNoCap(t *testing.T) {
	old := MaxTokensPerAccount
	MaxTokensPerAccount = 2
	t.Cleanup(func() { MaxTokensPerAccount = old })
	db, p := readyLogin(t)
	t0 := loginNow
	limitedDevice(t, db, p, "ended", true, t0)
	_, approver := limitedDevice(t, db, p, "phone", false, t0)
	at := t0.Add(LimitedDeviceFor)
	if _, _, err := db.MintProviderSignInAs(ProviderSignIn{Username: "anna", ProviderID: p.ID, Subject: "U1", Label: "MacBook",
		Platform: "macos"}, at); err != nil {
		t.Fatalf("a provider sign-in beside an ended token: %v", err)
	}
	execRaw(t, db, `DELETE FROM tokens WHERE label = 'MacBook'`)
	if _, _, err := db.MintDesktopSignIn("anna", approver, "Mac", "macos", "m", at); err != nil {
		t.Fatalf("a desktop sign-in beside an ended token: %v", err)
	}
}

func TestTokenEnded(t *testing.T) {
	t0 := loginNow
	for _, c := range []struct {
		what string
		tok  Token
		want bool
	}{
		{"a device token with no end", Token{}, false},
		{"a device token before its end", Token{ExpiresAt: t0.Add(time.Second)}, false},
		{"a device token at its end", Token{ExpiresAt: t0}, true},
		{"a web session inside both limits", Token{Kind: TokenKindWeb, IdleUntil: t0.Add(time.Second), ExpiresAt: t0.Add(time.Hour)}, false},
		{"a web session past its idle limit", Token{Kind: TokenKindWeb, IdleUntil: t0, ExpiresAt: t0.Add(time.Hour)}, true},
		{"a web session past its end", Token{Kind: TokenKindWeb, IdleUntil: t0.Add(time.Hour), ExpiresAt: t0}, true},
		{"a web session with no idle limit", Token{Kind: TokenKindWeb, ExpiresAt: t0.Add(time.Hour)}, true},
		{"a web session with no end", Token{Kind: TokenKindWeb, IdleUntil: t0.Add(time.Hour)}, true},
	} {
		if got := c.tok.Ended(t0); got != c.want {
			t.Errorf("%s: Ended = %v, want %v", c.what, got, c.want)
		}
	}
}

// A password change from a limited web session hands the browser a limited
// session ending no later than the calling one.
func TestAPasswordChangeKeepsTheSessionsLimit(t *testing.T) {
	db, p := readyLogin(t)
	t0 := loginNow
	limitedSession(t, db, p, true, true, t0)
	at := t0.Add(2 * time.Hour)
	end := t0.Add(LimitedWebFor - time.Hour)
	raw, err := db.SetPasswordMintingWebSession("anna", "a-fine-password-2", "Web browser", true, t0, at, &end)
	if err != nil {
		t.Fatal(err)
	}
	tok := annaToken(t, db, WebSessionHash(raw))
	if !tok.Limited || !tok.ExpiresAt.Equal(end) || tok.IdleUntil.After(end) {
		t.Fatalf("the replacement: limited %v, expires %v, idle until %v; want limited, ending %v", tok.Limited, tok.ExpiresAt,
			tok.IdleUntil, end)
	}
}

// limitedIf is a LimitedBy that answers b of every login.
func limitedIf(b bool) LimitedBy { return func(LoginProvider) bool { return b } }

// Each mint asks whether its sign-in ends on a schedule of the login as its
// own transaction reads it: a directory that left active while the sign-in
// was under way (a revoke, a deactivation) limits what the mint makes, so no
// sign-in it vouched for outlives the directory unlimited.
func TestTheMintAsksTheLoginItsOwnTransactionReads(t *testing.T) {
	db, p := readyLogin(t)
	if err := db.SetDirectoryState(p.ID, DirectoryActive, loginNow); err != nil {
		t.Fatal(err)
	}
	if err := db.SetDirectoryState(p.ID, "", loginNow); err != nil {
		t.Fatal(err)
	}
	var seen []string
	by := func(l LoginProvider) bool {
		seen = append(seen, l.DirectoryState)
		return l.DirectoryState != DirectoryActive
	}

	_, device, err := db.MintProviderSignInAs(ProviderSignIn{Username: "anna", ProviderID: p.ID, Subject: "U1", Label: "Phone",
		Platform: "ios", Limited: by}, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if tok := annaToken(t, db, TokenHash(device)); tok.RenewAt == nil {
		t.Fatal("the device token minted after the directory left active has no end")
	}
	_, web, err := db.MintWebSessionForIdentity(IdentitySignIn{ProviderID: p.ID, Subject: "U1", Username: "anna",
		Label: "Web browser", Limited: by}, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if tok := annaToken(t, db, WebSessionHash(web)); !tok.Limited {
		t.Fatal("the web session minted after the directory left active is not limited")
	}
	u, made, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, Identity: Identity{Subject: "U2", DisplayName: "Bo"},
		Session: &NewWebSession{Label: "Web browser", Limited: by}}, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if tok := tokenNamedIn(t, u, WebSessionHash(made)); !tok.Limited {
		t.Fatal("the session of a new account minted after the directory left active is not limited")
	}
	if !slices.Equal(seen, []string{"", "", ""}) {
		t.Fatalf("the mints read the login's directory as %q", seen)
	}
}

// A bind that drops the password asks whether the login's sign-ins end on a
// schedule of the login as its own transaction reads it: a directory revoked
// after the caller read the login, and before the bind, still has the bind
// give every sign-in the account holds an end.
func TestTheBindAsksTheLoginItsOwnTransactionReads(t *testing.T) {
	db, p := readyLogin(t)
	if err := db.SetDirectoryState(p.ID, DirectoryActive, loginNow); err != nil {
		t.Fatal(err)
	}
	read, err := db.LoginProvider(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if read.DirectoryState != DirectoryActive {
		t.Fatalf("the login as the caller read it: directory %q", read.DirectoryState)
	}
	mustUser(t, db, "carl")
	device, err := db.MintTokenCreatedAt("carl", "Mac", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	web, err := db.MintWebSession("carl", "Kept", true, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetDirectoryState(p.ID, "", loginNow); err != nil {
		t.Fatal(err)
	}
	var seen []string
	by := func(l LoginProvider) bool {
		seen = append(seen, l.DirectoryState)
		return l.DirectoryState != DirectoryActive
	}

	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U2", Username: "carl"}, true, by, loginNow); err != nil {
		t.Fatal(err)
	}
	u, err := db.User("carl")
	if err != nil {
		t.Fatal(err)
	}
	end := loginNow.Add(LimitedDeviceFor)
	wantRenewAt(t, "the device token bound after the revoke", tokenNamedIn(t, u, TokenHash(device)), &end)
	if tok := tokenNamedIn(t, u, WebSessionHash(web)); !tok.Limited {
		t.Fatal("the web session bound after the revoke is not limited")
	}
	if !slices.Equal(seen, []string{""}) {
		t.Fatalf("the bind read the login's directory as %q", seen)
	}
}

// Turning a login on asks whether its sign-ins end on a schedule of the
// login as its own transaction reads it: a directory revoked after the
// caller read the login, and before the login is turned on, still has the
// sign-ins of every account the enable writes the marker for given an end.
func TestTurningALoginOnAsksTheLoginItsOwnTransactionReads(t *testing.T) {
	db := openTest(t)
	p := provisioned(t, db)
	if err := db.SetDirectoryState(p.ID, DirectoryActive, loginNow); err != nil {
		t.Fatal(err)
	}
	read, err := db.LoginProvider(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if read.Enabled || read.DirectoryState != DirectoryActive {
		t.Fatalf("the login as the caller read it: enabled %v, directory %q", read.Enabled, read.DirectoryState)
	}
	mustUser(t, db, "carl")
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U2", Username: "carl"}, true, nil, loginNow); err != nil {
		t.Fatal(err)
	}
	if u := mustUserRow(t, db, "carl"); u.SlackOnly() {
		t.Fatal("carl, bound while the login is off, lost the password")
	}
	device, err := db.MintTokenCreatedAt("carl", "Mac", loginNow)
	if err != nil {
		t.Fatal(err)
	}
	kept, err := db.MintWebSession("carl", "Kept", true, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetDirectoryState(p.ID, "", loginNow); err != nil {
		t.Fatal(err)
	}
	var seen []string
	by := func(l LoginProvider) bool {
		seen = append(seen, l.DirectoryState)
		return l.DirectoryState != DirectoryActive
	}

	on := loginNow.Add(time.Hour)
	if _, err := db.SetProviderEnabled(p.ID, true, by, on); err != nil {
		t.Fatal(err)
	}
	if u := mustUserRow(t, db, "carl"); !u.SlackOnly() {
		t.Fatal("turning the login on left carl the password")
	}
	wantSignInsEnd(t, db, "carl", device, kept, on)
	if !slices.Equal(seen, []string{""}) {
		t.Fatalf("turning the login on read its directory as %q", seen)
	}
}
