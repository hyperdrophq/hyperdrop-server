package metadb

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// limitedDevice mints anna, bound at p, a device token through the login,
// limited when limited, at now, and answers its raw value and id.
func limitedDevice(t *testing.T, db *DB, p LoginProvider, label string, limited bool, now time.Time) (raw, id string) {
	t.Helper()
	u, raw, err := db.MintProviderSignInAs(ProviderSignIn{Username: "anna", ProviderID: p.ID, Subject: "U1", Label: label,
		Platform: "ios", Limited: limited}, now)
	if err != nil {
		t.Fatal(err)
	}
	return raw, tokenNamedIn(t, u, TokenHash(raw)).ID
}

// limitedSession mints anna a web session through the login at now.
func limitedSession(t *testing.T, db *DB, p LoginProvider, keep, limited bool, now time.Time) string {
	t.Helper()
	_, raw, err := db.MintWebSessionForIdentity(IdentitySignIn{ProviderID: p.ID, Subject: "U1", Username: "anna",
		Label: "Web browser", Keep: keep, Limited: limited}, now)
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
		if !tok.ExpiresAt.Equal(fixedEnd) || tok.Slid || !tok.IdleUntil.Equal(at.Add(23*time.Hour).Add(LimitedWebIdle)) {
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
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U2", Username: "carl"}, true, true, t1); err != nil {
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
		if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "S-" + c.name, Username: c.name}, c.drop, c.limited, t1); err != nil {
			t.Fatal(err)
		}
		if after := signInRows(t, db, c.name); !slices.Equal(before, after) {
			t.Fatalf("%s (drop %v, limited %v, %s): the bind changed the sign-ins:\n before %q\n after  %q",
				c.name, c.drop, c.limited, c.role, before, after)
		}
	}
}
