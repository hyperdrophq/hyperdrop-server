package metadb

import (
	"errors"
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
