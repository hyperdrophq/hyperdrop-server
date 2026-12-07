package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

// listedRenewAt is the renewAt GET /api/me/tokens answers for the calling
// sign-in: rec is that listing's answer.
func listedRenewAt(t *testing.T, rec *httptest.ResponseRecorder) *time.Time {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/me/tokens = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Tokens []struct {
			Current bool       `json:"current"`
			RenewAt *time.Time `json:"renewAt"`
		} `json:"tokens"`
	}
	unmarshal(t, rec, &out)
	for _, tok := range out.Tokens {
		if tok.Current {
			return tok.RenewAt
		}
	}
	t.Fatalf("the listing marks no row current: %s", rec.Body)
	return nil
}

// sessionRenewAt is what the listing answers the web session session.
func sessionRenewAt(t *testing.T, f webFixture, session string) *time.Time {
	t.Helper()
	return listedRenewAt(t, f.req(t, "GET", "/api/me/tokens", session, ""))
}

// tokenRenewAt is what the listing answers the device token tok.
func tokenRenewAt(t *testing.T, f webFixture, tok string) *time.Time {
	t.Helper()
	return listedRenewAt(t, doReq(t, f.h, "GET", "/api/me/tokens", tok, ""))
}

// wantRenewAtWithin fails unless got is within [from+d, to+d], or, with
// limited false, unless got is nil.
func wantRenewAtWithin(t *testing.T, what string, got *time.Time, limited bool, from, to time.Time, d time.Duration) {
	t.Helper()
	switch {
	case !limited && got != nil:
		t.Fatalf("%s: renewAt %v, want none", what, *got)
	case limited && (got == nil || got.Before(from.Add(d)) || got.After(to.Add(d))):
		t.Fatalf("%s: renewAt %v, want between %v and %v", what, got, from.Add(d), to.Add(d))
	}
}

// listedRow is a row of GET /api/me/tokens.
type listedRow struct {
	ID      string     `json:"id"`
	Kind    string     `json:"kind"`
	RenewAt *time.Time `json:"renewAt"`
}

// listedRows is every row GET /api/me/tokens answers the device token tok.
func listedRows(t *testing.T, f webFixture, tok string) []listedRow {
	t.Helper()
	rec := doReq(t, f.h, "GET", "/api/me/tokens", tok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/me/tokens = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Tokens []listedRow `json:"tokens"`
	}
	unmarshal(t, rec, &out)
	return out.Tokens
}

// wantEveryRowEnds fails unless, with limited, every row of alice's account,
// listed through her device token tok, carries renewAt, a device token's within
// [from+30d, to+30d] and a web session's no later than to+7d (and, for the
// kept session kept, within [from+7d, to+7d]); without limited, unless no
// row carries one.
func wantEveryRowEnds(t *testing.T, f webFixture, tok string, limited bool, from, to time.Time, kept string) {
	t.Helper()
	rows := listedRows(t, f, tok)
	keptID := ""
	if kept != "" {
		u, err := f.db.User("alice")
		if err != nil {
			t.Fatal(err)
		}
		if keptID = tokenNamed(u, metadb.WebSessionHash(kept)).ID; keptID == "" {
			t.Fatal("alice holds no such kept session")
		}
	}
	for _, r := range rows {
		switch {
		case !limited:
			wantSameRenewAt(t, "row "+r.ID, r.RenewAt, nil)
		case r.Kind == "":
			wantRenewAtWithin(t, "device token "+r.ID, r.RenewAt, true, from, to, metadb.LimitedDeviceFor)
		case r.ID == keptID:
			wantRenewAtWithin(t, "the kept session", r.RenewAt, true, from, to, metadb.LimitedWebFor)
		case r.RenewAt == nil || r.RenewAt.After(to.Add(metadb.LimitedWebFor)):
			t.Fatalf("web session %s: renewAt %v, want no later than %v", r.ID, r.RenewAt, to.Add(metadb.LimitedWebFor))
		}
	}
}

// sessionAnswer is the session part of a web sign-in's answer.
type sessionAnswer struct {
	Keep        bool      `json:"keep"`
	ExpiresAt   time.Time `json:"expiresAt"`
	IdleSeconds int       `json:"idleSeconds"`
}

// wantAnswerIsTheSession fails unless the sign-in answer rec states the
// limits GET /api/web/session reads for the session it set: the same end,
// the idle limit of a session kept as keep and limited as limited, and a
// cookie that lives no longer than the session.
func wantAnswerIsTheSession(t *testing.T, what string, f webFixture, rec *httptest.ResponseRecorder, keep, limited bool) {
	t.Helper()
	var out struct {
		Session sessionAnswer `json:"session"`
	}
	unmarshal(t, rec, &out)
	c := cookieNamed(rec, webCookie)
	if c == nil {
		t.Fatalf("%s set no session cookie", what)
	}
	read := f.req(t, "GET", "/api/web/session", c.Value, "")
	var got struct {
		Session struct {
			Keep      bool      `json:"keep"`
			ExpiresAt time.Time `json:"expiresAt"`
		} `json:"session"`
	}
	if read.Code != http.StatusOK {
		t.Fatalf("%s: GET /api/web/session = %d %s", what, read.Code, read.Body)
	}
	unmarshal(t, read, &got)
	if out.Session.Keep != keep || got.Session.Keep != keep || !out.Session.ExpiresAt.Equal(got.Session.ExpiresAt) {
		t.Fatalf("%s answered %+v, the session reads %+v", what, out.Session, got.Session)
	}
	if want := int(metadb.WebSessionIdle(keep, limited) / time.Second); out.Session.IdleSeconds != want {
		t.Fatalf("%s answered idleSeconds %d, want %d", what, out.Session.IdleSeconds, want)
	}
	if !keep {
		if c.MaxAge != 0 {
			t.Fatalf("%s set a public session's cookie with Max-Age %d", what, c.MaxAge)
		}
		return
	}
	if left := time.Until(out.Session.ExpiresAt); c.MaxAge <= 0 || time.Duration(c.MaxAge)*time.Second > left+time.Second ||
		time.Duration(c.MaxAge)*time.Second < left-time.Minute {
		t.Fatalf("%s set the cookie's Max-Age %d, the session ends in %v", what, c.MaxAge, left)
	}
}

// wantSameRenewAt fails unless got is want, both nil included.
func wantSameRenewAt(t *testing.T, what string, got, want *time.Time) {
	t.Helper()
	if (got == nil) != (want == nil) || (got != nil && !got.Equal(*want)) {
		t.Fatalf("%s: renewAt %v, want %v", what, got, want)
	}
}

// A login with no directory signs every sign-in in with an end: a browser
// kept for 7 days at most, an app for 30, through every step that mints
// one (the callback, the choose step, the code step, the app's poll), and
// a computer or browser a phone so signed in approves ends no later than
// that phone. A Slack login, whose directory is active, mints none.
func TestALimitedLoginMintsLimitedSignIns(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		limited := slices.Contains(noDirectoryKinds, k.kind())
		k.live(t, true)
		s := k.routes()
		f := s.f
		bindTo(t, f, k.loginID(), "alice", anna.ID)

		asAnna(k)
		before := time.Now()
		l := k.signIn(t, true)
		landsOn(t, l.rec, "/app/")
		wantRenewAtWithin(t, "a kept sign-in", sessionRenewAt(t, f, l.session), limited, before, time.Now(), metadb.LimitedWebFor)

		k.person(bob.ID, bob.Email, bob.RealName)
		l = k.signIn(t, true)
		landsOn(t, l.rec, "/app/sign-in?step=choose")
		before = time.Now()
		rec := s.post(t, "/api/web/login/choose", l.cookie, `{"create":true}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("choose create = %d %s", rec.Code, rec.Body)
		}
		wantAnswerIsTheSession(t, "choose create", f, rec, true, limited)
		wantRenewAtWithin(t, "a choose-step account", sessionRenewAt(t, f, webCookieOf(t, rec)), limited, before, time.Now(),
			metadb.LimitedWebFor)

		secret, _ := adminBound(t, s)
		asBoss(k)
		l = k.signIn(t, true)
		landsOn(t, l.rec, "/app/sign-in?step=code")
		before = time.Now()
		rec = s.post(t, "/api/web/login/code", l.cookie, `{"totp":"`+nextCode(t, secret)+`"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("the code step = %d %s", rec.Code, rec.Body)
		}
		wantAnswerIsTheSession(t, "the code step", f, rec, true, limited)
		wantRenewAtWithin(t, "a code-step sign-in", sessionRenewAt(t, f, webCookieOf(t, rec)), limited, before, time.Now(),
			metadb.LimitedWebFor)

		asAnna(k)
		req := newBrowserSignIn(t, s, loopbackReturn)
		cookie := k.atConfirm(t, req)
		returnTo := s.yes(t, cookie, `{"approve":true}`)
		before = time.Now().Truncate(time.Second)
		phone := collect(t, f, req, proofIn(t, returnTo, req.ID), "alice")
		phoneEnd := tokenRenewAt(t, f, phone)
		wantRenewAtWithin(t, "an app's sign-in", phoneEnd, limited, before, time.Now(), metadb.LimitedDeviceFor)

		// The phone's end comes first, so what it approves inherits it.
		if limited {
			soon := time.Now().Add(time.Hour).Truncate(time.Second)
			execRaw(t, f.dir, `UPDATE tokens SET expires_at = ? WHERE sha256 = ?`, soon.UnixNano(), metadb.TokenHash(phone))
			phoneEnd = &soon
		}
		desk := newDesktopSignIn(t, f, "alice", "Work Mac")
		claim := claimDesktop(t, f, phone, desk.Code)
		_, out := pollDesktop(t, f, desk)
		if rec := approveDesktop(t, f, phone, claim.ID, out.Number, ""); rec.Code != http.StatusNoContent {
			t.Fatalf("the phone's approval of a computer = %d %s", rec.Code, rec.Body)
		}
		rec, out = pollDesktop(t, f, desk)
		if rec.Code != http.StatusOK || out.Token == "" {
			t.Fatalf("the computer's poll = %d %s", rec.Code, rec.Body)
		}
		wantSameRenewAt(t, "a computer the phone approved", tokenRenewAt(t, f, out.Token), phoneEnd)

		web := newWebSignIn(t, f, browserAddr)
		webClaim := claimWebSignIn(t, f, phone, web.Code)
		_, webOut, _ := pollWebSignIn(t, f, web)
		if rec := approveWebSignIn(t, f, phone, webClaim.ID, webOut.Number, ""); rec.Code != http.StatusNoContent {
			t.Fatalf("the phone's approval of a browser = %d %s", rec.Code, rec.Body)
		}
		rec = f.req(t, "POST", "/api/web/phone-sign-in/poll", "", `{"id":"`+web.ID+`","pollSecret":"`+web.PollSecret+`"}`,
			from(browserAddr))
		if rec.Code != http.StatusOK {
			t.Fatalf("the browser's poll = %d %s", rec.Code, rec.Body)
		}
		wantAnswerIsTheSession(t, "the phone-approved browser's poll", f, rec, false, limited)
		session := webCookieOf(t, rec)
		if limited {
			wantSameRenewAt(t, "a browser the phone approved", sessionRenewAt(t, f, session), phoneEnd)
		} else {
			wantSameRenewAt(t, "a browser the phone approved", sessionRenewAt(t, f, session), nil)
		}

		if !limited {
			return
		}
		execRaw(t, f.dir, `UPDATE tokens SET expires_at = ? WHERE sha256 = ?`, time.Now().Add(-time.Second).UnixNano(),
			metadb.TokenHash(phone))
		if code := meCode(t, f, phone); code != http.StatusUnauthorized {
			t.Fatalf("an ended app token = %d, want 401", code)
		}
	})
}

// The password sign-in answers the session it set, as the company login's
// steps do.
func TestThePasswordSignInAnswersTheSession(t *testing.T) {
	f := newWebFixture(t, true)
	for _, keep := range []bool{true, false} {
		rec := f.req(t, "POST", "/api/web/session", "", fmt.Sprintf(`{"username":"alice","password":"alice-pw","keep":%v}`, keep))
		if rec.Code != http.StatusOK {
			t.Fatalf("web sign-in: %d %s", rec.Code, rec.Body)
		}
		wantAnswerIsTheSession(t, fmt.Sprintf("the password sign-in (keep %v)", keep), f, rec, keep, false)
	}
}

// Connecting an account with a password to a login with no directory gives
// every sign-in it already holds an end, counted from the connect: its app
// token 30 days, the session it connected from 7 days at most. At Slack,
// whose directory is active, nothing changes.
func TestAConnectGivesTheAccountsSignInsAnEnd(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		limited := slices.Contains(noDirectoryKinds, k.kind())
		k.live(t, false)
		s := k.routes()
		asAnna(k)
		session := s.f.signIn(t, true)
		before := time.Now()
		landsOn(t, k.connect(t, session, aliceConnect), "/app/account?connected="+s.id)
		wantEveryRowEnds(t, s.f, s.f.aliceDevice, limited, before, time.Now(), session)
	})
}

// The choose step's "I already have an account" binds after the password
// sign-in, and gives the account's sign-ins, that new session among them, an
// end as a connect from Account does.
func TestIAlreadyHaveAnAccountGivesTheSignInsAnEnd(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		limited := slices.Contains(noDirectoryKinds, k.kind())
		k.live(t, true)
		s := k.routes()
		asAnna(k)
		l := k.signIn(t, false)
		landsOn(t, l.rec, "/app/sign-in?step=choose")
		if rec := s.post(t, "/api/web/login/choose", l.cookie, `{"create":false}`); rec.Code != http.StatusOK {
			t.Fatalf("choose not create = %d %s", rec.Code, rec.Body)
		}
		session := s.f.signIn(t, true)
		before := time.Now()
		rec := s.f.req(t, "POST", connectPath(s.id), session, `{"dropPassword":true,"parked":true}`, withCookie(loginCookie, l.cookie))
		if rec.Code != http.StatusNoContent {
			t.Fatalf("the parked connect = %d %s", rec.Code, rec.Body)
		}
		wantEveryRowEnds(t, s.f, s.f.aliceDevice, limited, before, time.Now(), session)
		wantCookieFollowsTheRow(t, "the parked connect", s.f, rec, "alice", session)
	})
}

// wantCookieFollowsTheRow fails unless rec sets the session cookie of the
// kept web session session, name's, again, living as long as its row says.
func wantCookieFollowsTheRow(t *testing.T, what string, f webFixture, rec *httptest.ResponseRecorder, name, session string) {
	t.Helper()
	c := cookieNamed(rec, webCookie)
	if c == nil || c.Value != session {
		t.Fatalf("%s did not set the calling session's cookie again", what)
	}
	u, err := f.db.User(name)
	if err != nil {
		t.Fatal(err)
	}
	tok := tokenNamed(u, metadb.WebSessionHash(session))
	if left := time.Until(tok.ExpiresAt); c.MaxAge <= 0 || time.Duration(c.MaxAge)*time.Second > left+time.Second ||
		time.Duration(c.MaxAge)*time.Second < left-time.Minute {
		t.Fatalf("%s set the cookie's Max-Age %d, the session ends in %v", what, c.MaxAge, left)
	}
}

// listedRowsEnd fails unless every row GET /api/me/tokens answers the device
// token tok carries renewAt, with limited, or none carries one, without.
func listedRowsEnd(t *testing.T, what string, f webFixture, tok string, limited bool) {
	t.Helper()
	rows := listedRows(t, f, tok)
	if len(rows) < 2 {
		t.Fatalf("%s: %d rows listed, want the device token and the kept session", what, len(rows))
	}
	for _, r := range rows {
		if (r.RenewAt != nil) != limited {
			t.Fatalf("%s: row %s (%q) renewAt %v, want one: %v", what, r.ID, r.Kind, r.RenewAt, limited)
		}
	}
}

// Demoting a bound administrator through PATCH /api/users/{name} at a login
// with no directory writes the marker over its password and gives every
// sign-in it holds an end; so does demoting it while the login is off, which
// keeps the password, and then turning the login on. At Slack, whose
// directory is active, no sign-in gets one.
func TestADemotionGivesTheAccountsSignInsAnEnd(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		limited := slices.Contains(noDirectoryKinds, k.kind())
		k.live(t, false)
		s := k.routes()
		held := func(name string) string {
			t.Helper()
			if _, _, err := s.f.db.CreateUser(name, name+"-long-pw", metadb.RoleAdmin, metadb.Settings{}); err != nil {
				t.Fatal(err)
			}
			if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: "S-" + name, Username: name}, true, false, time.Now()); err != nil {
				t.Fatal(err)
			}
			device, err := s.f.db.MintToken(name, "Mac")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.f.db.MintWebSession(name, "Kept", true, time.Now()); err != nil {
				t.Fatal(err)
			}
			listedRowsEnd(t, name+" before the demotion", s.f, device, false)
			return device
		}
		demote := func(name string) {
			t.Helper()
			if rec := doReq(t, s.f.h, "PATCH", "/api/users/"+name, testToken, `{"role":"user"`+adminStepUp(t)+`}`); rec.Code != http.StatusOK {
				t.Fatalf("demoting %s = %d %s", name, rec.Code, rec.Body)
			}
		}
		turn := func(on bool) {
			t.Helper()
			body := fmt.Sprintf(`{"enabled":%v,`+stepUpOnly(t)+`}`, on)
			if rec := doReq(t, s.f.h, "PATCH", providerPath(s.id, ""), testToken, body); rec.Code != http.StatusOK {
				t.Fatalf("turning the login on %v = %d %s", on, rec.Code, rec.Body)
			}
		}

		chief := held("chief")
		turn(false)
		demote("chief")
		listedRowsEnd(t, "chief demoted while the login is off", s.f, chief, false)
		turn(true)
		listedRowsEnd(t, "chief after the login is turned on", s.f, chief, limited)

		boss := held("boss")
		demote("boss")
		if u, err := s.f.db.User("boss"); err != nil || !u.SlackOnly() {
			t.Fatalf("boss demoted while the login is on: marker %v, %v", u.SlackOnly(), err)
		}
		listedRowsEnd(t, "boss demoted while the login is on", s.f, boss, limited)
	})
}

// An administrator keeps its password through a connect, so its sign-ins
// keep no end.
func TestAnAdminConnectLeavesItsSignInsOpen(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		k.live(t, false)
		s := k.routes()
		asBoss(k)
		session := s.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
		landsOn(t, k.connect(t, session, adminConnect(t, false)), "/app/account?connected="+s.id)
		for _, r := range listedRows(t, s.f, testToken) {
			wantSameRenewAt(t, "the admin's row "+r.ID, r.RenewAt, nil)
		}
	})
}

// GET /api/me/tokens lists no sign-in that has ended, its row not yet
// pruned.
func TestTheListingSkipsAnEndedSignIn(t *testing.T) {
	f := newWebFixture(t, false)
	raw, err := f.db.MintToken("alice", "Old phone")
	if err != nil {
		t.Fatal(err)
	}
	execRaw(t, f.dir, `UPDATE tokens SET expires_at = ? WHERE sha256 = ?`, time.Now().Add(-time.Minute).UnixNano(), metadb.TokenHash(raw))
	rows := listedRows(t, f, f.aliceDevice)
	if len(rows) != 1 {
		t.Fatalf("the listing holds %d rows, want the caller alone: %+v", len(rows), rows)
	}
}

// A password change from a limited sign-in mints a replacement that ends
// when the caller would have: a device token keeps its end, a kept limited
// browser session keeps its limit and its end. An unlimited device's
// replacement still ends never.
func TestAPasswordChangeKeepsTheCallersEnd(t *testing.T) {
	f := newWebFixture(t, true)
	end := time.Now().Add(10 * 24 * time.Hour).Truncate(time.Second)
	execRaw(t, f.dir, `UPDATE tokens SET expires_at = ? WHERE sha256 = ?`, end.UnixNano(), metadb.TokenHash(f.aliceDevice))
	rec := doReq(t, f.h, "PATCH", "/api/me/password", f.aliceDevice, `{"password":"alice-new-password-2","currentPassword":"alice-pw"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("password change from a limited device: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Token string `json:"token"`
	}
	unmarshal(t, rec, &out)
	if out.Token == "" {
		t.Fatalf("the answer carries no token: %s", rec.Body)
	}
	wantSameRenewAt(t, "the limited device's replacement", tokenRenewAt(t, f, out.Token), &end)

	rec = doReq(t, f.h, "PATCH", "/api/me/password", out.Token, `{"password":"alice-new-password-3","currentPassword":"alice-new-password-2"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("a second change: %d %s", rec.Code, rec.Body)
	}
	unmarshal(t, rec, &out)
	wantSameRenewAt(t, "the replacement's own replacement", tokenRenewAt(t, f, out.Token), &end)

	open, err := f.db.MintToken("alice", "Open Mac")
	if err != nil {
		t.Fatal(err)
	}
	rec = doReq(t, f.h, "PATCH", "/api/me/password", open, `{"password":"alice-new-password-4","currentPassword":"alice-new-password-3"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("password change from an unlimited device: %d %s", rec.Code, rec.Body)
	}
	unmarshal(t, rec, &out)
	wantSameRenewAt(t, "the unlimited device's replacement", tokenRenewAt(t, f, out.Token), nil)

	rec = f.req(t, "POST", "/api/web/session", "", `{"username":"alice","password":"alice-new-password-4","keep":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("web sign-in: %d %s", rec.Code, rec.Body)
	}
	session := webCookieOf(t, rec)
	webEnd := time.Now().Add(5 * 24 * time.Hour).Truncate(time.Second)
	execRaw(t, f.dir, `UPDATE tokens SET limited = 1, expires_at = ?, idle_until = ? WHERE sha256 = ?`, webEnd.UnixNano(),
		time.Now().Add(metadb.LimitedWebIdle).UnixNano(), metadb.WebSessionHash(session))
	rec = f.req(t, "PATCH", "/api/me/password", session, `{"password":"alice-new-password-5","currentPassword":"alice-new-password-4"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("password change from a limited browser: %d %s", rec.Code, rec.Body)
	}
	fresh := webCookieOf(t, rec)
	wantSameRenewAt(t, "the limited browser's replacement", sessionRenewAt(t, f, fresh), &webEnd)
	tok, ok := sessionRow(t, f, fresh)
	if !ok || !tok.Limited || !tok.Keep {
		t.Fatalf("the replacement session %+v (found %v), want kept and limited", tok, ok)
	}
}
