package api

import (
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
		code, _, session := pollWebSignIn(t, f, web)
		if code != http.StatusOK || session == "" {
			t.Fatalf("the browser's poll = %d", code)
		}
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
