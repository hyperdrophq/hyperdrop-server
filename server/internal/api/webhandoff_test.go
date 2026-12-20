package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

// Opening the web client from an app: the app's device token mints a code,
// the hand-off page names the account, and the confirmed redeem signs the
// browser in to a public session the device token opened.

type handoffOut struct {
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func mintHandoff(t *testing.T, f webFixture, token, body string) handoffOut {
	t.Helper()
	rec := doReqBare(t, f.h, "POST", "/api/web/handoff", token, body)
	if rec.Code != 200 {
		t.Fatalf("mint: %d %s", rec.Code, rec.Body)
	}
	var out handoffOut
	unmarshal(t, rec, &out)
	return out
}

// redeemHandoff is the hand-off page's call; it answers the response and the
// session cookie it set ("" for none).
func redeemHandoff(t *testing.T, f webFixture, code string, confirm bool) (int, string, string) {
	t.Helper()
	body := `{"code":"` + code + `"}`
	if confirm {
		body = `{"code":"` + code + `","confirm":true}`
	}
	rec := f.req(t, "POST", "/api/web/session/handoff", "", body)
	cookie := ""
	for _, c := range rec.Result().Cookies() {
		if c.Name == webCookie {
			cookie = c.Value
		}
	}
	return rec.Code, rec.Body.String(), cookie
}

func webSessionOf(t *testing.T, f webFixture, name, cookie string) metadb.Token {
	t.Helper()
	u, err := f.db.User(name)
	if err != nil {
		t.Fatal(err)
	}
	return tokenNamed(u, metadb.WebSessionHash(cookie))
}

func TestAHandoffOpensThePathSignedIn(t *testing.T) {
	f := newWebFixture(t, true)
	start := time.Now()
	h := mintHandoff(t, f, f.aliceDevice, `{"path":"/app/admin/audit?share=s1"}`)
	if len(h.Code) != 43 {
		t.Fatalf("code %q, want 32 bytes in base64url", h.Code)
	}
	if d := h.ExpiresAt.Sub(start); d < 55*time.Second || d > 65*time.Second {
		t.Fatalf("expiresAt is %v from now, want a minute", d)
	}
	// The page asks whose code it is before it signs in, and that spends
	// nothing.
	code, body, cookie := redeemHandoff(t, f, h.Code, false)
	if code != 200 || cookie != "" || !strings.Contains(body, `"username":"alice"`) {
		t.Fatalf("look: %d %s cookie %q", code, body, cookie)
	}
	code, body, cookie = redeemHandoff(t, f, h.Code, true)
	if code != 200 || cookie == "" || !strings.Contains(body, `"path":"/app/admin/audit?share=s1"`) || strings.Contains(body, "token") {
		t.Fatalf("redeem: %d %s cookie %q", code, body, cookie)
	}
	if rec := f.req(t, "GET", "/api/me", cookie, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"username":"alice"`) {
		t.Fatalf("the session on /api/me: %d %s", rec.Code, rec.Body)
	}
	u, _ := f.db.User("alice")
	device := tokenNamed(u, metadb.TokenHash(f.aliceDevice))
	web := webSessionOf(t, f, "alice", cookie)
	if web.Keep || !web.ElevatedUntil.IsZero() || web.ViaToken != device.ID ||
		web.SignInMethod != metadb.SignInMethodHandoff || web.ApprovedByLabel != device.Label {
		t.Fatalf("the session row %+v, want a public, unelevated session the device %s opened", web, device.ID)
	}
	// It is spent.
	if code, body, _ := redeemHandoff(t, f, h.Code, true); code != 401 || errCode(t, body) != "handoff-invalid" {
		t.Fatalf("second redeem: %d %s", code, body)
	}
	if code, body, _ := redeemHandoff(t, f, h.Code, false); code != 401 || errCode(t, body) != "handoff-invalid" {
		t.Fatalf("look after the redeem: %d %s", code, body)
	}
	// The devices list names how it signed in, which no client announces as
	// a sign-in another device approved.
	rec := doReqBare(t, f.h, "GET", "/api/me/tokens", f.aliceDevice, "")
	if !strings.Contains(rec.Body.String(), `"method":"handoff"`) {
		t.Fatalf("tokens: %s", rec.Body)
	}
}

func TestAHandoffWithoutAPathOpensTheWebClient(t *testing.T) {
	f := newWebFixture(t, true)
	h := mintHandoff(t, f, f.aliceDevice, ``)
	if code, body, _ := redeemHandoff(t, f, h.Code, true); code != 200 || !strings.Contains(body, `"path":"/app/"`) {
		t.Fatalf("redeem: %d %s", code, body)
	}
}

func TestAHandoffEndsWithItsDevice(t *testing.T) {
	f := newWebFixture(t, true)
	h := mintHandoff(t, f, f.aliceDevice, `{}`)
	_, _, cookie := redeemHandoff(t, f, h.Code, true)
	u, _ := f.db.User("alice")
	device := tokenNamed(u, metadb.TokenHash(f.aliceDevice))
	second := seedTokenFor(t, f.db, "alice")
	if rec := doReqBare(t, f.h, "DELETE", "/api/me/tokens/"+device.ID, second, ""); rec.Code != 204 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	if rec := f.req(t, "GET", "/api/me", cookie, ""); rec.Code != 401 {
		t.Fatalf("the session after its device was revoked: %d %s", rec.Code, rec.Body)
	}
}

// A code whose device signed out before the redeem opens nothing.
func TestAHandoffOfASignedOutDeviceIsInvalid(t *testing.T) {
	f := newWebFixture(t, true)
	h := mintHandoff(t, f, f.aliceDevice, `{}`)
	if rec := doReqBare(t, f.h, "DELETE", "/api/auth/token", f.aliceDevice, ""); rec.Code != 204 {
		t.Fatalf("sign out: %d %s", rec.Code, rec.Body)
	}
	if code, body, cookie := redeemHandoff(t, f, h.Code, true); code != 401 || errCode(t, body) != "handoff-invalid" || cookie != "" {
		t.Fatalf("redeem: %d %s cookie %q", code, body, cookie)
	}
}

// A session a device with an end opened ends no later than the device.
func TestAHandoffEndsNoLaterThanItsDevice(t *testing.T) {
	f := newWebFixture(t, true)
	end := time.Now().Add(10 * time.Minute)
	execRaw(t, f.dir, `UPDATE tokens SET expires_at = ? WHERE sha256 = ?`, end.UnixNano(), metadb.TokenHash(f.aliceDevice))
	h := mintHandoff(t, f, f.aliceDevice, `{}`)
	_, _, cookie := redeemHandoff(t, f, h.Code, true)
	web := webSessionOf(t, f, "alice", cookie)
	if web.ExpiresAt.After(end.Add(time.Second)) || !web.Limited {
		t.Fatalf("session ends %v (limited %v), device %v", web.ExpiresAt, web.Limited, end)
	}
}

func TestOnlyADeviceTokenMintsAHandoff(t *testing.T) {
	f := newWebFixture(t, true)
	h := mintHandoff(t, f, f.aliceDevice, `{}`)
	_, _, cookie := redeemHandoff(t, f, h.Code, true)
	// The web session's cookie is refused by the route's class.
	if rec := f.req(t, "POST", "/api/web/handoff", cookie, `{}`); rec.Code != 401 || errCode(t, rec.Body.String()) != "web-session-refused" {
		t.Fatalf("a web session minting: %d %s", rec.Code, rec.Body)
	}
	if rec := doReqBare(t, f.h, "POST", "/api/web/handoff", "", `{}`); rec.Code != 401 {
		t.Fatalf("no token: %d %s", rec.Code, rec.Body)
	}
}

func TestAHandoffPathStaysInsideTheWebClient(t *testing.T) {
	f := newWebFixture(t, true)
	for _, p := range []string{
		"https://evil.example/app/", "//evil.example/app/", "/apps", "/api/me", "/app/../api/me",
		"/app/./x", "/app//x", `/app\x`, "/app/%2f%2fevil", "/app/#x", "/app/\nx", "app/", "/",
		"/app/" + strings.Repeat("a", handoffPathMax),
	} {
		body := `{"path":` + jsonString(p) + `}`
		if rec := doReqBare(t, f.h, "POST", "/api/web/handoff", f.aliceDevice, body); rec.Code != 400 {
			t.Fatalf("path %q: %d %s", p, rec.Code, rec.Body)
		}
	}
	for _, p := range []string{"/app", "/app/", "/app/admin/audit?share=a%20b", "/app/shares/abc", "/app/admin/groups/g1"} {
		body := `{"path":` + jsonString(p) + `}`
		if rec := doReqBare(t, f.h, "POST", "/api/web/handoff", f.aliceDevice, body); rec.Code != 200 {
			t.Fatalf("path %q: %d %s", p, rec.Code, rec.Body)
		}
	}
}

func TestHandoffsAreCappedPerAccount(t *testing.T) {
	f := newWebFixture(t, true)
	for range handoffsPerUser {
		mintHandoff(t, f, f.aliceDevice, `{}`)
	}
	rec := doReqBare(t, f.h, "POST", "/api/web/handoff", f.aliceDevice, `{}`)
	if rec.Code != http.StatusTooManyRequests || errCode(t, rec.Body.String()) != "too-many-handoffs" {
		t.Fatalf("past the cap: %d %s", rec.Code, rec.Body)
	}
}

func TestAnExpiredHandoffIsInvalid(t *testing.T) {
	var b handoffBook
	now := time.Now()
	code, _, err := b.mint("alice", "tok", "/app/", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := b.look(code, now.Add(handoffFor)); ok {
		t.Fatal("an expired code is live")
	}
	if _, ok := b.spend(code, now.Add(handoffFor)); ok {
		t.Fatal("an expired code was spent")
	}
	if len(b.m) != 0 || len(b.perUser) != 0 {
		t.Fatalf("book after the spend: %v %v", b.m, b.perUser)
	}
}

// The redeem holds to the web sign-in's conditions: a request from another
// site or the files origin is refused before the code is looked at.
func TestAHandoffRedeemsOnlyFromTheWebClient(t *testing.T) {
	f := newWebFixture(t, true)
	h := mintHandoff(t, f, f.aliceDevice, `{}`)
	rec := f.req(t, "POST", "/api/web/session/handoff", "", `{"code":"`+h.Code+`","confirm":true}`, func(r *http.Request) {
		r.Header.Set("Origin", "https://evil.example")
		r.Header.Set("Sec-Fetch-Site", "cross-site")
	})
	if rec.Code != 403 || errCode(t, rec.Body.String()) != "web-session-refused" {
		t.Fatalf("cross-site redeem: %d %s", rec.Code, rec.Body)
	}
	// The refusal spent nothing.
	if code, _, cookie := redeemHandoff(t, f, h.Code, true); code != 200 || cookie == "" {
		t.Fatalf("redeem after the refusal: %d", code)
	}
}

func TestTurningTheWebClientOffForgetsTheHandoffs(t *testing.T) {
	f := newWebFixture(t, true)
	h := mintHandoff(t, f, f.aliceDevice, `{}`)
	if err := f.hd.setWebSwitch(false); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.hd.handoffs.look(h.Code, time.Now()); ok {
		t.Fatal("a code outlived the switch")
	}
}

// jsonString is s as a JSON string.
func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
