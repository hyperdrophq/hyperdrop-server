package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"hyperdrop/core/signinannounce"
	"hyperdrop/server/internal/metadb"
)

// Signing an app in through the browser: the company login's web flow run
// with purpose device ends on a confirm page that names the app and the
// account, whose yes approves the app's request and whose no burns it. No
// web session is ever minted on the way.

// deviceInfoWire is GET /api/web/login/device's answer.
type deviceInfoWire struct {
	Label        string    `json:"label"`
	Platform     string    `json:"platform"`
	PlatformName string    `json:"platformName"`
	Kind         string    `json:"kind"`
	Username     string    `json:"username"`
	DisplayName  string    `json:"displayName"`
	OtherAddress *string   `json:"otherAddress"`
	ExpiresAt    time.Time `json:"expiresAt"`
}

// confirmWire is POST /api/web/login/device-confirm's answer.
type confirmWire struct {
	Approved bool    `json:"approved"`
	ReturnTo *string `json:"returnTo"`
}

// onTheAppsDevice makes a browser request come from the address the app
// asked from: the same device.
var onTheAppsDevice = from(browserAppAddr)

// deviceStart is the browser opening the request's start address, as the
// app hands it to the system browser, answering the start's answer and the
// sign-in cookie.
func (s slackFlow) deviceStart(t *testing.T, provider, rid string, edit ...func(*http.Request)) (*httptest.ResponseRecorder, string) {
	t.Helper()
	edit = append([]func(*http.Request){navigation("none"), onTheAppsDevice}, edit...)
	rec := s.f.req(t, "GET", "/login/"+provider+"/start?device="+rid, "", "", edit...)
	return rec, loginCookieOf(rec)
}

// deviceSignIn runs the browser from the request's start through the
// provider as subject to the callback, and answers the callback's answer
// and the sign-in cookie.
func (s slackFlow) deviceSignIn(t *testing.T, req browserSignInWire, subject string, edit ...func(*http.Request)) (*httptest.ResponseRecorder, string) {
	t.Helper()
	rec, cookie := s.deviceStart(t, s.id, req.ID, edit...)
	if cookie == "" {
		t.Fatalf("the device start set no sign-in cookie: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	edit = append([]func(*http.Request){onTheAppsDevice}, edit...)
	return s.callback(t, s.atSlack(t, rec, subject), cookie, edit...), cookie
}

// atConfirm runs the browser to the confirm page as subject, failing unless
// the callback lands there.
func (s slackFlow) atConfirm(t *testing.T, req browserSignInWire, subject string) string {
	t.Helper()
	rec, cookie := s.deviceSignIn(t, req, subject)
	landsOn(t, rec, "/app/sign-in?step=device")
	return cookie
}

// deviceInfo is the confirm page reading the request.
func (s slackFlow) deviceInfo(t *testing.T, cookie string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	edit = append([]func(*http.Request){onTheAppsDevice, withCookie(loginCookie, cookie)}, edit...)
	return s.f.req(t, "GET", "/api/web/login/device", "", "", edit...)
}

// confirm is the confirm page's answer, body.
func (s slackFlow) confirm(t *testing.T, cookie, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	edit = append([]func(*http.Request){onTheAppsDevice}, edit...)
	return s.post(t, "/api/web/login/device-confirm", cookie, body, edit...)
}

// yes is the confirm page's yes, failing unless it approved; it answers
// where the browser is sent ("" for none).
func (s slackFlow) yes(t *testing.T, cookie, body string) string {
	t.Helper()
	rec := s.confirm(t, cookie, body)
	var out confirmWire
	if rec.Code != http.StatusOK {
		t.Fatalf("yes = %d %s", rec.Code, rec.Body)
	}
	unmarshal(t, rec, &out)
	if !out.Approved {
		t.Fatalf("yes = %s, want approved", rec.Body)
	}
	wantNoSession(t, "yes", rec)
	if !clearsCookie(rec, loginCookie) {
		t.Fatalf("yes set %v, want the sign-in cookie dropped", rec.Header().Values("Set-Cookie"))
	}
	if out.ReturnTo == nil {
		return ""
	}
	return *out.ReturnTo
}

// collect is the app's poll with proof, failing unless it mints a token
// for name.
func collect(t *testing.T, f webFixture, req browserSignInWire, proof, name string) string {
	t.Helper()
	rec, out := pollBrowser(t, f, req, proof)
	if rec.Code != http.StatusOK || out.Token == "" || out.User.Username != name {
		t.Fatalf("poll = %d %s, want a token for %s", rec.Code, rec.Body, name)
	}
	return out.Token
}

// wantNoSession fails when rec sets a web session or a known-browser cookie.
func wantNoSession(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if setsNamedCookie(rec, webCookie) || setsNamedCookie(rec, knownCookie) {
		t.Fatalf("%s set %v, want no web session and no known-browser cookie", what, rec.Header().Values("Set-Cookie"))
	}
}

// webSessions counts the web sessions the account name holds.
func webSessions(t *testing.T, f webFixture, name string) int {
	t.Helper()
	u, err := f.db.User(name)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, tok := range u.Tokens {
		if tok.Kind == metadb.TokenKindWeb {
			n++
		}
	}
	return n
}

// wantNoAccessReason fails unless rec is 403 no-access naming reason.
func wantNoAccessReason(t *testing.T, what string, rec *httptest.ResponseRecorder, reason string) {
	t.Helper()
	var out map[string]any
	if rec.Code != http.StatusForbidden || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out["code"] != "no-access" ||
		out["reason"] != reason {
		t.Fatalf("%s = %d %s, want 403 no-access reason %q", what, rec.Code, rec.Body, reason)
	}
}

// codeSignInOn turns sign-in by typed code on.
func codeSignInOn(t *testing.T, s slackFlow) {
	t.Helper()
	if err := s.f.db.SetCodeSignIn(true); err != nil {
		t.Fatal(err)
	}
}

// fromAPhone makes the app's request a phone's.
var fromAPhone = header("X-HyperDrop-Client", "2.0.0 ios")

func TestADeviceStartNeedsAWaitingRequest(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	b := &s.f.hd.browserSignIns
	for name, c := range map[string]struct{ provider, rid string }{
		"an unknown request":         {s.id, "not-a-request"},
		"no request":                 {s.id, ""},
		"a request of another login": {"another", req.ID},
	} {
		rec, cookie := s.deviceStart(t, c.provider, c.rid)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/app/sign-in?login=login-expired" || cookie != "" {
			t.Errorf("%s: %d to %q setting %v, want 303 to /app/sign-in?login=login-expired", name, rec.Code,
				rec.Header().Get("Location"), rec.Header().Values("Set-Cookie"))
		}
	}
	if !b.deny(req.ID, s.id, b.now()) {
		t.Fatal("deny found no request")
	}
	rec, cookie := s.deviceStart(t, s.id, req.ID)
	if rec.Header().Get("Location") != "/app/sign-in?login=login-expired" || cookie != "" {
		t.Fatalf("a denied request: %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	// A waiting request starts, and keep is ignored.
	live := newBrowserSignIn(t, s, loopbackReturn)
	rec, cookie = s.deviceStart(t, s.id, live.ID+"&keep=1")
	if rec.Code != http.StatusFound || cookie == "" {
		t.Fatalf("a waiting request: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	st, err := s.f.db.ConsumeLoginStart(cookie, time.Now())
	if err != nil || st.Purpose != "device" || st.DeviceRequest != live.ID || st.Keep {
		t.Fatalf("the stored start = %+v, %v", st, err)
	}
}

func TestABoundMemberReachesTheConfirm(t *testing.T) {
	s := boundSlackFlow(t)
	codeSignInOn(t, s)
	for _, c := range []struct {
		ret, kind, platform, platformName string
		edit                              []func(*http.Request)
	}{
		{loopbackReturn, "loopback", "macos", "macOS", nil},
		{appReturn, "app", "ios", "iOS", []func(*http.Request){fromAPhone}},
		{codeReturn, "code", "macos", "macOS", nil},
	} {
		req := newBrowserSignIn(t, s, c.ret, c.edit...)
		rec, cookie := s.deviceSignIn(t, req, anna.ID)
		landsOn(t, rec, "/app/sign-in?step=device")
		wantNoSession(t, "the callback of a "+c.kind+" request", rec)
		if clearsCookie(rec, loginCookie) {
			t.Fatalf("the callback dropped the sign-in cookie")
		}
		rec = s.deviceInfo(t, cookie)
		if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: device = %d %s (Cache-Control %q)", c.kind, rec.Code, rec.Body, rec.Header().Get("Cache-Control"))
		}
		var out deviceInfoWire
		unmarshal(t, rec, &out)
		if out.Label != "Work Mac" || out.Platform != c.platform || out.PlatformName != c.platformName || out.Kind != c.kind ||
			out.Username != "alice" || out.DisplayName != anna.RealName || out.OtherAddress != nil ||
			!out.ExpiresAt.Equal(req.ExpiresAt) {
			t.Fatalf("%s: device = %s", c.kind, rec.Body)
		}
		var fields map[string]any
		unmarshal(t, rec, &fields)
		if _, has := fields["code"]; has {
			t.Fatalf("%s: the confirm page reads a code: %s", c.kind, rec.Body)
		}
		if req.Code != nil && strings.Contains(rec.Body.String(), *req.Code) {
			t.Fatalf("the confirm page reads the code the terminal shows: %s", rec.Body)
		}
		if n := webSessions(t, s.f, "alice"); n != 0 {
			t.Fatalf("alice holds %d web sessions", n)
		}
	}
}

func TestYesSignsTheAppIn(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	cookie := s.atConfirm(t, req, anna.ID)
	rec := s.confirm(t, cookie, `{"approve":true}`)
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("the confirm's Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	var out confirmWire
	unmarshal(t, rec, &out)
	if rec.Code != http.StatusOK || !out.Approved || out.ReturnTo == nil {
		t.Fatalf("yes = %d %s", rec.Code, rec.Body)
	}
	wantNoSession(t, "yes", rec)
	tok := collect(t, s.f, req, proofIn(t, *out.ReturnTo, req.ID), "alice")
	if code := meCode(t, s.f, tok); code != http.StatusOK {
		t.Fatalf("the app's token = %d", code)
	}
	if n := webSessions(t, s.f, "alice"); n != 0 {
		t.Fatalf("alice holds %d web sessions", n)
	}
	wantRefusal(t, "a second confirm", s.confirm(t, cookie, `{"approve":true}`), http.StatusGone, "login-expired")
}

func TestNoBurnsTheRequest(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	cookie := s.atConfirm(t, req, anna.ID)
	rec := s.confirm(t, cookie, `{"approve":false}`)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"approved":false}` || !clearsCookie(rec, loginCookie) {
		t.Fatalf("no = %d %s %v", rec.Code, rec.Body, rec.Header().Values("Set-Cookie"))
	}
	wantNoSession(t, "no", rec)
	rec, _ = pollBrowser(t, s.f, req, "")
	wantBrowserExpired(t, "the poll after no", rec)
	wantRefusal(t, "a yes after no", s.confirm(t, cookie, `{"approve":true}`), http.StatusGone, "login-expired")
}

func TestAnAdminGivesTheCodeFirst(t *testing.T) {
	s := newSlackFlow(t, false)
	secret, _ := adminBound(t, s)
	req := newBrowserSignIn(t, s, loopbackReturn)
	rec, cookie := s.deviceSignIn(t, req, boss.ID)
	landsOn(t, rec, "/app/sign-in?step=code")
	wrong := s.post(t, "/api/web/login/code", cookie, `{"totp":"000000"}`, onTheAppsDevice)
	wantRefusal(t, "a wrong code", wrong, http.StatusUnauthorized, "totp-invalid")
	rec = s.post(t, "/api/web/login/code", cookie, `{"totp":"`+nextCode(t, secret)+`"}`, onTheAppsDevice)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"next":"device"}` {
		t.Fatalf("the right code = %d %s", rec.Code, rec.Body)
	}
	wantNoSession(t, "the code step", rec)
	if clearsCookie(rec, loginCookie) {
		t.Fatal("the code step dropped the sign-in cookie")
	}
	var info deviceInfoWire
	if rec := s.deviceInfo(t, cookie); rec.Code != http.StatusOK {
		t.Fatalf("device = %d %s", rec.Code, rec.Body)
	} else {
		unmarshal(t, rec, &info)
	}
	if info.Username != metadb.DefaultAdminName || info.DisplayName != boss.RealName {
		t.Fatalf("device = %+v", info)
	}
	returnTo := s.yes(t, cookie, `{"approve":true}`)
	collect(t, s.f, req, proofIn(t, returnTo, req.ID), metadb.DefaultAdminName)
	if n := webSessions(t, s.f, metadb.DefaultAdminName); n != 0 {
		t.Fatalf("the admin holds %d web sessions", n)
	}
}

func TestAPickedPersonGetsAnAccountAndNoSession(t *testing.T) {
	s := newSlackFlow(t, false)
	if _, err := s.f.db.PutPick(metadb.Pick{ProviderID: s.id, Subject: bob.ID, DisplayName: bob.RealName,
		QuotaBytes: 5 << 20, PickedBy: metadb.DefaultAdminName, PickedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	req := newBrowserSignIn(t, s, loopbackReturn)
	rec, cookie := s.deviceSignIn(t, req, bob.ID)
	landsOn(t, rec, "/app/sign-in?step=device")
	wantNoSession(t, "the pick's callback", rec)
	u, err := s.f.db.User("bob-jones")
	if err != nil || u.QuotaBytes != 5<<20 || len(u.Tokens) != 0 {
		t.Fatalf("the picked account = %+v, %v; want made from the pick, holding nothing", u, err)
	}
	returnTo := s.yes(t, cookie, `{"approve":true}`)
	collect(t, s.f, req, proofIn(t, returnTo, req.ID), "bob-jones")
	if n := webSessions(t, s.f, "bob-jones"); n != 0 {
		t.Fatalf("bob-jones holds %d web sessions", n)
	}
}

func TestAutoCreateAsksThenConfirms(t *testing.T) {
	s := newSlackFlow(t, true)
	req := newBrowserSignIn(t, s, loopbackReturn)
	rec, cookie := s.deviceSignIn(t, req, anna.ID)
	landsOn(t, rec, "/app/sign-in?step=choose")
	rec = s.post(t, "/api/web/login/choose", cookie, `{"create":true}`, onTheAppsDevice)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"next":"device"}` || clearsCookie(rec, loginCookie) {
		t.Fatalf("choose create = %d %s %v", rec.Code, rec.Body, rec.Header().Values("Set-Cookie"))
	}
	wantNoSession(t, "choose create", rec)
	u, err := s.f.db.User("anna-smith")
	if err != nil || len(u.Tokens) != 0 || !u.SlackOnly() {
		t.Fatalf("the created account = %+v, %v", u, err)
	}
	returnTo := s.yes(t, cookie, `{"approve":true}`)
	collect(t, s.f, req, proofIn(t, returnTo, req.ID), "anna-smith")
	if n := webSessions(t, s.f, "anna-smith"); n != 0 {
		t.Fatalf("anna-smith holds %d web sessions", n)
	}
}

func TestIAlreadyHaveAnAccountThenConfirms(t *testing.T) {
	s := newSlackFlow(t, true)
	req := newBrowserSignIn(t, s, loopbackReturn)
	rec, cookie := s.deviceSignIn(t, req, anna.ID)
	landsOn(t, rec, "/app/sign-in?step=choose")
	rec = s.post(t, "/api/web/login/choose", cookie, `{"create":false}`, onTheAppsDevice)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"continue":"password"}` {
		t.Fatalf("choose not create = %d %s", rec.Code, rec.Body)
	}
	session := s.f.signIn(t, false)
	rec = s.f.req(t, "POST", connectPath(s.id), session, `{"dropPassword":true,"parked":true}`,
		withCookie(loginCookie, cookie), onTheAppsDevice)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"next":"device"}` || clearsCookie(rec, loginCookie) {
		t.Fatalf("the parked connect = %d %s %v", rec.Code, rec.Body, rec.Header().Values("Set-Cookie"))
	}
	s.boundTo(t, "alice", anna.ID)
	returnTo := s.yes(t, cookie, `{"approve":true}`)
	collect(t, s.f, req, proofIn(t, returnTo, req.ID), "alice")
	if _, err := s.f.db.User("anna-smith"); err == nil {
		t.Fatal("the parked connect created an account")
	}
}

// The requests live in memory and the parked start in the database: after
// a restart the confirm page says the app's sign-in ran out, never a raw
// error, and signs nothing in.
func TestConfirmAfterRestartIsExpired(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	cookie := s.atConfirm(t, req, anna.ID)
	s.f.hd.browserSignIns = browserSignIns{}
	wantBrowserExpired(t, "the confirm page after a restart", s.deviceInfo(t, cookie))
	rec := s.confirm(t, cookie, `{"approve":true}`)
	wantBrowserExpired(t, "yes after a restart", rec)
	wantNoSession(t, "yes after a restart", rec)
	if n := providerTokens(t, s.f, "alice"); n != 0 || webSessions(t, s.f, "alice") != 0 {
		t.Fatalf("alice holds %d app tokens and %d web sessions", n, webSessions(t, s.f, "alice"))
	}
}

func TestConfirmRefusesAnAccountSignedOffMeanwhile(t *testing.T) {
	s := boundSlackFlow(t)
	now := time.Now()
	s.f.hd.browserSignIns.clock = func() time.Time { return now }
	req := newBrowserSignIn(t, s, loopbackReturn)
	cookie := s.atConfirm(t, req, anna.ID)
	if err := s.f.db.SetSignInOff("alice", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	rec := s.confirm(t, cookie, `{"approve":true}`)
	wantNoAccessReason(t, "yes for an account signed off", rec, "signed-off")
	wantNoSession(t, "the refusal", rec)
	wantStillWaiting(t, "the request after the refusal", s.f, req)
	now = now.Add(browserSignInFor)
	rec, _ = pollBrowser(t, s.f, req, "")
	wantBrowserExpired(t, "the request once it lapsed", rec)
}

func TestTheConfirmNeedsSameOrigin(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	cookie := s.atConfirm(t, req, anna.ID)
	for _, edit := range []func(*http.Request){
		header("Sec-Fetch-Site", "cross-site"),
		header("X-HyperDrop-Client", ""),
		header("Origin", "https://evil.example"),
	} {
		wantRefusal(t, "a foreign yes", s.confirm(t, cookie, `{"approve":true}`, edit), http.StatusForbidden, "web-session-refused")
		wantRefusal(t, "a foreign read", s.deviceInfo(t, cookie, edit), http.StatusForbidden, "web-session-refused")
	}
	wantStillWaiting(t, "the request after foreign yeses", s.f, req)
	s.yes(t, cookie, `{"approve":true}`)
}

func TestTheConfirmRoutesAnswerTeamsOffOnASimpleServer(t *testing.T) {
	f := newWebFixture(t, true)
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/api/web/login/device", ""},
		{"POST", "/api/web/login/device-confirm", `{"approve":true}`},
	} {
		wantRefusal(t, c.method+" "+c.path, f.req(t, c.method, c.path, "", c.body), http.StatusNotFound, "teams-off")
	}
}

func TestTheConfirmReadsItsBodyStrictly(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	cookie := s.atConfirm(t, req, anna.ID)
	for _, body := range []string{`{}`, `{"approve":true,"returnTo":"https://evil.example"}`} {
		if rec := s.confirm(t, cookie, body); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d %s, want 400", body, rec.Code, rec.Body)
		}
	}
	returnTo := s.yes(t, cookie, `{"approve":true}`)
	if !strings.HasPrefix(returnTo, "http://127.0.0.1:49152/hyperdrop/signed-in?") {
		t.Fatalf("returnTo = %q", returnTo)
	}
	wantRefusal(t, "a confirm without the sign-in cookie", s.confirm(t, "", `{"approve":true}`), http.StatusGone, "login-expired")
	wantRefusal(t, "a read without the sign-in cookie", s.deviceInfo(t, ""), http.StatusGone, "login-expired")
}

func TestYesAnswersTheLoopbackReturn(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	returnTo := s.yes(t, s.atConfirm(t, req, anna.ID), `{"approve":true}`)
	want := regexp.MustCompile(`^http://127\.0\.0\.1:49152/hyperdrop/signed-in\?id=` + regexp.QuoteMeta(req.ID) + `&proof=[0-9a-f]{64}$`)
	if !want.MatchString(returnTo) {
		t.Fatalf("returnTo = %q", returnTo)
	}
	collect(t, s.f, req, proofIn(t, returnTo, req.ID), "alice")
}

func TestYesAnswersTheAppReturn(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, appReturn, fromAPhone)
	returnTo := s.yes(t, s.atConfirm(t, req, anna.ID), `{"approve":true}`)
	want := regexp.MustCompile(`^hyperdrop://signed-in\?id=` + regexp.QuoteMeta(req.ID) + `&proof=[0-9a-f]{64}$`)
	if !want.MatchString(returnTo) {
		t.Fatalf("returnTo = %q", returnTo)
	}
	collect(t, s.f, req, proofIn(t, returnTo, req.ID), "alice")
}

// Someone starts a request and sends its address to alice, who signs in
// and says yes. The yes goes to alice's own device, and the starter, polling
// with everything the request gave it, never gets a token.
func TestAPhishedYesGivesTheStarterNothing(t *testing.T) {
	s := boundSlackFlow(t)
	const starter = "203.0.113.66:5000"
	req := newBrowserSignIn(t, s, loopbackReturn, from(starter))
	s.yes(t, s.atConfirm(t, req, anna.ID), `{"approve":true}`)
	for _, proof := range []string{"", req.ID, req.PollSecret, req.URL} {
		rec, out := pollBrowser(t, s.f, req, proof, from(starter))
		if rec.Code == http.StatusOK || out.Token != "" {
			t.Fatalf("the starter's poll with proof %q = %d %s", proof, rec.Code, rec.Body)
		}
	}
	if n := providerTokens(t, s.f, "alice"); n != 0 {
		t.Fatalf("alice holds %d app tokens", n)
	}
}

func TestACodeRequestNeedsTheTypedCode(t *testing.T) {
	s := boundSlackFlow(t)
	codeSignInOn(t, s)
	req := newBrowserSignIn(t, s, codeReturn)
	cookie := s.atConfirm(t, req, anna.ID)
	wantRefusal(t, "yes without the code", s.confirm(t, cookie, `{"approve":true}`), http.StatusBadRequest, "invalid")
	for _, wrong := range []string{"AAAA-AAAA", "BBBB-BBBB"} {
		wantRefusal(t, "yes with "+wrong, s.confirm(t, cookie, `{"approve":true,"code":"`+wrong+`"}`), http.StatusBadRequest, "invalid")
	}
	typed := strings.ToLower((*req.Code)[:4] + "-" + (*req.Code)[4:])
	if returnTo := s.yes(t, cookie, `{"approve":true,"code":"`+typed+`"}`); returnTo != "" {
		t.Fatalf("a code request's yes sends the browser to %q", returnTo)
	}
	collect(t, s.f, req, "", "alice")

	burned := newBrowserSignIn(t, s, codeReturn)
	cookie = s.atConfirm(t, burned, anna.ID)
	for i := 1; i < browserSignInCodeTries; i++ {
		wantRefusal(t, "a wrong code", s.confirm(t, cookie, `{"approve":true,"code":"AAAA-AAAA"}`), http.StatusBadRequest, "invalid")
	}
	wantBrowserExpired(t, "the third wrong code", s.confirm(t, cookie, `{"approve":true,"code":"AAAA-AAAA"}`))
	rec, _ := pollBrowser(t, s.f, burned, "")
	wantBrowserExpired(t, "the burned request", rec)
	wantRefusal(t, "the right code after the burn", s.confirm(t, cookie, `{"approve":true,"code":"`+*burned.Code+`"}`),
		http.StatusGone, "login-expired")
}

func TestACodeRequestNeverSignsInAnAdmin(t *testing.T) {
	s := newSlackFlow(t, false)
	codeSignInOn(t, s)
	secret, _ := adminBound(t, s)
	req := newBrowserSignIn(t, s, codeReturn)
	rec, cookie := s.deviceSignIn(t, req, boss.ID)
	landsOn(t, rec, "/app/sign-in?step=code")
	if rec := s.post(t, "/api/web/login/code", cookie, `{"totp":"`+nextCode(t, secret)+`"}`, onTheAppsDevice); rec.Code != http.StatusOK {
		t.Fatalf("the code step = %d %s", rec.Code, rec.Body)
	}
	rec = s.confirm(t, cookie, `{"approve":true,"code":"`+*req.Code+`"}`)
	wantNoAccessReason(t, "an admin's yes to a typed code", rec, "admin-needs-password")
	if !strings.Contains(rec.Body.String(), "Admins sign in a device without a browser with their username and password.") {
		t.Fatalf("the refusal says %s", rec.Body)
	}
	wantStillWaiting(t, "the request after the refusal", s.f, req)
	if n := providerTokens(t, s.f, metadb.DefaultAdminName); n != 0 {
		t.Fatalf("the admin holds %d app tokens", n)
	}
}

func TestTheConfirmNamesAnotherAddress(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	cookie := s.atConfirm(t, req, anna.ID)
	var out deviceInfoWire
	unmarshal(t, s.deviceInfo(t, cookie, from("203.0.113.50:4000")), &out)
	if out.OtherAddress == nil || *out.OtherAddress != "198.51.100.30" {
		t.Fatalf("otherAddress from another address = %v", out.OtherAddress)
	}
	out = deviceInfoWire{}
	unmarshal(t, s.deviceInfo(t, cookie), &out)
	if out.OtherAddress != nil {
		t.Fatalf("otherAddress from the app's own address = %q", *out.OtherAddress)
	}
}

// checkedAgo records anna's last membership answer, a member's, ago before
// now.
func checkedAgo(t *testing.T, s slackFlow, ago time.Duration) {
	t.Helper()
	if err := s.f.db.RecordCheck(s.id, anna.ID, "member", false, time.Now().Add(-ago)); err != nil {
		t.Fatal(err)
	}
}

func TestYesRechecksAStaleMembership(t *testing.T) {
	s := boundSlackFlow(t)
	left := anna
	left.Deleted = true

	// Checked 61 s ago, and the person has left since: no approval.
	req := newBrowserSignIn(t, s, loopbackReturn)
	cookie := s.atConfirm(t, req, anna.ID)
	checkedAgo(t, s, 61*time.Second)
	s.fake.AddUser(left)
	asked := len(s.fake.InfoAsked())
	wantNoAccessReason(t, "yes for a person who left", s.confirm(t, cookie, `{"approve":true}`), "not-a-member")
	if len(s.fake.InfoAsked()) != asked+1 {
		t.Fatalf("the directory was asked %d times, want once", len(s.fake.InfoAsked())-asked)
	}
	wantStillWaiting(t, "the request after the refusal", s.f, req)
	s.fake.AddUser(anna)

	// Checked 61 s ago, and the directory does not answer: try again.
	req = newBrowserSignIn(t, s, loopbackReturn)
	cookie = s.atConfirm(t, req, anna.ID)
	checkedAgo(t, s, 61*time.Second)
	s.fake.Down(true)
	rec := s.confirm(t, cookie, `{"approve":true}`)
	wantRefusal(t, "yes with the directory down", rec, http.StatusServiceUnavailable, "provider-unavailable")
	if !strings.Contains(rec.Body.String(), "Couldn't reach "+providerLabel+" to check your membership. Try again.") {
		t.Fatalf("the refusal says %s", rec.Body)
	}
	wantStillWaiting(t, "the request with the directory down", s.f, req)
	s.fake.Down(false)
	returnTo := s.yes(t, cookie, `{"approve":true}`)
	collect(t, s.f, req, proofIn(t, returnTo, req.ID), "alice")

	// Checked 59 s ago: the directory is not asked, down or not.
	req = newBrowserSignIn(t, s, loopbackReturn)
	cookie = s.atConfirm(t, req, anna.ID)
	checkedAgo(t, s, 59*time.Second)
	s.fake.Down(true)
	asked = len(s.fake.InfoAsked())
	s.yes(t, cookie, `{"approve":true}`)
	if len(s.fake.InfoAsked()) != asked {
		t.Fatal("the directory was asked about a fresh membership")
	}
}

// The second factor fails closed: a token is minted for an account with a
// confirmed factor only when the browser flow passed it.
func TestAFactorEnrolledAfterYesMintsNothing(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	returnTo := s.yes(t, s.atConfirm(t, req, anna.ID), `{"approve":true}`)
	// alice holds no password once bound, so the factor is enrolled in the
	// store.
	secret, err := s.f.db.StartTOTP("alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.f.db.ConfirmTOTP("alice", codeAt(t, secret, 0), time.Now()); err != nil {
		t.Fatal(err)
	}
	rec, out := pollBrowser(t, s.f, req, proofIn(t, returnTo, req.ID))
	wantRefusal(t, "the poll after a factor was enrolled", rec, http.StatusUnauthorized, "totp-required")
	if out.Token != "" || providerTokens(t, s.f, "alice") != 0 {
		t.Fatal("a token was minted")
	}
	rec, _ = pollBrowser(t, s.f, req, proofIn(t, returnTo, req.ID))
	wantBrowserExpired(t, "the request after the refusal", rec)
}

func TestADirectApprovalOfAnAccountWithAFactorMintsNothing(t *testing.T) {
	s := newSlackFlow(t, false)
	adminBound(t, s)
	req := newBrowserSignIn(t, s, loopbackReturn)
	proof := proofIn(t, approveAs(t, s, req, metadb.DefaultAdminName, boss.ID), req.ID)
	rec, out := pollBrowser(t, s.f, req, proof)
	wantRefusal(t, "the poll of an approval the factor was not passed for", rec, http.StatusUnauthorized, "totp-required")
	if out.Token != "" || providerTokens(t, s.f, metadb.DefaultAdminName) != 0 {
		t.Fatal("a token was minted")
	}
}

// Turning sign-in by typed code off ends the code requests in flight, at
// the confirm and at the poll.
func TestTurningTypedCodeOffEndsCodeRequests(t *testing.T) {
	s := boundSlackFlow(t)
	codeSignInOn(t, s)
	req := newBrowserSignIn(t, s, codeReturn)
	cookie := s.atConfirm(t, req, anna.ID)
	approved := newBrowserSignIn(t, s, codeReturn)
	b := &s.f.hd.browserSignIns
	if _, ok, err := b.approve(approved.ID, s.id, "alice", anna.ID, *approved.Code, b.now()); !ok || err != nil {
		t.Fatalf("approve: %v %v", ok, err)
	}
	loopback := newBrowserSignIn(t, s, loopbackReturn)
	if err := s.f.db.SetCodeSignIn(false); err != nil {
		t.Fatal(err)
	}
	wantBrowserExpired(t, "the confirm page", s.deviceInfo(t, cookie))
	wantBrowserExpired(t, "yes", s.confirm(t, cookie, `{"approve":true,"code":"`+*req.Code+`"}`))
	rec, _ := pollBrowser(t, s.f, req, "")
	wantBrowserExpired(t, "the waiting request's poll", rec)
	rec, _ = pollBrowser(t, s.f, approved, "")
	wantBrowserExpired(t, "the approved request's poll", rec)
	if n := providerTokens(t, s.f, "alice"); n != 0 {
		t.Fatalf("alice holds %d app tokens", n)
	}
	wantStillWaiting(t, "a loopback request", s.f, loopback)
}

// A device signed in by a typed code is announced to the account's other
// devices: the approval was given in one place for a device elsewhere. A
// loopback or app return, which comes back to the device the browser said
// yes on, announces nothing.
func TestATypedCodeSignInIsAnnounced(t *testing.T) {
	f := newWebFixtureWith(t, webAppHost, nil, testRelay)
	fake, id := setUpSlack(t, f, false)
	s := slackFlow{f: f, fake: fake, id: id}
	bindTo(t, f, id, "alice", anna.ID)
	r := &pushRig{t: t, hd: f.hd, relay: &fakeRelay{}, tok: f.aliceDevice}
	r.adopt(f.hd.push)
	r.phone, _ = phoneKey(t)
	r.register(r.tok, "entry-1")
	codeSignInOn(t, s)

	for _, c := range []struct {
		ret  string
		edit []func(*http.Request)
	}{{loopbackReturn, nil}, {appReturn, []func(*http.Request){fromAPhone}}} {
		req := newBrowserSignIn(t, s, c.ret, c.edit...)
		returnTo := s.yes(t, s.atConfirm(t, req, anna.ID), `{"approve":true}`)
		collect(t, f, req, proofIn(t, returnTo, req.ID), "alice")
		f.hd.push.settle()
		if sent := r.relay.take(); len(sent) != 0 {
			t.Fatalf("a %s sign-in sent %d announcements, want none", c.ret, len(sent))
		}
	}

	req := newBrowserSignIn(t, s, codeReturn)
	s.yes(t, s.atConfirm(t, req, anna.ID), `{"approve":true,"code":"`+*req.Code+`"}`)
	tok := collect(t, f, req, "", "alice")
	f.hd.push.settle()
	sent := r.relay.take()
	if len(sent) != 1 {
		t.Fatalf("sent %d, want 1", len(sent))
	}
	u, err := f.db.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	app := tokenNamed(u, metadb.TokenHash(tok))
	m := r.open(sent[0])
	if m.Kind != pushKindDeviceSignedIn || m.Title != signinannounce.Title || m.TokenID != app.ID || m.Label != "Work Mac" ||
		m.Platform != "macos" || m.ApprovedBy != typedCodeApprover ||
		m.Body != `"Work Mac" (macOS) signed in to alice, approved by a browser with a typed code. If this wasn't you, sign it out.` {
		t.Fatalf("message %+v", m)
	}
}

// The device lane counts on the account's sign-in meter as the web company
// lane does: an account past it is refused at the callback, and each yes
// spends one.
func TestTheDeviceLaneCountsOnTheSignInMeter(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	cookie := s.atConfirm(t, req, anna.ID)
	s.yes(t, cookie, `{"approve":true}`)
	if e := s.f.hd.signInMeter.accounts["alice"]; e == nil || e.spent != 1 {
		t.Fatalf("the meter after a yes = %+v, want one spent", e)
	}
	for i := 1; i < signInMeterMax; i++ {
		s.f.hd.signInMeter.spend("alice")
	}
	req = newBrowserSignIn(t, s, loopbackReturn)
	rec, _ := s.deviceSignIn(t, req, anna.ID)
	landsOn(t, rec, "/app/sign-in?login=locked-out")
}
