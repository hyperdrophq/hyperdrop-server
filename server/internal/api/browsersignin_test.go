package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login/slacktest"
	"hyperdrop/server/internal/metadb"
)

// Signing an app in with a company login: the app asks for a request, the
// browser goes through the login and the confirm page approves it, and the
// app, proving it is on the device the browser was sent back to, collects a
// device token by polling.

// browserAppAddr is where the fixture's app asks from.
const browserAppAddr = "198.51.100.30:5000"

// The returns the tests ask for.
const (
	loopbackReturn = `{"kind":"loopback","port":49152}`
	appReturn      = `{"kind":"app"}`
	codeReturn     = `{"kind":"code"}`
)

type browserSignInWire struct {
	ID         string    `json:"id"`
	PollSecret string    `json:"pollSecret"`
	URL        string    `json:"url"`
	ExpiresAt  time.Time `json:"expiresAt"`
	Code       *string   `json:"code"`
}

type browserPollWire struct {
	State string `json:"state"`
	Token string `json:"token"`
	User  struct {
		Username string `json:"username"`
	} `json:"user"`
}

// appReq is a POST as an installed app's CLI sends it: the client header
// naming its system, no browser headers, from browserAppAddr. edit changes
// it before it is served.
func appReq(t *testing.T, f webFixture, path, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Host = f.host()
	r.RemoteAddr = browserAppAddr
	r.Header.Set("X-HyperDrop-Client", "2.0.0 macos")
	r.Header.Set("Content-Type", "application/json")
	for _, e := range edit {
		e(r)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, r)
	return rec
}

// createBody is a create naming the login provider and the return ret.
func createBody(provider, ret string) string {
	return `{"provider":` + strconv.Quote(provider) + `,"label":"Work Mac","return":` + ret + `}`
}

// newBrowserSignIn is the app asking for a request through the login s
// sets up, with the return ret.
func newBrowserSignIn(t *testing.T, s slackFlow, ret string, edit ...func(*http.Request)) browserSignInWire {
	t.Helper()
	rec := appReq(t, s.f, "/api/auth/browser-sign-in", createBody(s.id, ret), edit...)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var out browserSignInWire
	unmarshal(t, rec, &out)
	return out
}

// pollBrowser is the app's poll with proof ("" for none).
func pollBrowser(t *testing.T, f webFixture, s browserSignInWire, proof string, edit ...func(*http.Request)) (*httptest.ResponseRecorder, browserPollWire) {
	t.Helper()
	body := `{"id":"` + s.ID + `","pollSecret":"` + s.PollSecret + `"`
	if proof != "" {
		body += `,"proof":"` + proof + `"`
	}
	rec := appReq(t, f, "/api/auth/browser-sign-in/poll", body+`}`, edit...)
	var out browserPollWire
	if rec.Code == http.StatusOK || rec.Code == http.StatusAccepted {
		unmarshal(t, rec, &out)
	}
	return rec, out
}

// approveAs approves request s for account user, the person subject at
// the login s.id, as the confirm page does, and answers the address the
// browser is sent to.
func approveAs(t *testing.T, sf slackFlow, s browserSignInWire, user, subject string) string {
	t.Helper()
	b := &sf.f.hd.browserSignIns
	returnTo, ok, err := b.approve(s.ID, sf.id, user, subject, "", b.now())
	if !ok || err != nil {
		t.Fatalf("approve: %v %v", ok, err)
	}
	return returnTo
}

// proofIn is the proof the address returnTo carries for request id.
func proofIn(t *testing.T, returnTo, id string) string {
	t.Helper()
	u, err := url.Parse(returnTo)
	if err != nil {
		t.Fatal(err)
	}
	if got := u.Query().Get("id"); got != id {
		t.Fatalf("returnTo %q names id %q, want %q", returnTo, got, id)
	}
	return u.Query().Get("proof")
}

// wantBrowserExpired asserts rec is the one answer for a request that is
// gone.
func wantBrowserExpired(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusGone || errCode(t, rec.Body.String()) != "browser-sign-in-expired" {
		t.Fatalf("%s: %d %s, want 410 browser-sign-in-expired", what, rec.Code, rec.Body)
	}
}

// wantStillWaiting asserts a poll without the proof finds s waiting.
func wantStillWaiting(t *testing.T, what string, f webFixture, s browserSignInWire) {
	t.Helper()
	if rec, out := pollBrowser(t, f, s, ""); rec.Code != http.StatusAccepted || out.State != "waiting" {
		t.Fatalf("%s: %d %s, want 202 waiting", what, rec.Code, rec.Body)
	}
}

// providerTokens counts the device tokens a company login signed in for
// the account name.
func providerTokens(t *testing.T, f webFixture, name string) int {
	t.Helper()
	u, err := f.db.User(name)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, tok := range u.Tokens {
		if tok.SignInMethod == metadb.SignInMethodProvider {
			n++
		}
	}
	return n
}

// oweRedirect saves s's credentials as verified with another redirect
// address than the server's, so the login owes its provider the new one.
func oweRedirect(t *testing.T, s slackFlow) {
	t.Helper()
	if err := s.f.db.SetProviderCredentials(s.id, slacktest.ClientID, providerLabel, "",
		[]metadb.LoginTenant{{ID: slacktest.Team, Label: slacktest.TeamName}},
		metadb.ProviderSecrets{ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken},
		"https://old.example/login/"+s.id+"/callback", time.Now()); err != nil {
		t.Fatal(err)
	}
}

// boundSlackFlow is a company login with alice bound to anna.
func boundSlackFlow(t *testing.T) slackFlow {
	t.Helper()
	s := newSlackFlow(t, false)
	bindTo(t, s.f, s.id, "alice", anna.ID)
	return s
}

// signedInThroughTheBrowser runs a loopback request for alice to its token.
func signedInThroughTheBrowser(t *testing.T, s slackFlow) string {
	t.Helper()
	req := newBrowserSignIn(t, s, loopbackReturn)
	proof := proofIn(t, approveAs(t, s, req, "alice", anna.ID), req.ID)
	rec, out := pollBrowser(t, s.f, req, proof)
	if rec.Code != http.StatusOK || out.Token == "" {
		t.Fatalf("poll: %d %s", rec.Code, rec.Body)
	}
	return out.Token
}

// The three routes answer a request without a well-formed client header
// 400 client-required, before anything else is judged.
func TestBrowserSignInNeedsTheAppHeader(t *testing.T) {
	s := boundSlackFlow(t)
	for name, value := range map[string]string{"no header": "", "an off-shape header": "HyperDrop"} {
		for _, path := range []string{"/api/auth/browser-sign-in", "/api/auth/browser-sign-in/poll", "/api/auth/browser-sign-in/cancel"} {
			rec := appReq(t, s.f, path, createBody(s.id, loopbackReturn), header("X-HyperDrop-Client", value))
			wantRefusal(t, name+" on "+path, rec, http.StatusBadRequest, "client-required")
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s on %s: Cache-Control %q", name, path, rec.Header().Get("Cache-Control"))
			}
		}
	}
}

func TestBrowserSignInRefusesABrowser(t *testing.T) {
	s := boundSlackFlow(t)
	for name, edit := range map[string]func(*http.Request){
		"an Origin":        header("Origin", "https://evil.example"),
		"a Sec-Fetch-Site": header("Sec-Fetch-Site", "none"),
		"the web client":   header("X-HyperDrop-Client", "2.0.0 web"),
	} {
		for _, path := range []string{"/api/auth/browser-sign-in", "/api/auth/browser-sign-in/poll", "/api/auth/browser-sign-in/cancel"} {
			rec := appReq(t, s.f, path, createBody(s.id, loopbackReturn), edit)
			wantRefusal(t, name+" on "+path, rec, http.StatusForbidden, "client-required")
			if !strings.Contains(rec.Body.String(), "never a web page") {
				t.Fatalf("%s on %s: %s", name, path, rec.Body)
			}
		}
	}
}

func TestBrowserSignInRefusesAClientOutsideTheWindow(t *testing.T) {
	s := boundSlackFlow(t)
	rec := appReq(t, s.f, "/api/auth/browser-sign-in", createBody(s.id, loopbackReturn), header("X-HyperDrop-Client", "1.0.0 macos"))
	wantRefusal(t, "an old client", rec, http.StatusConflict, "client-outdated")
}

// With Teams off the routes answer as on a server that has none of this,
// so an app shows its normal sign-in.
func TestBrowserSignInNeedsTeams(t *testing.T) {
	f := newWebFixture(t, true)
	for _, path := range []string{"/api/auth/browser-sign-in", "/api/auth/browser-sign-in/poll", "/api/auth/browser-sign-in/cancel"} {
		wantRefusal(t, path, appReq(t, f, path, createBody("x", loopbackReturn)), http.StatusNotFound, "teams-off")
	}
}

func TestBrowserSignInNeedsAReadyProvider(t *testing.T) {
	s := boundSlackFlow(t)
	wantNotReady := func(what, provider string) {
		t.Helper()
		rec := appReq(t, s.f, "/api/auth/browser-sign-in", createBody(provider, loopbackReturn))
		wantRefusal(t, what, rec, http.StatusConflict, "provider-not-ready")
	}
	wantNotReady("an unknown login", "nosuchlogin")
	wantNotReady("no login named", "")
	if _, err := s.f.db.SetProviderEnabled(s.id, false); err != nil {
		t.Fatal(err)
	}
	wantNotReady("a disabled login", s.id)
	if _, err := s.f.db.SetProviderEnabled(s.id, true); err != nil {
		t.Fatal(err)
	}
	newBrowserSignIn(t, s, loopbackReturn)
	// Credentials verified with another redirect address than the server's
	// owe the provider the new one.
	oweRedirect(t, s)
	wantNotReady("a login owing its redirect address", s.id)
}

func TestBrowserSignInAnswersTheStartURL(t *testing.T) {
	s := boundSlackFlow(t)
	now := time.Now().Truncate(time.Second)
	s.f.hd.browserSignIns.clock = func() time.Time { return now }
	if err := s.f.db.SetCodeSignIn(true); err != nil {
		t.Fatal(err)
	}
	for ret, platform := range map[string]string{loopbackReturn: "macos", appReturn: "ios", codeReturn: "linux"} {
		req := newBrowserSignIn(t, s, ret, header("X-HyperDrop-Client", "2.0.0 "+platform))
		if want := "https://" + webAppHost + "/login/" + s.id + "/start?device=" + url.QueryEscape(req.ID); req.URL != want {
			t.Fatalf("%s: url %q, want %q", ret, req.URL, want)
		}
		if !req.ExpiresAt.Equal(now.Add(10 * time.Minute)) {
			t.Fatalf("%s: expiresAt %v, want %v", ret, req.ExpiresAt, now.Add(10*time.Minute))
		}
		if len(req.PollSecret) != 64 || req.ID == "" {
			t.Fatalf("%s: id %q, poll secret %q", ret, req.ID, req.PollSecret)
		}
		switch {
		case ret == codeReturn && (req.Code == nil || !regexp.MustCompile(`^[A-HJKMNP-Z2-9]{8}$`).MatchString(*req.Code)):
			t.Fatalf("%s: code %v", ret, req.Code)
		case ret != codeReturn && req.Code != nil:
			t.Fatalf("%s: a code %q", ret, *req.Code)
		}
	}
}

func TestReturnKindIsRequiredAndChecked(t *testing.T) {
	s := boundSlackFlow(t)
	if err := s.f.db.SetCodeSignIn(true); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ body, platform string }{
		"no return":                 {`{"provider":"` + s.id + `","label":"Mac"}`, "macos"},
		"a null return":             {createBody(s.id, `null`), "macos"},
		"no kind":                   {createBody(s.id, `{}`), "macos"},
		"an unknown kind":           {createBody(s.id, `{"kind":"redirect"}`), "macos"},
		"a loopback without a port": {createBody(s.id, `{"kind":"loopback"}`), "macos"},
		"a loopback on port 80":     {createBody(s.id, `{"kind":"loopback","port":80}`), "macos"},
		"a loopback past 65535":     {createBody(s.id, `{"kind":"loopback","port":65536}`), "macos"},
		"an app return from a Mac":  {createBody(s.id, appReturn), "macos"},
		"a port on an app return":   {createBody(s.id, `{"kind":"app","port":5000}`), "ios"},
		"a port on a code return":   {createBody(s.id, `{"kind":"code","port":5000}`), "linux"},
	} {
		rec := appReq(t, s.f, "/api/auth/browser-sign-in", c.body, header("X-HyperDrop-Client", "2.0.0 "+c.platform))
		wantRefusal(t, name, rec, http.StatusBadRequest, "bad-request")
	}
	// The body decodes strictly: a field this server does not speak, a
	// redirect address among them, is refused.
	for name, body := range map[string]string{
		"a field the server does not speak": `{"provider":"` + s.id + `","label":"Mac","return":` + loopbackReturn + `,"redirect":"https://evil.example"}`,
		"a return field it does not speak":  createBody(s.id, `{"kind":"loopback","port":49152,"host":"evil.example"}`),
	} {
		if rec := appReq(t, s.f, "/api/auth/browser-sign-in", body); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s, want 400", name, rec.Code, rec.Body)
		}
	}
	for _, port := range []int{1024, 65535} {
		newBrowserSignIn(t, s, `{"kind":"loopback","port":`+strconv.Itoa(port)+`}`)
	}
	newBrowserSignIn(t, s, appReturn, header("X-HyperDrop-Client", "2.0.0 android"), from("198.51.100.31:5000"))
}

// The approval sends the browser to one of the two fixed addresses, never
// to anything the app sent.
func TestTheBrowserReturnsToAFixedAddress(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, `{"kind":"loopback","port":50123}`)
	returnTo := approveAs(t, s, req, "alice", anna.ID)
	proof := proofIn(t, returnTo, req.ID)
	if want := "http://127.0.0.1:50123/hyperdrop/signed-in?id=" + url.QueryEscape(req.ID) + "&proof=" + proof; returnTo != want {
		t.Fatalf("loopback returnTo %q, want %q", returnTo, want)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(proof) {
		t.Fatalf("proof %q is not 32 bytes of hex", proof)
	}
	phone := newBrowserSignIn(t, s, appReturn, header("X-HyperDrop-Client", "2.0.0 ios"))
	returnTo = approveAs(t, s, phone, "alice", anna.ID)
	if want := "hyperdrop://signed-in?id=" + url.QueryEscape(phone.ID) + "&proof=" + proofIn(t, returnTo, phone.ID); returnTo != want {
		t.Fatalf("app returnTo %q, want %q", returnTo, want)
	}
}

func TestCodeKindNeedsTheSwitch(t *testing.T) {
	s := boundSlackFlow(t)
	rec := appReq(t, s.f, "/api/auth/browser-sign-in", createBody(s.id, codeReturn))
	wantRefusal(t, "a code return with the switch off", rec, http.StatusForbidden, "code-sign-in-off")
	if !strings.Contains(rec.Body.String(), "Ask your admin to turn it on in Teams") {
		t.Fatalf("the refusal: %s", rec.Body)
	}
	settings := func() map[string]any {
		t.Helper()
		rec := doReq(t, s.f.h, "GET", "/api/server/settings", testToken, "")
		var out map[string]any
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("settings: %d %s", rec.Code, rec.Body)
		}
		return out
	}
	if got := settings()["codeSignIn"]; got != false {
		t.Fatalf("codeSignIn = %v, want false on a Teams server with the switch off", got)
	}
	if rec := doReq(t, s.f.h, "PATCH", "/api/server/settings", testToken, `{"codeSignIn":true}`); rec.Code != http.StatusOK {
		t.Fatalf("turning it on: %d %s", rec.Code, rec.Body)
	}
	if got := settings()["codeSignIn"]; got != true {
		t.Fatalf("codeSignIn = %v after turning it on", got)
	}
	newBrowserSignIn(t, s, codeReturn)
	// The switch moves only with the administrator's step-up.
	if rec := doReqBare(t, s.f.h, "PATCH", "/api/server/settings", testToken, `{"codeSignIn":false}`); rec.Code != http.StatusForbidden {
		t.Fatalf("without the step-up: %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, s.f.h, "PATCH", "/api/server/settings", testToken, `{"codeSignIn":false}`); rec.Code != http.StatusOK {
		t.Fatalf("turning it off: %d %s", rec.Code, rec.Body)
	}
	wantRefusal(t, "after turning it off", appReq(t, s.f, "/api/auth/browser-sign-in", createBody(s.id, codeReturn)),
		http.StatusForbidden, "code-sign-in-off")
}

// A simple server's settings carry no typed-code switch, and refuse one.
func TestCodeSignInIsATeamsSetting(t *testing.T) {
	f := newWebFixture(t, true)
	rec := doReq(t, f.h, "GET", "/api/server/settings", testToken, "")
	if strings.Contains(rec.Body.String(), "codeSignIn") {
		t.Fatalf("a simple server's settings: %s", rec.Body)
	}
	wantCode(t, "turning it on with Teams off", doReq(t, f.h, "PATCH", "/api/server/settings", testToken, `{"codeSignIn":true}`),
		http.StatusConflict, "teams-off")
}

func TestAPollWithoutTheProofMintsNothing(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	proof := proofIn(t, approveAs(t, s, req, "alice", anna.ID), req.ID)
	wantStillWaiting(t, "approved, polled without the proof", s.f, req)
	if rec, out := pollBrowser(t, s.f, req, proof); rec.Code != http.StatusOK || out.Token == "" {
		t.Fatalf("with the right proof: %d %s", rec.Code, rec.Body)
	}

	burned := newBrowserSignIn(t, s, loopbackReturn)
	right := proofIn(t, approveAs(t, s, burned, "alice", anna.ID), burned.ID)
	rec, _ := pollBrowser(t, s.f, burned, strings.Repeat("0", 64))
	wantBrowserExpired(t, "a wrong proof", rec)
	rec, _ = pollBrowser(t, s.f, burned, right)
	wantBrowserExpired(t, "the right proof after a wrong one", rec)

	early := newBrowserSignIn(t, s, loopbackReturn)
	rec, _ = pollBrowser(t, s.f, early, strings.Repeat("1", 64))
	wantBrowserExpired(t, "a proof before any approval", rec)
	if _, ok, _ := s.f.hd.browserSignIns.approve(early.ID, s.id, "alice", anna.ID, "", time.Now()); ok {
		t.Fatal("a request burned by a proof before its approval was approved")
	}
	if n := providerTokens(t, s.f, "alice"); n != 1 {
		t.Fatalf("alice holds %d tokens a company login signed in, want 1", n)
	}
}

func TestACodeRequestNeedsNoProof(t *testing.T) {
	s := boundSlackFlow(t)
	if err := s.f.db.SetCodeSignIn(true); err != nil {
		t.Fatal(err)
	}
	req := newBrowserSignIn(t, s, codeReturn, header("X-HyperDrop-Client", "2.0.0 linux"))
	b := &s.f.hd.browserSignIns
	wantStillWaiting(t, "before the approval", s.f, req)
	typed := strings.ToLower((*req.Code)[:4] + "-" + (*req.Code)[4:])
	returnTo, ok, err := b.approve(req.ID, s.id, "alice", anna.ID, typed, b.now())
	if !ok || err != nil || returnTo != "" {
		t.Fatalf("approve with the code typed in lower case with a dash: %q %v %v", returnTo, ok, err)
	}
	rec, out := pollBrowser(t, s.f, req, "")
	if rec.Code != http.StatusOK || out.Token == "" || out.User.Username != "alice" {
		t.Fatalf("poll: %d %s", rec.Code, rec.Body)
	}
}

func TestTheThirdWrongCodeBurns(t *testing.T) {
	s := boundSlackFlow(t)
	if err := s.f.db.SetCodeSignIn(true); err != nil {
		t.Fatal(err)
	}
	req := newBrowserSignIn(t, s, codeReturn)
	b := &s.f.hd.browserSignIns
	wrong := "AAAAAAAA"
	if *req.Code == wrong {
		wrong = "BBBBBBBB"
	}
	for i := 1; i <= 2; i++ {
		if _, ok, err := b.approve(req.ID, s.id, "alice", anna.ID, wrong, b.now()); !ok || err != errWrongCode {
			t.Fatalf("wrong code %d: %v %v, want kept and errWrongCode", i, ok, err)
		}
		if _, ok := b.waiting(req.ID, s.id, b.now()); !ok {
			t.Fatalf("after wrong code %d the request is gone", i)
		}
	}
	if _, ok, err := b.approve(req.ID, s.id, "alice", anna.ID, wrong, b.now()); ok || err != errWrongCode {
		t.Fatalf("wrong code 3: %v %v, want burned and errWrongCode", ok, err)
	}
	if _, ok, _ := b.approve(req.ID, s.id, "alice", anna.ID, *req.Code, b.now()); ok {
		t.Fatal("the right code approved a burned request")
	}
	rec, _ := pollBrowser(t, s.f, req, "")
	wantBrowserExpired(t, "a burned request", rec)
}

// The book answers the confirm page a waiting request of its login only.
func TestWaitingAnswersARequestOfItsLogin(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	b := &s.f.hd.browserSignIns
	got, ok := b.waiting(req.ID, s.id, b.now())
	if !ok || got.label != "Work Mac" || got.platform != "macos" || got.kind != returnLoopback || got.port != 49152 ||
		got.addr != "198.51.100.30" || got.pollHash != "" {
		t.Fatalf("waiting: %+v %v", got, ok)
	}
	if _, ok := b.waiting(req.ID, "another", b.now()); ok {
		t.Fatal("another login's confirm page found the request")
	}
	if _, ok, _ := b.approve(req.ID, "another", "alice", anna.ID, "", b.now()); ok {
		t.Fatal("another login's confirm page approved the request")
	}
	approveAs(t, s, req, "alice", anna.ID)
	if _, ok := b.waiting(req.ID, s.id, b.now()); ok {
		t.Fatal("an approved request is still waiting")
	}
	if _, ok, _ := b.approve(req.ID, s.id, "alice", anna.ID, "", b.now()); ok {
		t.Fatal("a request was approved twice")
	}
}

func TestCancelFreesTheAddressCap(t *testing.T) {
	s := boundSlackFlow(t)
	var reqs []browserSignInWire
	for range 3 {
		reqs = append(reqs, newBrowserSignIn(t, s, loopbackReturn))
	}
	wantRefusal(t, "a fourth", appReq(t, s.f, "/api/auth/browser-sign-in", createBody(s.id, loopbackReturn)),
		http.StatusTooManyRequests, "locked-out")
	cancel := func(id, secret string) {
		t.Helper()
		rec := appReq(t, s.f, "/api/auth/browser-sign-in/cancel", `{"id":"`+id+`","pollSecret":"`+secret+`"}`)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("cancel: %d %s", rec.Code, rec.Body)
		}
	}
	cancel(reqs[0].ID, strings.Repeat("0", 64))
	wantStillWaiting(t, "after a cancel with a wrong poll secret", s.f, reqs[0])
	wantRefusal(t, "a fourth after the wrong cancel", appReq(t, s.f, "/api/auth/browser-sign-in", createBody(s.id, loopbackReturn)),
		http.StatusTooManyRequests, "locked-out")
	cancel(reqs[0].ID, reqs[0].PollSecret)
	rec, _ := pollBrowser(t, s.f, reqs[0], "")
	wantBrowserExpired(t, "a cancelled request", rec)
	newBrowserSignIn(t, s, loopbackReturn)
}

func TestBrowserSignInCapsAnAddress(t *testing.T) {
	s := boundSlackFlow(t)
	now := time.Now().Truncate(time.Second)
	s.f.hd.browserSignIns.clock = func() time.Time { return now }
	newBrowserSignIn(t, s, loopbackReturn)
	now = now.Add(time.Minute)
	newBrowserSignIn(t, s, loopbackReturn)
	newBrowserSignIn(t, s, loopbackReturn)
	rec := appReq(t, s.f, "/api/auth/browser-sign-in", createBody(s.id, loopbackReturn))
	wantRefusal(t, "a fourth", rec, http.StatusTooManyRequests, "locked-out")
	if got := rec.Header().Get("Retry-After"); got != strconv.Itoa(int((9 * time.Minute).Seconds())) {
		t.Fatalf("Retry-After %q, want when the oldest runs out (540)", got)
	}
	// Another address is not held back.
	newBrowserSignIn(t, s, loopbackReturn, from("203.0.113.40:5000"))
}

func TestBrowserPollWaitsThenMints(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	wantStillWaiting(t, "before the approval", s.f, req)
	proof := proofIn(t, approveAs(t, s, req, "alice", anna.ID), req.ID)
	rec, out := pollBrowser(t, s.f, req, proof)
	if rec.Code != http.StatusOK || out.Token == "" || out.User.Username != "alice" {
		t.Fatalf("poll: %d %s", rec.Code, rec.Body)
	}
	if !strings.HasPrefix(out.Token, "hd_u_") {
		t.Fatalf("token %q is not a device token", out.Token)
	}
	me := doReq(t, s.f.h, "GET", "/api/me", out.Token, "")
	var who struct{ Username string }
	if me.Code != http.StatusOK || json.Unmarshal(me.Body.Bytes(), &who) != nil || who.Username != "alice" {
		t.Fatalf("/api/me with the token: %d %s", me.Code, me.Body)
	}
	u, err := s.f.db.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	tok := tokenNamed(u, metadb.TokenHash(out.Token))
	if tok.SignInMethod != metadb.SignInMethodProvider || tok.Label != "Work Mac" || tok.ClientPlatform != "macos" {
		t.Fatalf("the token's row: method %q, label %q, platform %q", tok.SignInMethod, tok.Label, tok.ClientPlatform)
	}
	rec, _ = pollBrowser(t, s.f, req, proof)
	wantBrowserExpired(t, "a second poll", rec)
}

func TestAWrongPollSecretIsExpired(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	proof := proofIn(t, approveAs(t, s, req, "alice", anna.ID), req.ID)
	wrong := req
	wrong.PollSecret = strings.Repeat("0", 64)
	rec, _ := pollBrowser(t, s.f, wrong, proof)
	wantBrowserExpired(t, "a wrong poll secret", rec)
	unknown := req
	unknown.ID = "nosuchrequest"
	rec, _ = pollBrowser(t, s.f, unknown, proof)
	wantBrowserExpired(t, "an unknown id", rec)
	// A wrong poll secret leaves the request as it was.
	if rec, out := pollBrowser(t, s.f, req, proof); rec.Code != http.StatusOK || out.Token == "" {
		t.Fatalf("the right poll secret after a wrong one: %d %s", rec.Code, rec.Body)
	}
}

func TestADeniedRequestIsExpired(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	b := &s.f.hd.browserSignIns
	if !b.deny(req.ID, s.id, b.now()) {
		t.Fatal("deny found no request")
	}
	rec, _ := pollBrowser(t, s.f, req, "")
	wantBrowserExpired(t, "a denied request", rec)
	if b.deny(req.ID, s.id, b.now()) {
		t.Fatal("a denied request was denied again")
	}
	approved := newBrowserSignIn(t, s, loopbackReturn)
	proof := proofIn(t, approveAs(t, s, approved, "alice", anna.ID), approved.ID)
	if !b.deny(approved.ID, s.id, b.now()) {
		t.Fatal("deny found no approved request")
	}
	rec, _ = pollBrowser(t, s.f, approved, proof)
	wantBrowserExpired(t, "an approved request denied", rec)
}

func TestARequestLapsesAfterTenMinutes(t *testing.T) {
	s := boundSlackFlow(t)
	now := time.Now()
	s.f.hd.browserSignIns.clock = func() time.Time { return now }
	req := newBrowserSignIn(t, s, loopbackReturn)
	now = now.Add(10*time.Minute - time.Second)
	wantStillWaiting(t, "a second before ten minutes", s.f, req)
	now = now.Add(time.Second)
	rec, _ := pollBrowser(t, s.f, req, "")
	wantBrowserExpired(t, "after ten minutes", rec)
}

func TestAnApprovalLeavesTwoMinutesToCollect(t *testing.T) {
	s := boundSlackFlow(t)
	start := time.Now()
	now := start
	s.f.hd.browserSignIns.clock = func() time.Time { return now }
	late := newBrowserSignIn(t, s, loopbackReturn)
	later := newBrowserSignIn(t, s, loopbackReturn)
	now = start.Add(9*time.Minute + 30*time.Second)
	lateProof := proofIn(t, approveAs(t, s, late, "alice", anna.ID), late.ID)
	laterProof := proofIn(t, approveAs(t, s, later, "alice", anna.ID), later.ID)
	now = start.Add(11 * time.Minute)
	if rec, out := pollBrowser(t, s.f, late, lateProof); rec.Code != http.StatusOK || out.Token == "" {
		t.Fatalf("at 11:00: %d %s", rec.Code, rec.Body)
	}
	now = start.Add(11*time.Minute + 31*time.Second)
	rec, _ := pollBrowser(t, s.f, later, laterProof)
	wantBrowserExpired(t, "at 11:31", rec)
}

func TestPollAfterSignInOffMintsNothing(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	proof := proofIn(t, approveAs(t, s, req, "alice", anna.ID), req.ID)
	if err := s.f.db.SetSignInOff("alice", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	rec, out := pollBrowser(t, s.f, req, proof)
	if rec.Code < 400 || out.Token != "" {
		t.Fatalf("poll after sign-in off: %d %s, want a refusal", rec.Code, rec.Body)
	}
	if n := providerTokens(t, s.f, "alice"); n != 0 {
		t.Fatalf("alice holds %d tokens a company login signed in", n)
	}
}

func TestDisablingTheProviderVoidsAnApprovedRequest(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	proof := proofIn(t, approveAs(t, s, req, "alice", anna.ID), req.ID)
	if _, err := s.f.db.SetProviderEnabled(s.id, false); err != nil {
		t.Fatal(err)
	}
	rec, out := pollBrowser(t, s.f, req, proof)
	wantBrowserExpired(t, "the login turned off", rec)
	if out.Token != "" || providerTokens(t, s.f, "alice") != 0 {
		t.Fatal("a token was minted")
	}
}

// The poll asks the api's own readiness, which sees what the store cannot:
// a redirect address the provider is owed, and a server that can no longer
// take the browser back.
func TestThePollAsksTheLoginIsStillReady(t *testing.T) {
	s := boundSlackFlow(t)
	owed := newBrowserSignIn(t, s, loopbackReturn)
	proof := proofIn(t, approveAs(t, s, owed, "alice", anna.ID), owed.ID)
	oweRedirect(t, s)
	rec, _ := pollBrowser(t, s.f, owed, proof)
	wantBrowserExpired(t, "a login owing its redirect address", rec)
	if n := providerTokens(t, s.f, "alice"); n != 0 {
		t.Fatalf("alice holds %d tokens a company login signed in", n)
	}
	// The store alone would have minted.
	if _, _, err := s.f.db.MintProviderSignInAs(metadb.ProviderSignIn{Username: "alice", ProviderID: s.id, Subject: anna.ID, Label: "Work Mac", Platform: "macos"}, time.Now()); err != nil {
		t.Fatalf("the store refuses too (%v): the test does not reach the api's own readiness", err)
	}
	verified(t, s)

	webOff := newBrowserSignIn(t, s, loopbackReturn)
	proof = proofIn(t, approveAs(t, s, webOff, "alice", anna.ID), webOff.ID)
	if rec := doReq(t, s.f.h, "PATCH", "/api/server/settings", testToken, `{"webApp":false}`); rec.Code != http.StatusOK {
		t.Fatalf("turning the web client off: %d %s", rec.Code, rec.Body)
	}
	rec, _ = pollBrowser(t, s.f, webOff, proof)
	wantBrowserExpired(t, "a server with the web client off", rec)
	if n := providerTokens(t, s.f, "alice"); n != 1 {
		t.Fatalf("alice holds %d tokens a company login signed in, want only the store's own", n)
	}
}

// A poll that cannot read whether the login still signs people in keeps
// the approved request: the next poll collects it.
func TestAFailedReadinessReadKeepsTheApproval(t *testing.T) {
	s := boundSlackFlow(t)
	req := newBrowserSignIn(t, s, loopbackReturn)
	proof := proofIn(t, approveAs(t, s, req, "alice", anna.ID), req.ID)
	execRaw(t, s.f.dir, `ALTER TABLE login_providers RENAME TO login_providers_away`)
	rec, out := pollBrowser(t, s.f, req, proof)
	execRaw(t, s.f.dir, `ALTER TABLE login_providers_away RENAME TO login_providers`)
	if rec.Code != http.StatusInternalServerError || out.Token != "" {
		t.Fatalf("a poll whose readiness read fails = %d %s, want 500 and no token", rec.Code, rec.Body)
	}
	if rec, out := pollBrowser(t, s.f, req, proof); rec.Code != http.StatusOK || out.Token == "" {
		t.Fatalf("the poll after the failed read = %d %s, want the token", rec.Code, rec.Body)
	}
}

func TestAPollAtTheDeviceLimitIsTooManyDevices(t *testing.T) {
	s := boundSlackFlow(t)
	was := metadb.MaxTokensPerAccount
	metadb.MaxTokensPerAccount = 1
	t.Cleanup(func() { metadb.MaxTokensPerAccount = was })
	req := newBrowserSignIn(t, s, loopbackReturn)
	proof := proofIn(t, approveAs(t, s, req, "alice", anna.ID), req.ID)
	rec, _ := pollBrowser(t, s.f, req, proof)
	wantRefusal(t, "at the device limit", rec, http.StatusConflict, "too-many-devices")
	if code := meCode(t, s.f, s.f.aliceDevice); code != http.StatusOK {
		t.Fatalf("alice's own device after the refusal = %d, want it kept", code)
	}
	// The approval is kept: with room for one more device the same poll
	// answers the token, once.
	metadb.MaxTokensPerAccount = was
	if rec, out := pollBrowser(t, s.f, req, proof); rec.Code != http.StatusOK || out.Token == "" {
		t.Fatalf("the poll once there is room = %d %s, want the token", rec.Code, rec.Body)
	}
	if rec, _ := pollBrowser(t, s.f, req, proof); rec.Code != http.StatusGone {
		t.Fatalf("a second poll after the token = %d, want 410", rec.Code)
	}
}

func TestAnAdminSignsInThroughTheBrowserLane(t *testing.T) {
	s := boundSlackFlow(t)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: boss.ID, Username: metadb.DefaultAdminName}, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	req := newBrowserSignIn(t, s, loopbackReturn)
	// The seeded admin has a second factor, which the code step records as
	// passed before the yes.
	b := &s.f.hd.browserSignIns
	if !b.passSecondFactor(req.ID, s.id, metadb.DefaultAdminName, b.now()) {
		t.Fatal("no request to record the factor on")
	}
	proof := proofIn(t, approveAs(t, s, req, metadb.DefaultAdminName, boss.ID), req.ID)
	rec, out := pollBrowser(t, s.f, req, proof)
	if rec.Code != http.StatusOK || out.User.Username != metadb.DefaultAdminName {
		t.Fatalf("an admin's poll: %d %s", rec.Code, rec.Body)
	}
}

func TestRecheckSignsOutAnAppSignedInThroughTheBrowser(t *testing.T) {
	s := boundSlackFlow(t)
	tok := signedInThroughTheBrowser(t, s)
	if code := meCode(t, s.f, tok); code != http.StatusOK {
		t.Fatalf("the app's token before the recheck = %d", code)
	}
	gone := anna
	gone.Deleted = true
	s.fake.AddUser(gone)
	if checked, revoked := s.f.hd.recheckDue(context.Background(), time.Now()); checked != 1 || revoked != 1 {
		t.Fatalf("recheck = %d checked, %d revoked; want 1 and 1", checked, revoked)
	}
	if code := meCode(t, s.f, tok); code != http.StatusUnauthorized {
		t.Fatalf("the app's token after the recheck = %d, want 401", code)
	}
}

// A login of a kind this build's apps have never heard of signs in through
// the same lane: nothing here branches on the kind.
func TestAnAppSignsInThroughAKindItDoesNotKnow(t *testing.T) {
	s := boundSlackFlow(t)
	providerKindNames["future"] = "Example"
	t.Cleanup(func() { delete(providerKindNames, "future") })
	execRaw(t, s.f.dir, `UPDATE login_providers SET kind = 'future' WHERE id = ?`, s.id)
	got := healthLoginProviders(t, s.f)
	if len(got) != 1 || got[0]["kind"] != "future" || got[0]["label"] != providerLabel || got[0]["name"] != "Example" {
		t.Fatalf("health lists %v", got)
	}
	tok := signedInThroughTheBrowser(t, s)
	if code := meCode(t, s.f, tok); code != http.StatusOK {
		t.Fatalf("the token = %d", code)
	}
}

// The new codes say what an app shows.
func TestBrowserSignInRefusalsSayWhy(t *testing.T) {
	for _, c := range []struct {
		err          error
		status       int
		code, phrase string
	}{
		{errBrowserSignInExpired, http.StatusGone, "browser-sign-in-expired", "This sign-in ran out of time, or was cancelled in the browser. Start it again."},
		{errCodeSignInOff, http.StatusForbidden, "code-sign-in-off", "This server doesn't allow signing in by typed code."},
	} {
		r := refusalOf(c.err)
		if r.status != c.status || r.code != c.code || !strings.Contains(r.msg, c.phrase) {
			t.Errorf("%v = %d %q %q", c.err, r.status, r.code, r.msg)
		}
	}
}
