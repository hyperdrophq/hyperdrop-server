package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// The Sign-in and account security entries: each row drives one action
// through its route and names the entries it owes.

// entryWant is one expected entry, by the fields an entry of its group is
// judged on: Share and File are the share's name and the file's path the
// entry copied.
type entryWant struct {
	Kind, Actor, Action, Result, Target string
	Share, File                         string
	Detail                              auditlog.Detail
}

// auditRow is one action driven against rowFix and the entries it owes:
// Setup brings the fixture to the action (its entries are forgotten), Do
// performs it, and Want is every entry of Group ("" for the security
// group) the action writes, in order.
type auditRow struct {
	Name  string
	Group string
	Setup func(t *testing.T, x *rowFix)
	Do    func(t *testing.T, x *rowFix)
	Want  []entryWant
}

// rowFix is a split server with a company login against the fake Slack
// (slackFlow's, not creating accounts) and alice, its audit log on a clock
// the test moves, every entry the log is handed recorded (got). Each request
// a row sends through app or web comes from an address of its own unless it
// names one. vals carries a row's values from Setup to Do.
type rowFix struct {
	slackFlow
	clock *auditClock

	mu    sync.Mutex
	got   []auditlog.Entry
	addrs int
	vals  map[string]string
	// oidc is the fixture useOIDC moved the row onto, nil until then.
	oidc *loginTestFixture
	// wrap, when set, wraps the handler of the fixture useOIDC moves the
	// row onto, as the test wrapped the row's own.
	wrap func(http.Handler) http.Handler
}

// newRowFix builds rowFix with its audit log on when on.
func newRowFix(t *testing.T, on bool) *rowFix {
	t.Helper()
	s := newSlackFlow(t, false)
	s.f.hd.auditLog.Close()
	clock := &auditClock{t: time.Now()}
	s.f.hd.auditLog = auditlog.New(auditlog.Options{Dir: s.f.dir, Now: clock.now})
	t.Cleanup(s.f.hd.auditLog.Close)
	x := &rowFix{slackFlow: s, clock: clock, vals: map[string]string{}}
	s.f.hd.auditAppended = func(e auditlog.Entry) {
		x.mu.Lock()
		x.got = append(x.got, e)
		x.mu.Unlock()
	}
	if on {
		auditOn(t, s.f.hd)
	}
	x.next()
	return x
}

// next forgets the entries recorded so far.
func (x *rowFix) next() {
	x.mu.Lock()
	x.got = nil
	x.mu.Unlock()
	x.clock.add(time.Second)
}

func (x *rowFix) entries() []auditlog.Entry {
	x.mu.Lock()
	defer x.mu.Unlock()
	return append([]auditlog.Entry(nil), x.got...)
}

// addr is a fresh address.
func (x *rowFix) addr() string {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.addrs++
	return fmt.Sprintf("198.51.100.%d:4000", x.addrs%250+1)
}

// rowAgent is the client header every app request of a row carries.
const rowAgent = "2.0.0 macos"

// app is a request as an installed app's CLI sends it, carrying the bearer
// token when set, from addr (a fresh one when empty).
func (x *rowFix) app(t *testing.T, method, path, token, body, addr string) *httptest.ResponseRecorder {
	t.Helper()
	if addr == "" {
		addr = x.addr()
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = x.f.host()
	r.RemoteAddr = addr
	r.Header.Set("X-HyperDrop-Client", rowAgent)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	x.f.h.ServeHTTP(rec, r)
	return rec
}

// web is a request as the web app sends it (webFixture.req) from a fresh
// address, carrying the session cookie when set.
func (x *rowFix) web(t *testing.T, method, path, cookie, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	edit = append([]func(*http.Request){from(x.addr())}, edit...)
	return x.f.req(t, method, path, cookie, body, edit...)
}

// must fails unless rec answered code.
func must(t *testing.T, what string, rec *httptest.ResponseRecorder, code int) {
	t.Helper()
	if rec.Code != code {
		t.Fatalf("%s = %d, want %d: %.300s", what, rec.Code, code, rec.Body)
	}
}

// rowBrowser is the label a browser sign-in of the fixture's web requests
// gets.
const rowBrowser = webSignInLabelPrefix + "Chrome on Windows"

// rowAIApp is the label an AI app's connection of the rows gets.
const rowAIApp = agentLabelPrefix + "Claude (claude.ai)"

// agentRowApprove registers an AI app and posts its sign-in page's answer
// for resource ("" for the plain MCP address).
func agentRowApprove(t *testing.T, x *rowFix, resource, answer string) {
	t.Helper()
	rec := x.app(t, "POST", "/oauth/register", "", `{"client_name":"Claude","redirect_uris":["`+agentTestRedirect+`"]}`, "")
	must(t, "register", rec, 201)
	var client struct {
		ClientID string `json:"client_id"`
	}
	unmarshal(t, rec, &client)
	_, challenge := pkce()
	must(t, "approve", x.app(t, "POST", "/oauth/approve", "", `{"client_id":"`+client.ClientID+`","redirect_uri":"`+
		agentTestRedirect+`","code_challenge":"`+challenge+`","resource":"`+resource+`",`+answer+`}`, ""), 200)
}

// The passwords and codes the rows use.
const (
	rowNewPassword = "Correct-Horse-Battery-9"
	rowWrongCode   = "MARK-WRONG-CODE"
)

func signedInAs(name, method, device string) entryWant {
	return entryWant{Kind: auditlog.KindUser, Actor: name, Action: auditlog.ActSignIn, Result: "ok",
		Detail: auditlog.SignedIn{Method: method, Device: device}}
}

func aliceSec(action, target string) entryWant {
	return entryWant{Kind: auditlog.KindUser, Actor: "alice", Action: action, Result: "ok", Target: target}
}

func signInRefused(target, code, reason string) entryWant {
	return entryWant{Kind: auditlog.KindVisitor, Action: auditlog.ActSignInRefused, Result: code, Target: target,
		Detail: auditlog.Refused{Code: code, Reason: reason}}
}

func stepUpRefused(name, code string) entryWant {
	return entryWant{Kind: auditlog.KindUser, Actor: name, Action: auditlog.ActStepUpRefused, Result: code,
		Detail: auditlog.Refused{Code: code}}
}

// aliceTOTP turns on alice's second factor and keeps its secret and first
// recovery code in vals.
func aliceTOTP(t *testing.T, x *rowFix) {
	t.Helper()
	secret, recovery := enableTOTP(t, x.f.h, x.f.aliceDevice, "alice-pw")
	x.vals["secret"], x.vals["recovery"] = secret, recovery[0]
}

// aliceLogin is alice's app sign-in with code ("" for none) as device.
func aliceLogin(password, code, device string) string {
	b := `{"username":"alice","password":"` + password + `","label":"` + device + `"`
	if code != "" {
		b += `,"totp":"` + code + `"`
	}
	return b + `}`
}

// rowTokenID is the id of alice's token whose raw value is raw.
func rowTokenID(t *testing.T, x *rowFix, raw string) string {
	t.Helper()
	u, err := x.f.db.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	return tokenNamed(u, metadb.TokenHash(raw)).ID
}

// loginToken is the token a login answer carries.
func loginToken(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var out struct {
		Token string `json:"token"`
	}
	unmarshal(t, rec, &out)
	if out.Token == "" {
		t.Fatalf("no token in %s", rec.Body)
	}
	return out.Token
}

// aliceSlack binds alice to anna at the fixture's login.
func aliceSlack(t *testing.T, x *rowFix) { bindTo(t, x.f, x.id, "alice", anna.ID) }

// appSignInAtConfirm runs an app's company sign-in for alice with the return
// ret (an app return from a phone) through the confirm page's yes, keeping the request's id, poll secret,
// code and the proof in vals.
func appSignInAtConfirm(t *testing.T, x *rowFix, ret string) {
	t.Helper()
	aliceSlack(t, x)
	var edit []func(*http.Request)
	if ret == appReturn {
		edit = append(edit, fromAPhone)
	}
	req := newBrowserSignIn(t, x.slackFlow, ret, edit...)
	cookie := x.atConfirm(t, req, anna.ID)
	body := `{"approve":true}`
	if req.Code != nil {
		body = `{"approve":true,"code":"` + *req.Code + `"}`
	}
	returnTo := x.yes(t, cookie, body)
	x.vals["id"], x.vals["poll"] = req.ID, req.PollSecret
	if ret == appReturn {
		x.vals["phone"] = "yes"
	}
	if returnTo != "" {
		x.vals["proof"] = proofIn(t, returnTo, req.ID)
	}
}

// pollTheApp is the app's poll of the request appSignInAtConfirm approved,
// failing unless it collects a token.
func pollTheApp(t *testing.T, x *rowFix) {
	t.Helper()
	var edit []func(*http.Request)
	if x.vals["phone"] != "" {
		edit = append(edit, fromAPhone)
	}
	rec, out := pollBrowser(t, x.f, browserSignInWire{ID: x.vals["id"], PollSecret: x.vals["poll"]}, x.vals["proof"], edit...)
	if rec.Code != http.StatusOK || out.Token == "" {
		t.Fatalf("poll: %d %s", rec.Code, rec.Body)
	}
}

// securityRows is every action of the spec's Sign-in and account security
// list, driven through its route.
var securityRows = []auditRow{
	{
		Name: "an app's password sign-in",
		Do: func(t *testing.T, x *rowFix) {
			must(t, "login", x.app(t, "POST", "/api/auth/login", "", aliceLogin("alice-pw", "", "Work Mac"), ""), 200)
		},
		Want: []entryWant{signedInAs("alice", "password", "Work Mac")},
	},
	{
		Name: "the web's password sign-in",
		Do: func(t *testing.T, x *rowFix) {
			must(t, "sign-in", x.web(t, "POST", "/api/web/session", "", `{"username":"alice","password":"alice-pw"}`), 200)
		},
		Want: []entryWant{signedInAs("alice", "password", rowBrowser)},
	},
	{
		Name: "an AI app's password sign-in",
		Do: func(t *testing.T, x *rowFix) {
			agentRowApprove(t, x, "", `"username":"alice","password":"alice-pw"`)
		},
		Want: []entryWant{signedInAs("alice", "password", rowAIApp)},
	},
	{
		Name: "an AI app a device allowed",
		Setup: func(t *testing.T, x *rowFix) {
			rec := x.app(t, "POST", "/api/me/agent-links", x.f.aliceDevice, "", "")
			must(t, "connect address", rec, 201)
			var link struct {
				URL string `json:"url"`
			}
			unmarshal(t, rec, &link)
			x.vals["link"] = link.URL
		},
		Do: func(t *testing.T, x *rowFix) {
			agentRowApprove(t, x, x.vals["link"], `"allow":true`)
		},
		Want: []entryWant{signedInAs("alice", "approved", rowAIApp)},
	},
	{
		Name: "a wrong password for an account",
		Do: func(t *testing.T, x *rowFix) {
			must(t, "login", x.app(t, "POST", "/api/auth/login", "", aliceLogin("MARK-wrong-password", "", "Mac"), ""), 401)
		},
		Want: []entryWant{signInRefused("alice", "bad-credentials", "")},
	},
	{
		Name: "a wrong password for a name that is no account",
		Do: func(t *testing.T, x *rowFix) {
			must(t, "login", x.app(t, "POST", "/api/auth/login", "", `{"username":"MARK-nobody","password":"MARK-pw"}`, ""), 401)
		},
		Want: []entryWant{signInRefused("", "bad-credentials", "")},
	},
	{
		Name:  "a wrong code at a password sign-in",
		Setup: aliceTOTP,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "login", x.app(t, "POST", "/api/auth/login", "", aliceLogin("alice-pw", rowWrongCode, "Mac"), ""), 401)
		},
		Want: []entryWant{signInRefused("alice", "totp-invalid", "")},
	},
	{
		Name: "a password sign-in to a suspended account",
		Setup: func(t *testing.T, x *rowFix) {
			off := true
			if _, err := x.f.db.UpdateUser("alice", metadb.Settings{Disabled: &off}); err != nil {
				t.Fatal(err)
			}
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "login", x.app(t, "POST", "/api/auth/login", "", aliceLogin("alice-pw", "", "Mac"), ""), 403)
		},
		Want: []entryWant{signInRefused("alice", "no-access", "suspended")},
	},
	{
		// Turning sign-in off replaces the password, so only a password set
		// while the column is ignored (a server rolled back to a release
		// that does not read it) meets the mint's refusal.
		Name: "a password sign-in to an account whose sign-in is off",
		Setup: func(t *testing.T, x *rowFix) {
			execRaw(t, x.f.dir, `UPDATE users SET sign_in_off_at = ? WHERE username = 'alice'`, time.Now().UnixNano())
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "login", x.app(t, "POST", "/api/auth/login", "", aliceLogin("alice-pw", "", "Mac"), ""), 409)
		},
		Want: []entryWant{signInRefused("alice", "no-access", "signed-off")},
	},
	{
		Name: "a locked-out address: one entry for the block, none for the next five tries",
		Setup: func(t *testing.T, x *rowFix) {
			x.vals["addr"] = x.addr()
			for i := range pwFailLimit - 1 {
				must(t, "guess "+strconv.Itoa(i), x.app(t, "POST", "/api/auth/login", "",
					`{"username":"MARK-nobody","password":"MARK-pw"}`, x.vals["addr"]), 401)
			}
		},
		Do: func(t *testing.T, x *rowFix) {
			for i := range 6 {
				must(t, "guess "+strconv.Itoa(i), x.app(t, "POST", "/api/auth/login", "",
					`{"username":"MARK-nobody","password":"MARK-pw"}`, x.vals["addr"]), 429)
			}
		},
		Want: []entryWant{signInRefused("", "locked-out", "")},
	},
	{
		Name: "a wrong step-up password",
		Do: func(t *testing.T, x *rowFix) {
			must(t, "change", x.app(t, "PATCH", "/api/me/password", x.f.aliceDevice,
				`{"password":"`+rowNewPassword+`","currentPassword":"MARK-wrong-password"}`, ""), 401)
		},
		Want: []entryWant{stepUpRefused("alice", "wrong-password")},
	},
	{
		Name:  "a wrong step-up code",
		Setup: aliceTOTP,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "change", x.app(t, "PATCH", "/api/me/password", x.f.aliceDevice,
				`{"password":"`+rowNewPassword+`","currentPassword":"alice-pw","totp":"`+rowWrongCode+`"}`, ""), 401)
		},
		Want: []entryWant{stepUpRefused("alice", "totp-invalid")},
	},
	{
		Name: "a wrong code where the code alone is asked",
		Setup: func(t *testing.T, x *rowFix) {
			aliceTOTP(t, x)
			s := newDesktopSignIn(t, x.f, "alice", "Work Mac")
			claim := claimDesktop(t, x.f, x.f.aliceDevice, s.Code)
			_, out := pollDesktop(t, x.f, s)
			x.vals["claim"], x.vals["number"] = claim.ID, strconv.Itoa(out.Number)
		},
		Do: func(t *testing.T, x *rowFix) {
			n, _ := strconv.Atoi(x.vals["number"])
			must(t, "approve", approveDesktop(t, x.f, x.f.aliceDevice, x.vals["claim"], n, rowWrongCode), 401)
		},
		Want: []entryWant{stepUpRefused("alice", "totp-invalid")},
	},
	{
		Name: "a wrong password where a sign-in claim takes one",
		Setup: func(t *testing.T, x *rowFix) {
			x.vals["code"] = newWebSignIn(t, x.f, browserAddr).Code
		},
		Do: func(t *testing.T, x *rowFix) {
			_, _, secret := codeSecret(t, x.vals["code"])
			must(t, "claim", x.app(t, "POST", "/api/me/web-sign-ins/claim", x.f.aliceDevice,
				`{"secret":"`+secret+`","currentPassword":"MARK-wrong-password"}`, ""), 401)
		},
		Want: []entryWant{stepUpRefused("alice", "wrong-password")},
	},
	{
		Name: "a password where a sign-in claim takes one",
		Setup: func(t *testing.T, x *rowFix) {
			x.vals["code"] = newDesktopSignIn(t, x.f, "alice", "Work Mac").Code
		},
		Do: func(t *testing.T, x *rowFix) {
			_, _, secret := desktopCodeSecret(t, x.vals["code"])
			must(t, "claim", x.app(t, "POST", "/api/me/desktop-sign-ins/claim", x.f.aliceDevice,
				`{"secret":"`+secret+`","currentPassword":"alice-pw"}`, ""), 200)
		},
	},
	{
		Name: "a wrong password where a phone-first expect takes one",
		Do: func(t *testing.T, x *rowFix) {
			must(t, "expect", x.app(t, "POST", "/api/me/desktop-sign-ins/expect", x.f.aliceDevice,
				`{"key":"`+newComputerKey(t).pub+`","label":"Mac","platform":"macos","currentPassword":"MARK-wrong-password"}`, ""), 401)
		},
		Want: []entryWant{stepUpRefused("alice", "wrong-password")},
	},
	{
		Name: "an app signs out",
		Do: func(t *testing.T, x *rowFix) {
			must(t, "sign out", x.app(t, "DELETE", "/api/auth/token", x.f.aliceDevice, "", ""), 204)
		},
		Want: []entryWant{aliceSec(auditlog.ActSignOut, "test")},
	},
	{
		Name: "the web signs out",
		Setup: func(t *testing.T, x *rowFix) {
			x.vals["session"] = x.f.signIn(t, false)
		},
		Do: func(t *testing.T, x *rowFix) {
			rec := x.web(t, "DELETE", "/api/web/session", x.vals["session"], "")
			if rec.Code != 200 && rec.Code != 204 {
				t.Fatalf("sign out = %d %s", rec.Code, rec.Body)
			}
		},
		Want: []entryWant{{Kind: auditlog.KindUser, Actor: "alice", Action: auditlog.ActSignOut, Result: "ok", Target: rowBrowser}},
	},
	{
		Name: "a device revoked",
		Setup: func(t *testing.T, x *rowFix) {
			rec := x.app(t, "POST", "/api/auth/login", "", aliceLogin("alice-pw", "", "Old Phone"), "")
			must(t, "login", rec, 200)
			x.vals["id"] = rowTokenID(t, x, loginToken(t, rec))
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "revoke", x.app(t, "DELETE", "/api/me/tokens/"+x.vals["id"], x.f.aliceDevice, "", ""), 204)
		},
		Want: []entryWant{aliceSec(auditlog.ActDeviceRevoked, "Old Phone")},
	},
	{
		Name: "the password changed",
		Do: func(t *testing.T, x *rowFix) {
			must(t, "change", x.app(t, "PATCH", "/api/me/password", x.f.aliceDevice,
				`{"password":"`+rowNewPassword+`","currentPassword":"alice-pw"}`, ""), 200)
		},
		Want: []entryWant{aliceSec(auditlog.ActPasswordChanged, "")},
	},
	{
		Name: "two-factor on",
		Setup: func(t *testing.T, x *rowFix) {
			rec := x.app(t, "POST", "/api/me/totp", x.f.aliceDevice, `{"currentPassword":"alice-pw"}`, "")
			must(t, "start", rec, 200)
			var out struct{ Secret string }
			unmarshal(t, rec, &out)
			x.vals["secret"] = out.Secret
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "confirm", x.app(t, "POST", "/api/me/totp/confirm", x.f.aliceDevice,
				`{"code":"`+codeNow(t, x.vals["secret"])+`"}`, ""), 200)
		},
		Want: []entryWant{aliceSec(auditlog.ActTwoFactorOn, "")},
	},
	{
		Name:  "two-factor off",
		Setup: aliceTOTP,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "off", x.app(t, "DELETE", "/api/me/totp", x.f.aliceDevice,
				`{"currentPassword":"alice-pw","code":"`+nextCode(t, x.vals["secret"])+`"}`, ""), 200)
		},
		Want: []entryWant{aliceSec(auditlog.ActTwoFactorOff, "")},
	},
	{
		Name: "the authenticator replaced",
		Setup: func(t *testing.T, x *rowFix) {
			aliceTOTP(t, x)
			rec := x.app(t, "POST", "/api/me/totp/replace", x.f.aliceDevice,
				`{"currentPassword":"alice-pw","code":"`+nextCode(t, x.vals["secret"])+`"}`, "")
			must(t, "replace", rec, 200)
			var out struct{ Secret string }
			unmarshal(t, rec, &out)
			x.vals["secret"] = out.Secret
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "confirm", x.app(t, "POST", "/api/me/totp/replace/confirm", x.f.aliceDevice,
				`{"code":"`+codeNow(t, x.vals["secret"])+`"}`, ""), 200)
		},
		Want: []entryWant{aliceSec(auditlog.ActTwoFactorReplaced, "")},
	},
	{
		Name:  "the recovery codes renewed",
		Setup: aliceTOTP,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "renew", x.app(t, "POST", "/api/me/totp/recovery", x.f.aliceDevice,
				`{"currentPassword":"alice-pw","code":"`+nextCode(t, x.vals["secret"])+`"}`, ""), 200)
		},
		Want: []entryWant{aliceSec(auditlog.ActRecoveryCodesRenewed, "")},
	},
	{
		Name:  "a recovery code used",
		Setup: aliceTOTP,
		Do: func(t *testing.T, x *rowFix) {
			must(t, "login", x.app(t, "POST", "/api/auth/login", "", aliceLogin("alice-pw", x.vals["recovery"], "Mac"), ""), 200)
		},
		Want: []entryWant{aliceSec(auditlog.ActRecoveryCodeUsed, ""), signedInAs("alice", "password", "Mac")},
	},
	{
		Name: "elevation",
		Setup: func(t *testing.T, x *rowFix) {
			x.vals["session"] = x.f.signIn(t, false)
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "elevate", x.web(t, "POST", "/api/web/session/elevate", x.vals["session"], `{"currentPassword":"alice-pw"}`), 200)
		},
		Want: []entryWant{aliceSec(auditlog.ActElevation, "")},
	},
	{
		Name: "an invite spent",
		Setup: func(t *testing.T, x *rowFix) {
			invite, err := x.f.db.MintInvite("alice")
			if err != nil {
				t.Fatal(err)
			}
			x.vals["invite"] = invite
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "spend", x.app(t, "POST", "/api/auth/invite", "", `{"token":"`+x.vals["invite"]+`","label":"Ana's Mac"}`, ""), 200)
		},
		Want: []entryWant{signedInAs("alice", "invite", "Ana's Mac")},
	},
	{
		Name: "a computer a phone signed in",
		Setup: func(t *testing.T, x *rowFix) {
			s := approvedDesktop(t, x.f)
			x.vals["id"], x.vals["poll"] = s.ID, s.PollSecret
		},
		Do: func(t *testing.T, x *rowFix) {
			rec, _ := pollDesktop(t, x.f, desktopSignInOut{ID: x.vals["id"], PollSecret: x.vals["poll"]})
			must(t, "poll", rec, 200)
		},
		Want: []entryWant{signedInAs("alice", "phone", desktopSignInLabelPrefix+"Work Mac")},
	},
	{
		Name: "a computer that arrived where its phone said",
		Setup: func(t *testing.T, x *rowFix) {
			k := newComputerKey(t)
			exp := expectDesktop(t, x.f, x.f.aliceDevice, k, "Home Mac")
			arr := arriveDesktop(t, x.f, k)
			must(t, "approve", approveDesktop(t, x.f, x.f.aliceDevice, exp.ID, arr.Number, ""), 204)
			x.vals["id"], x.vals["poll"] = arr.ID, arr.PollSecret
		},
		Do: func(t *testing.T, x *rowFix) {
			rec, _ := pollDesktop(t, x.f, desktopSignInOut{ID: x.vals["id"], PollSecret: x.vals["poll"]})
			must(t, "poll", rec, 200)
		},
		Want: []entryWant{signedInAs("alice", "phone", desktopSignInLabelPrefix+"Home Mac")},
	},
	{
		Name: "a browser a phone approved",
		Setup: func(t *testing.T, x *rowFix) {
			s := newWebSignIn(t, x.f, browserAddr)
			claim := claimWebSignIn(t, x.f, x.f.aliceDevice, s.Code)
			_, out, _ := pollWebSignIn(t, x.f, s)
			must(t, "approve", approveWebSignIn(t, x.f, x.f.aliceDevice, claim.ID, out.Number, ""), 204)
			x.vals["id"], x.vals["poll"] = s.ID, s.PollSecret
		},
		Do: func(t *testing.T, x *rowFix) {
			code, _, _ := pollWebSignIn(t, x.f, webSignInOut{ID: x.vals["id"], PollSecret: x.vals["poll"]})
			if code != 200 {
				t.Fatalf("poll = %d", code)
			}
		},
		Want: []entryWant{signedInAs("alice", "approved", rowBrowser)},
	},
	{
		Name: "a device link spent",
		Setup: func(t *testing.T, x *rowFix) {
			link := mintDeviceLink(t, x.f.h, x.f.aliceDevice, "alice-pw")
			const phone = "198.51.100.240:5000"
			claim := claimLink(t, x.f.h, link.Secret, "Ana's iPhone", phone)
			must(t, "approve", doReq(t, x.f.h, "POST", "/api/me/device-links/"+link.ID+"/approve", x.f.aliceDevice,
				`{"number":`+strconv.Itoa(claim.Number)+`}`), 204)
			x.vals["poll"] = pollBody(claim)
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "poll", phoneReq(t, x.f.h, "/api/auth/device-link/poll", x.vals["poll"], "198.51.100.240:5000"), 200)
		},
		Want: []entryWant{signedInAs("alice", "approved", "Ana's iPhone")},
	},
	{
		Name:  "a company sign-in in a browser",
		Setup: aliceSlack,
		Do: func(t *testing.T, x *rowFix) {
			rec, _ := x.signIn(t, anna.ID, false)
			landsOn(t, rec, "/app/")
		},
		Want: []entryWant{signedInAs("alice", "provider", rowBrowser)},
	},
	{
		Name:  "an app's company sign-in returned to its loopback",
		Setup: func(t *testing.T, x *rowFix) { appSignInAtConfirm(t, x, loopbackReturn) },
		Do:    pollTheApp,
		Want:  []entryWant{signedInAs("alice", "provider", "Work Mac")},
	},
	{
		Name:  "an app's company sign-in returned to the app",
		Setup: func(t *testing.T, x *rowFix) { appSignInAtConfirm(t, x, appReturn) },
		Do:    pollTheApp,
		Want:  []entryWant{signedInAs("alice", "provider", "Work Mac")},
	},
	{
		Name: "an app's company sign-in by the typed code",
		Setup: func(t *testing.T, x *rowFix) {
			codeSignInOn(t, x.slackFlow)
			appSignInAtConfirm(t, x, codeReturn)
		},
		Do:   pollTheApp,
		Want: []entryWant{signedInAs("alice", "code", "Work Mac")},
	},
	{
		Name:  "a company sign-in the directory refuses: not-a-member",
		Setup: func(t *testing.T, x *rowFix) { bindTo(t, x.f, x.id, "alice", guest.ID) },
		Do: func(t *testing.T, x *rowFix) {
			rec, _ := x.signIn(t, guest.ID, false)
			landsOn(t, rec, "/app/sign-in?login=not-a-member")
		},
		Want: []entryWant{signInRefused("alice", "not-a-member", "")},
	},
	{
		Name: "a company sign-in refused no-access: not-picked",
		Do: func(t *testing.T, x *rowFix) {
			rec, _ := x.signIn(t, bob.ID, false)
			landsOn(t, rec, "/app/sign-in?login=no-access&reason=not-picked")
		},
		Want: []entryWant{signInRefused("", "no-access", "not-picked")},
	},
	{
		Name: "a company sign-in refused no-access: suspended",
		Setup: func(t *testing.T, x *rowFix) {
			aliceSlack(t, x)
			off := true
			if _, err := x.f.db.UpdateUser("alice", metadb.Settings{Disabled: &off}); err != nil {
				t.Fatal(err)
			}
		},
		Do: func(t *testing.T, x *rowFix) {
			rec, _ := x.signIn(t, anna.ID, false)
			landsOn(t, rec, "/app/sign-in?login=no-access&reason=suspended")
		},
		Want: []entryWant{signInRefused("alice", "no-access", "suspended")},
	},
	{
		Name: "a company sign-in refused no-access: signed-off",
		Setup: func(t *testing.T, x *rowFix) {
			aliceSlack(t, x)
			if err := x.f.db.SetSignInOff("alice", true, time.Now()); err != nil {
				t.Fatal(err)
			}
		},
		Do: func(t *testing.T, x *rowFix) {
			rec, _ := x.signIn(t, anna.ID, false)
			landsOn(t, rec, "/app/sign-in?login=no-access&reason=signed-off")
		},
		Want: []entryWant{signInRefused("alice", "no-access", "signed-off")},
	},
	{
		Name: "a company sign-in refused no-access: admin-needs-password",
		Setup: func(t *testing.T, x *rowFix) {
			codeSignInOn(t, x.slackFlow)
			adminBound(t, x.slackFlow)
			req := newBrowserSignIn(t, x.slackFlow, codeReturn)
			x.vals["id"] = req.ID
		},
		Do: func(t *testing.T, x *rowFix) {
			rec, _ := x.deviceSignIn(t, browserSignInWire{ID: x.vals["id"]}, boss.ID)
			landsOn(t, rec, "/app/sign-in?login=no-access&reason=admin-needs-password")
		},
		Want: []entryWant{signInRefused(metadb.DefaultAdminName, "no-access", "admin-needs-password")},
	},
	{
		Name: "an admin's wrong code at the company sign-in's code step",
		Setup: func(t *testing.T, x *rowFix) {
			adminBound(t, x.slackFlow)
			rec, cookie := x.signIn(t, boss.ID, false)
			landsOn(t, rec, "/app/sign-in?step=code")
			x.vals["cookie"] = cookie
		},
		Do: func(t *testing.T, x *rowFix) {
			must(t, "code", x.post(t, "/api/web/login/code", x.vals["cookie"], `{"totp":"`+rowWrongCode+`"}`), 401)
		},
		Want: []entryWant{signInRefused(metadb.DefaultAdminName, "totp-invalid", "")},
	},
	{
		Name: "a password sign-in that connects a parked identity",
		Setup: func(t *testing.T, x *rowFix) {
			if err := x.f.db.SetProviderAdmission(x.id, true, 0); err != nil {
				t.Fatal(err)
			}
			rec, cookie := x.signIn(t, anna.ID, false)
			landsOn(t, rec, "/app/sign-in?step=choose")
			must(t, "choose", x.post(t, "/api/web/login/choose", cookie, `{"create":false}`), 200)
			x.vals["cookie"] = cookie
		},
		Do: func(t *testing.T, x *rowFix) {
			session := x.f.signIn(t, false)
			must(t, "connect", x.f.req(t, "POST", connectPath(x.id), session, `{"dropPassword":true,"parked":true}`,
				withCookie(loginCookie, x.vals["cookie"])), 204)
		},
		Want: []entryWant{signedInAs("alice", "password", rowBrowser)},
	},
}

// groupOf is the group a row's entries are judged in.
func (r auditRow) groupOf() string {
	if r.Group == "" {
		return auditlog.GroupSecurity
	}
	return r.Group
}

// runRow runs r against a fresh rowFix with the log on when on, and answers
// the fixture.
func runRow(t *testing.T, r auditRow, on bool) *rowFix {
	t.Helper()
	x := newRowFix(t, on)
	if r.Setup != nil {
		r.Setup(t, x)
	}
	x.next()
	r.Do(t, x)
	return x
}

// wantEntries fails unless got, kept to group, is want, in order: each
// entry's actor kind, actor, action, result, target, share name, file path
// and detail, a time in a changed field's value read as rowTime; a
// visitor's entry carries an address and names no actor.
func wantEntries(t *testing.T, group string, got []auditlog.Entry, want []entryWant) {
	t.Helper()
	var kept []entryWant
	for _, e := range got {
		if auditlog.Group(e.Action) != group {
			continue
		}
		if e.ActorKind == auditlog.KindVisitor && (e.Address == "" || e.Actor != "") {
			t.Errorf("visitor entry %+v: want an address and no actor", e)
		}
		kept = append(kept, entryWant{Kind: e.ActorKind, Actor: e.Actor, Action: e.Action, Result: e.Result,
			Target: e.Target, Share: e.ShareName, File: e.FilePath, Detail: anyTime(e.Detail)})
	}
	if !reflect.DeepEqual(kept, want) {
		t.Errorf("entries:\n got %+v\nwant %+v", kept, want)
	}
}

func TestSecurityEntries(t *testing.T) {
	t.Parallel()
	for _, r := range securityRows {
		t.Run(r.Name, func(t *testing.T) {
			x := runRow(t, r, true)
			got := x.entries()
			wantEntries(t, r.groupOf(), got, r.Want)
			b, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), "MARK-") {
				t.Errorf("an entry holds a secret or a name that is no account's: %s", b)
			}
		})
	}
}

// Wrong passwords at one account from many addresses are bounded by the
// account's lane: its free guesses each write an entry, and the lane's
// wait one entry however many addresses meet it. A token's wrong step-up
// passwords write one entry each until their block, and one for the block
// however many tries follow, from however many addresses.
func TestSecurityRefusalsAreBoundedAcrossAddresses(t *testing.T) {
	t.Parallel()
	x := newRowFix(t, true)
	tries := func(what string, send func() *httptest.ResponseRecorder) (wrong int) {
		t.Helper()
		for i := range 3 * pwFailLimit {
			switch rec := send(); rec.Code {
			case 401:
				wrong++
			case 429:
			default:
				t.Fatalf("%s %d = %d %s", what, i, rec.Code, rec.Body)
			}
		}
		if wrong > pwFailLimit+1 {
			t.Fatalf("%d of %s's tries were judged, want the lane's or the block's few", wrong, what)
		}
		return wrong
	}
	wrong := tries("a guess", func() *httptest.ResponseRecorder {
		return x.app(t, "POST", "/api/auth/login", "", aliceLogin("MARK-wrong-password", "", "Mac"), "")
	})
	want := slices.Repeat([]entryWant{signInRefused("alice", "bad-credentials", "")}, wrong)
	wantEntries(t, auditlog.GroupSecurity, x.entries(), append(want, signInRefused("alice", "locked-out", "")))

	x.next()
	wrong = tries("a step-up", func() *httptest.ResponseRecorder {
		return x.app(t, "PATCH", "/api/me/password", x.f.aliceDevice,
			`{"password":"`+rowNewPassword+`","currentPassword":"MARK-wrong-password"}`, "")
	})
	want = slices.Repeat([]entryWant{stepUpRefused("alice", "wrong-password")}, wrong)
	wantEntries(t, auditlog.GroupSecurity, x.entries(), append(want, stepUpRefused("alice", "locked-out")))
}

// With the log off, no row builds an entry.
func TestSecurityRowsBuildNothingWhenOff(t *testing.T) {
	t.Parallel()
	for _, r := range securityRows {
		t.Run(r.Name, func(t *testing.T) {
			x := newRowFix(t, false)
			built := 0
			x.f.hd.auditBuilt = func() { built++ }
			if r.Setup != nil {
				r.Setup(t, x)
			}
			r.Do(t, x)
			if built != 0 || len(x.entries()) != 0 {
				t.Errorf("%d entries built, %d handed to the log, with the log off", built, len(x.entries()))
			}
		})
	}
}
