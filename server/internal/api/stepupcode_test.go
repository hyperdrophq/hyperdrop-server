package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"hyperdrop/server/internal/metadb"
)

// wantStepUpAsking asserts a 403 step-up-required whose stepUp field names
// ask, the proof the client is to send on its next try.
func wantStepUpAsking(t *testing.T, what string, rec *httptest.ResponseRecorder, ask string) {
	t.Helper()
	var out struct {
		Code   string `json:"code"`
		StepUp string `json:"stepUp"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusForbidden || out.Code != "step-up-required" || out.StepUp != ask {
		t.Fatalf("%s: %d %s, want 403 step-up-required asking %q", what, rec.Code, rec.Body, ask)
	}
}

func TestAStepUpTakesTheCodeAloneOnAnAccountWithAFactor(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	secret, recovery := enableTOTP(t, h, testToken, testAdminPassword)
	wantStepUpAsking(t, "nothing sent", doReqBare(t, h, "POST", "/api/users", testToken,
		`{"username":"carol","quotaBytes":1}`), askCode)
	if rec := doReqBare(t, h, "POST", "/api/users", testToken,
		`{"username":"carol","quotaBytes":1,"totp":"000000"}`); rec.Code != 401 || errCode(t, rec.Body.String()) != "totp-invalid" {
		t.Fatalf("a wrong code: %d %s, want 401 totp-invalid", rec.Code, rec.Body)
	}
	code := nextCode(t, secret)
	if rec := doReqBare(t, h, "POST", "/api/users", testToken,
		`{"username":"carol","quotaBytes":1,"totp":"`+code+`"}`); rec.Code != 201 {
		t.Fatalf("the code alone: %d %s, want 201", rec.Code, rec.Body)
	}
	if rec := doReqBare(t, h, "POST", "/api/users", testToken,
		`{"username":"dave","quotaBytes":1,"totp":"`+code+`"}`); rec.Code != 401 {
		t.Fatalf("a replayed code: %d %s, want 401", rec.Code, rec.Body)
	}
	if _, err := um.User("dave"); err == nil {
		t.Fatal("a replayed code created an account")
	}
	// A recovery code stands for the code. The password and the code
	// together still pass, for a client that sends both; a wrong password
	// beside a right code is refused.
	if rec := doReqBare(t, h, "POST", "/api/users", testToken,
		`{"username":"frank","quotaBytes":1,"totp":"`+recovery[0]+`"}`); rec.Code != 201 {
		t.Fatalf("a recovery code alone: %d %s, want 201", rec.Code, rec.Body)
	}
	if rec := doReqBare(t, h, "POST", "/api/users", testToken,
		`{"username":"erin","quotaBytes":1,"currentPassword":"wrong","totp":"`+recovery[1]+`"}`); rec.Code != 401 || errCode(t, rec.Body.String()) != "wrong-password" {
		t.Fatalf("a wrong password beside a code: %d %s, want 401 wrong-password", rec.Code, rec.Body)
	}
	if rec := doReqBare(t, h, "POST", "/api/users", testToken,
		`{"username":"erin","quotaBytes":1,"currentPassword":"`+testAdminPassword+`","totp":"`+recovery[1]+`"}`); rec.Code != 201 {
		t.Fatalf("the password and the code: %d %s, want 201", rec.Code, rec.Body)
	}
}

// Every admin route that takes the caller's step-up takes the code alone.
func TestTheAdminStepUpsTakeTheCodeAlone(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	_, recovery := enableTOTP(t, h, testToken, testAdminPassword)
	seedUser(t, um, "alice")
	if _, _, err := um.CreateUser("bob", "bob-pw", metadb.RoleAdmin, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	bob, code := login(t, h, "bob", "bob-pw")
	if code != 200 {
		t.Fatalf("login bob: %d", code)
	}
	enableTOTP(t, h, bob, "bob-pw")
	next := func() string { c := recovery[0]; recovery = recovery[1:]; return c }
	for _, c := range []struct{ method, path, body string }{
		{"PATCH", "/api/users/alice", `{"role":"admin"`},
		{"PATCH", "/api/users/bob", `{"password":"bob-chosen-pw-2"`},
		{"DELETE", "/api/users/bob/totp", `{`},
		{"PATCH", "/api/server/settings", `{"desktopSignIn":false`},
	} {
		wantStepUpAsking(t, c.method+" "+c.path+" bare", doReqBare(t, h, c.method, c.path, testToken, c.body+`}`), askCode)
		sep := ","
		if c.body == "{" {
			sep = ""
		}
		if rec := doReqBare(t, h, c.method, c.path, testToken, c.body+sep+`"totp":"`+next()+`"}`); rec.Code != 200 {
			t.Fatalf("%s %s with the code alone: %d %s", c.method, c.path, rec.Code, rec.Body)
		}
	}
}

// The changes of what the password or the factor guards keep asking the
// password beside the code.
func TestTheOwnAccountChangesStillAskThePasswordAndCode(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	seedUser(t, um, "alice")
	alice, status := login(t, h, "alice", "alice-pw")
	if status != 200 {
		t.Fatalf("login alice: %d", status)
	}
	secret, _ := enableTOTP(t, h, alice, "alice-pw")
	code := nextCode(t, secret)
	for _, c := range []struct{ method, path, body string }{
		{"DELETE", "/api/me/totp", `{"code":"` + code + `"}`},
		{"POST", "/api/me/totp/recovery", `{"code":"` + code + `"}`},
		{"POST", "/api/me/totp/replace", `{"code":"` + code + `"}`},
		{"PATCH", "/api/me/password", `{"password":"alice-new-password-1","totp":"` + code + `"}`},
	} {
		wantStepUpAsking(t, c.method+" "+c.path, doReqBare(t, h, c.method, c.path, alice, c.body), askPasswordAndCode)
	}
	if u, _ := um.User("alice"); !u.TwoFactorEnabled() {
		t.Fatal("the code alone turned the factor off")
	}
	if _, err := um.Authenticate("alice", "alice-pw"); err != nil {
		t.Fatal("the code alone changed the password")
	}
}

func TestElevateTakesTheCodeAloneOnAnAccountWithOne(t *testing.T) {
	f := newWebFixture(t, true)
	secret, recovery := enableTOTP(t, f.h, f.aliceDevice, "alice-pw")
	rec := f.req(t, "POST", "/api/web/session", "", `{"username":"alice","password":"alice-pw","totp":"`+nextCode(t, secret)+`"}`)
	if rec.Code != 200 {
		t.Fatalf("sign-in: %d %s", rec.Code, rec.Body)
	}
	raw := webCookieOf(t, rec)
	wantStepUpAsking(t, "nothing sent", f.req(t, "POST", "/api/web/session/elevate", raw, `{}`), askCode)
	if rec := f.req(t, "POST", "/api/web/session/elevate", raw, `{"totp":"000000"}`); rec.Code != 401 || errCode(t, rec.Body.String()) != "totp-invalid" {
		t.Fatalf("a wrong code: %d %s", rec.Code, rec.Body)
	}
	if rec := f.req(t, "POST", "/api/web/session/elevate", raw, `{"totp":"`+recovery[0]+`"}`); rec.Code != 200 {
		t.Fatalf("the code alone: %d %s, want 200", rec.Code, rec.Body)
	}
}

func TestElevateWithoutAFactorAsksThePassword(t *testing.T) {
	f := newWebFixture(t, true)
	raw := f.signIn(t, false)
	wantStepUpAsking(t, "nothing sent", f.req(t, "POST", "/api/web/session/elevate", raw, `{}`), askPassword)
	wantStepUpAsking(t, "a code without a factor", f.req(t, "POST", "/api/web/session/elevate", raw, `{"totp":"123456"}`), askPassword)
}

// An elevated session's admin change asks nothing more, and a password a
// client still sends is checked.
func TestAnElevatedSessionsAdminChangeAsksNothingMore(t *testing.T) {
	f := newWebFixture(t, true)
	session := f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	if rec := f.req(t, "PATCH", "/api/server/settings", session, `{"desktopSignIn":false}`); rec.Code != 403 || errCode(t, rec.Body.String()) != "web-elevation-required" {
		t.Fatalf("unelevated: %d %s, want 403 web-elevation-required", rec.Code, rec.Body)
	}
	if rec := f.req(t, "POST", "/api/web/session/elevate", session, `{"totp":"`+seededAdminCode(t)+`"}`); rec.Code != 200 {
		t.Fatalf("elevate with the code: %d %s", rec.Code, rec.Body)
	}
	if rec := f.req(t, "PATCH", "/api/server/settings", session, `{"desktopSignIn":false}`); rec.Code != 200 {
		t.Fatalf("an elevated change with nothing sent: %d %s, want 200", rec.Code, rec.Body)
	}
	if rec := f.req(t, "PATCH", "/api/server/settings", session, `{"desktopSignIn":true,"currentPassword":"wrong"}`); rec.Code != 401 || errCode(t, rec.Body.String()) != "wrong-password" {
		t.Fatalf("an elevated change with a wrong password: %d %s, want 401", rec.Code, rec.Body)
	}
	if rec := f.req(t, "PATCH", "/api/server/settings", session, `{"desktopSignIn":true,"currentPassword":"`+testAdminPassword+`"}`); rec.Code != 200 {
		t.Fatalf("an elevated change with the password: %d %s, want 200", rec.Code, rec.Body)
	}
}

// An admin setting their own password through PATCH /api/users/{self} is
// asked what PATCH /api/me/password asks: the current password and the
// code. The code alone never replaces the password it guards.
func TestOwnPasswordThroughUsersAsksThePasswordAndTheCode(t *testing.T) {
	h, _, _ := newMultiUserAPI(t)
	secret, _ := enableTOTP(t, h, testToken, testAdminPassword)
	self := "/api/users/" + metadb.DefaultAdminName
	wantStepUpAsking(t, "the code alone", doReqBare(t, h, "PATCH", self, testToken,
		`{"password":"admin-chosen-pw-2","totp":"`+nextCode(t, secret)+`"}`), askPasswordAndCode)
	wantStepUpAsking(t, "nothing sent", doReqBare(t, h, "PATCH", self, testToken,
		`{"password":"admin-chosen-pw-2"}`), askPasswordAndCode)
	if rec := doReqBare(t, h, "PATCH", self, testToken,
		`{"password":"admin-chosen-pw-2","currentPassword":"`+testAdminPassword+`"}`); rec.Code == http.StatusOK {
		t.Fatalf("the password without the code: %d %s, want a refusal", rec.Code, rec.Body)
	}
	if rec := doReqBare(t, h, "PATCH", self, testToken,
		`{"password":"admin-chosen-pw-2","currentPassword":"`+testAdminPassword+`","totp":"`+nextCode(t, secret)+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("the password and the code: %d %s, want 200", rec.Code, rec.Body)
	}
}
