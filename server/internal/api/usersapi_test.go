package api

import (
	"errors"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

func TestCreateUserGeneratedPassword(t *testing.T) {
	h, _, _ := newMultiUserAPI(t)
	rec := doReq(t, h, "POST", "/api/users", testToken, `{"username":"carol","quotaBytes":1024}`)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Password string `json:"password"`
		User     struct {
			Username   string `json:"username"`
			Role       string `json:"role"`
			QuotaBytes int64  `json:"quotaBytes"`
		} `json:"user"`
	}
	unmarshal(t, rec, &out)
	if len(out.Password) != 16 {
		t.Fatalf("generated password: %q", out.Password)
	}
	if out.User.Role != "user" || out.User.QuotaBytes != 1024 {
		t.Fatalf("user: %+v", out.User)
	}
	if _, code := login(t, h, "carol", out.Password); code != 200 {
		t.Fatalf("login with generated password: %d", code)
	}
}

func TestCreateUserExplicitPassword(t *testing.T) {
	h, _, _ := newMultiUserAPI(t)
	rec := doReq(t, h, "POST", "/api/users", testToken, `{"username":"carol","password":"chosen-one","quotaBytes":1024}`)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "chosen-one") {
		t.Fatal("explicit password echoed back")
	}
	if _, code := login(t, h, "carol", "chosen-one"); code != 200 {
		t.Fatalf("login: %d", code)
	}
}

func TestCreateUserValidation(t *testing.T) {
	h, _, _ := newMultiUserAPI(t)
	if rec := doReq(t, h, "POST", "/api/users", testToken, `{"username":"Bad Name"}`); rec.Code != 400 {
		t.Fatalf("bad name: %d", rec.Code)
	}
	doReq(t, h, "POST", "/api/users", testToken, `{"username":"carol","quotaBytes":1024}`)
	if rec := doReq(t, h, "POST", "/api/users", testToken, `{"username":"carol","quotaBytes":1024}`); rec.Code != 409 {
		t.Fatalf("duplicate: %d, want 409", rec.Code)
	}
	if rec := doReq(t, h, "POST", "/api/users", testToken, `{"username":"neg","quotaBytes":-5}`); rec.Code != 400 {
		t.Fatalf("negative quota: %d", rec.Code)
	}
}

func TestListUsersIncludesUsage(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	id := createShareAs(t, h, alice, `{"name":"x"}`)
	doReq(t, h, "PUT", "/api/shares/"+id+"/files/a.txt", alice, "1234")

	rec := doReq(t, h, "GET", "/api/users", testToken, "")
	var out struct {
		Users []struct {
			Username  string `json:"username"`
			UsedBytes int64  `json:"usedBytes"`
		} `json:"users"`
	}
	unmarshal(t, rec, &out)
	if len(out.Users) != 2 { // admin + alice
		t.Fatalf("users: %+v", out.Users)
	}
	for _, u := range out.Users {
		if u.Username == "alice" && u.UsedBytes != 4 {
			t.Fatalf("alice usage: %+v", u)
		}
	}
}

func TestUserListingReportsTwoFactorEnabled(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")

	twoFactorOf := func() map[string]bool {
		rec := doReq(t, h, "GET", "/api/users", testToken, "")
		var out struct {
			Users []struct {
				Username         string `json:"username"`
				TwoFactorEnabled bool   `json:"twoFactorEnabled"`
			} `json:"users"`
		}
		unmarshal(t, rec, &out)
		m := map[string]bool{}
		for _, u := range out.Users {
			m[u.Username] = u.TwoFactorEnabled
		}
		return m
	}

	if m := twoFactorOf(); m["alice"] {
		t.Fatalf("alice reports 2FA before enrolling: %+v", m)
	}
	enableTOTP(t, h, alice, "alice-pw")
	if m := twoFactorOf(); !m["alice"] {
		t.Fatalf("alice's confirmed 2FA not reported: %+v", m)
	}
	if m := twoFactorOf(); !m["admin"] {
		t.Fatalf("the seeded admin's 2FA, confirmed through the store, not reported: %+v", m)
	}
}

func TestAnUnconfirmedEnrollmentListsAsOff(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	if rec := doReq(t, h, "POST", "/api/me/totp", alice, `{"currentPassword":"alice-pw"}`); rec.Code != 200 {
		t.Fatalf("start enrollment: %d %s", rec.Code, rec.Body)
	}
	rec := doReq(t, h, "GET", "/api/users/alice", testToken, "")
	var out struct {
		TwoFactorEnabled bool `json:"twoFactorEnabled"`
	}
	unmarshal(t, rec, &out)
	if out.TwoFactorEnabled {
		t.Fatal("an enrollment the user never confirmed reads as ON")
	}
}

func TestSuspendViaPatchKillsAccess(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	rec := doReq(t, h, "PATCH", "/api/users/alice", testToken, `{"disabled":true}`)
	if rec.Code != 200 {
		t.Fatalf("suspend: %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "GET", "/api/me", alice, ""); rec.Code != 403 {
		t.Fatalf("suspended token: %d, want 403", rec.Code)
	}
	rec = doReq(t, h, "PATCH", "/api/users/alice", testToken, `{"disabled":false}`)
	if rec.Code != 200 {
		t.Fatalf("resume: %d", rec.Code)
	}
	if rec := doReq(t, h, "GET", "/api/me", alice, ""); rec.Code != 200 {
		t.Fatalf("resumed token: %d", rec.Code)
	}
}

func TestResetPassword(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	rec := doReq(t, h, "PATCH", "/api/users/alice", testToken, `{"resetPassword":true}`)
	if rec.Code != 200 {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Password string `json:"password"`
	}
	unmarshal(t, rec, &out)
	if len(out.Password) != 16 {
		t.Fatalf("no generated password in reset response: %s", rec.Body)
	}
	if rec := doReq(t, h, "GET", "/api/me", alice, ""); rec.Code != 401 {
		t.Fatalf("old token after reset: %d, want 401", rec.Code)
	}
	if _, code := login(t, h, "alice", out.Password); code != 200 {
		t.Fatalf("login with reset password: %d", code)
	}
}

func TestAdminSetsChosenPassword(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	rec := doReq(t, h, "PATCH", "/api/users/alice", testToken, `{"password":"grape-stapler-9"}`)
	if rec.Code != 200 {
		t.Fatalf("set password: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "grape-stapler-9") {
		t.Fatal("chosen password echoed back")
	}
	if rec := doReq(t, h, "GET", "/api/me", alice, ""); rec.Code != 401 {
		t.Fatalf("old token after password change: %d, want 401", rec.Code)
	}
	if _, code := login(t, h, "alice", "grape-stapler-9"); code != 200 {
		t.Fatalf("login with chosen password: %d", code)
	}
}

func TestChosenPasswordAndResetAreExclusive(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	seedUser(t, um, "alice")
	rec := doReq(t, h, "PATCH", "/api/users/alice", testToken,
		`{"resetPassword":true,"password":"grape-stapler-9"}`)
	if rec.Code != 400 {
		t.Fatalf("both resetPassword and password: %d %s, want 400", rec.Code, rec.Body)
	}
}

func TestAnEmptyPasswordFieldChangesNothing(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	if rec := doReq(t, h, "PATCH", "/api/users/alice", testToken, `{"password":""}`); rec.Code != 200 {
		t.Fatalf("empty password field: %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "GET", "/api/me", alice, ""); rec.Code != 200 {
		t.Fatalf("token revoked by a no-op patch: %d", rec.Code)
	}
	if _, code := login(t, h, "alice", "alice-pw"); code != 200 {
		t.Fatalf("old password after a no-op patch: %d", code)
	}
}

func TestDeleteUserRemovesTheirShares(t *testing.T) {
	h, um, st := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	aliceShare := createShareAs(t, h, alice, `{"name":"hers"}`)
	adminShare := createShareAs(t, h, testToken, `{"name":"mine"}`)

	if rec := doReq(t, h, "DELETE", "/api/users/alice", testToken, ""); rec.Code != 204 {
		t.Fatalf("delete user: %d %s", rec.Code, rec.Body)
	}
	if _, err := st.DB.Share(aliceShare); err == nil {
		t.Fatal("alice's share survived her deletion")
	}
	if _, err := st.DB.Share(adminShare); err != nil {
		t.Fatalf("admin's share deleted too: %v", err)
	}
	if rec := doReq(t, h, "GET", "/api/users/alice", testToken, ""); rec.Code != 404 {
		t.Fatalf("deleted user still listed: %d", rec.Code)
	}
}

func TestUsersRoutesAdminOnly(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/users"}, {"POST", "/api/users"},
		{"GET", "/api/users/alice"}, {"PATCH", "/api/users/alice"}, {"DELETE", "/api/users/alice"},
	} {
		if rec := doReq(t, h, c.method, c.path, alice, `{}`); rec.Code != 403 {
			t.Errorf("%s %s as user: %d, want 403", c.method, c.path, rec.Code)
		}
	}
}

func TestCreateUserWithRole(t *testing.T) {
	h, _, _ := newMultiUserAPI(t)
	// An admin needs no quota decision: absent means no limit.
	rec := doReq(t, h, "POST", "/api/users", testToken, `{"username":"carol","role":"admin","currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`)
	if rec.Code != 201 {
		t.Fatalf("create admin: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Password string `json:"password"`
		User     struct {
			Role       string `json:"role"`
			QuotaBytes int64  `json:"quotaBytes"`
		} `json:"user"`
	}
	unmarshal(t, rec, &out)
	if out.User.Role != "admin" || out.User.QuotaBytes != 0 {
		t.Fatalf("admin: %+v", out.User)
	}
	// The new admin reaches an admin-only route once it has a second
	// factor.
	tok, code := login(t, h, "carol", out.Password)
	if code != 200 {
		t.Fatalf("login: %d", code)
	}
	if rec := doReq(t, h, "GET", "/api/users", tok, ""); rec.Code != 403 || errCode(t, rec.Body.String()) != "two-factor-setup-required" {
		t.Fatalf("new admin with no second factor on /api/users: %d %s, want 403 two-factor-setup-required", rec.Code, rec.Body)
	}
	enableTOTP(t, h, tok, out.Password)
	if rec := doReq(t, h, "GET", "/api/users", tok, ""); rec.Code != 200 {
		t.Fatalf("new admin on /api/users: %d %s", rec.Code, rec.Body)
	}
	// A user still owes a quota, and an unknown role is refused by code.
	if rec := doReq(t, h, "POST", "/api/users", testToken, `{"username":"dave","role":"user"}`); rec.Code != 400 || !strings.Contains(rec.Body.String(), "quota-required") {
		t.Fatalf("user without quota: %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "POST", "/api/users", testToken, `{"username":"dave","role":"owner","quotaBytes":1}`); rec.Code != 400 || !strings.Contains(rec.Body.String(), "bad-role") {
		t.Fatalf("unknown role: %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "POST", "/api/users", testToken, `{"username":"dave","quotaBytes":1}`); rec.Code != 201 || !strings.Contains(rec.Body.String(), `"role":"user"`) {
		t.Fatalf("default role: %d %s", rec.Code, rec.Body)
	}
}

func TestPatchChangesTheRole(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	if rec := doReq(t, h, "GET", "/api/users", alice, ""); rec.Code != 403 {
		t.Fatalf("user on the admin route before promotion: %d", rec.Code)
	}
	rec := doReq(t, h, "PATCH", "/api/users/alice", testToken, `{"role":"admin","currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"role":"admin"`) {
		t.Fatalf("promote: %d %s", rec.Code, rec.Body)
	}
	_, recovery := confirmTOTPInStore(t, um, "alice")
	if rec := doReq(t, h, "GET", "/api/users", alice, ""); rec.Code != 200 {
		t.Fatalf("promoted alice on the admin route: %d %s", rec.Code, rec.Body)
	}
	// The original admin is an ordinary account to the promoted one: its
	// limits are editable and it can be demoted by ANOTHER admin, on that
	// admin's own step-up.
	rec = doReq(t, h, "PATCH", "/api/users/admin", alice, `{"quotaBytes":5,"role":"user","currentPassword":"alice-pw","totp":"`+recovery[0]+`"}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"role":"user"`) {
		t.Fatalf("demote the first admin: %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "GET", "/api/users", testToken, ""); rec.Code != 403 {
		t.Fatalf("demoted admin still on the admin route: %d", rec.Code)
	}
	if rec := doReq(t, h, "PATCH", "/api/users/admin", alice, `{"role":"root"}`); rec.Code != 400 || !strings.Contains(rec.Body.String(), "bad-role") {
		t.Fatalf("unknown role on PATCH: %d %s", rec.Code, rec.Body)
	}
}

func TestAnAdminCannotLockThemselvesOut(t *testing.T) {
	h, _, _ := newMultiUserAPI(t)
	for _, body := range []string{`{"role":"user"}`, `{"disabled":true}`, `{"accountExpiresAt":"2099-01-01T00:00:00Z"}`} {
		rec := doReq(t, h, "PATCH", "/api/users/admin", testToken, body)
		if rec.Code != 403 || !strings.Contains(rec.Body.String(), "self-target") {
			t.Fatalf("PATCH self %s: %d %s", body, rec.Code, rec.Body)
		}
	}
	if rec := doReq(t, h, "DELETE", "/api/users/admin", testToken, ""); rec.Code != 403 || !strings.Contains(rec.Body.String(), "self-target") {
		t.Fatalf("DELETE self: %d %s", rec.Code, rec.Body)
	}
	// Harmless self-edits go through: a limit, keeping the admin role, and
	// clearing an expiry.
	for _, body := range []string{`{"quotaBytes":10}`, `{"role":"admin","disabled":false}`, `{"clearAccountExpiry":true}`} {
		if rec := doReq(t, h, "PATCH", "/api/users/admin", testToken, body); rec.Code != 200 {
			t.Fatalf("PATCH self %s: %d %s", body, rec.Code, rec.Body)
		}
	}
	if rec := doReq(t, h, "GET", "/api/users", testToken, ""); rec.Code != 200 {
		t.Fatalf("admin lost after self-edits: %d", rec.Code)
	}
}

func TestAnotherAdminCanBeDeleted(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	if _, _, err := um.CreateUser("bob", "bob-pw", metadb.RoleAdmin, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	if rec := doReq(t, h, "DELETE", "/api/users/bob", testToken, ""); rec.Code != 204 {
		t.Fatalf("delete another admin: %d %s", rec.Code, rec.Body)
	}
	if _, err := um.User("bob"); !errors.Is(err, metadb.ErrUserNotFound) {
		t.Fatalf("bob survived: %v", err)
	}
}

func TestResettingAPlainUsersPasswordNeedsTheStepUp(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	for _, body := range []string{`{"resetPassword":true}`, `{"password":"grape-stapler-9"}`} {
		rec := doReqBare(t, h, "PATCH", "/api/users/alice", testToken, body)
		if rec.Code != 403 || errCode(t, rec.Body.String()) != "step-up-required" {
			t.Fatalf("PATCH %s without a step-up = %d %s, want 403 step-up-required", body, rec.Code, rec.Body)
		}
	}
	if rec := doReq(t, h, "GET", "/api/me", alice, ""); rec.Code != 200 {
		t.Fatalf("alice's token after the refused resets: %d, want 200", rec.Code)
	}
}

// Taking another admin's access away (a demotion, a suspension, an expiry)
// takes the caller's step-up like deleting one does: a stolen admin token
// alone must not be able to lock every other admin out.
func TestLockingAnotherAdminOutNeedsTheStepUp(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	if _, _, err := um.CreateUser("bob", "bob-pw-long", metadb.RoleAdmin, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{"role":"user"}`, `{"disabled":true}`, `{"accountExpiresAt":"2099-01-01T00:00:00Z"}`} {
		rec := doReqBare(t, h, "PATCH", "/api/users/bob", testToken, body)
		if rec.Code != 403 || errCode(t, rec.Body.String()) != "step-up-required" {
			t.Fatalf("PATCH bob %s without a step-up = %d %s, want 403 step-up-required", body, rec.Code, rec.Body)
		}
	}
	if u, err := um.User("bob"); err != nil || !u.IsAdmin() || u.Disabled || u.AccountExpiresAt != nil {
		t.Fatalf("bob after the refused edits: %+v %v", u, err)
	}
	// The same edits on a plain user, and limits on an admin, ask nothing.
	seedUser(t, um, "carol")
	for _, body := range []string{`{"disabled":true}`, `{"accountExpiresAt":"2099-01-01T00:00:00Z"}`} {
		if rec := doReqBare(t, h, "PATCH", "/api/users/carol", testToken, body); rec.Code != 200 {
			t.Fatalf("PATCH carol %s = %d %s", body, rec.Code, rec.Body)
		}
	}
	if rec := doReqBare(t, h, "PATCH", "/api/users/bob", testToken, `{"quotaBytes":5}`); rec.Code != 200 {
		t.Fatalf("a limit on bob = %d %s", rec.Code, rec.Body)
	}
	rec := doReq(t, h, "PATCH", "/api/users/bob", testToken, `{"disabled":true,"currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`)
	if rec.Code != 200 {
		t.Fatalf("suspend bob with the step-up = %d %s", rec.Code, rec.Body)
	}
}

func TestAnAdminNamesAnAccount(t *testing.T) {
	h, _, _ := newMultiUserAPI(t)
	rec := doReq(t, h, "POST", "/api/users", testToken, `{"username":"anna","password":"anna-password-1","quotaBytes":1024,"displayName":" Anna Petrova "}`)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var created struct {
		User map[string]any `json:"user"`
	}
	unmarshal(t, rec, &created)
	if created.User["displayName"] != "Anna Petrova" {
		t.Fatalf("created user = %v, want the trimmed name", created.User)
	}

	rec = doReq(t, h, "GET", "/api/users/anna", testToken, "")
	var got map[string]any
	unmarshal(t, rec, &got)
	if got["displayName"] != "Anna Petrova" {
		t.Fatalf("GET user = %v", got)
	}
	if _, fixed := got["displayNameFixed"]; fixed {
		t.Fatalf("an admin-set name reads as fixed: %v", got)
	}

	for _, path := range []string{"/api/users", "/api/users?limit=10"} {
		rec = doReq(t, h, "GET", path, testToken, "")
		var list struct {
			Users []map[string]any `json:"users"`
		}
		unmarshal(t, rec, &list)
		found := false
		for _, u := range list.Users {
			if u["username"] == "anna" {
				found = true
				if u["displayName"] != "Anna Petrova" {
					t.Fatalf("%s: anna = %v", path, u)
				}
			}
		}
		if !found {
			t.Fatalf("%s: anna is not listed: %s", path, rec.Body)
		}
	}

	rec = doReq(t, h, "PATCH", "/api/users/anna", testToken, `{"displayName":""}`)
	if rec.Code != 200 {
		t.Fatalf("clear: %d %s", rec.Code, rec.Body)
	}
	var cleared struct {
		User map[string]any `json:"user"`
	}
	unmarshal(t, rec, &cleared)
	if _, has := cleared.User["displayName"]; has {
		t.Fatalf("a cleared name is still answered: %v", cleared.User)
	}

	rec = doReq(t, h, "PATCH", "/api/users/anna", testToken, `{"displayName":"`+strings.Repeat("a", 121)+`"}`)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), `"bad-display-name"`) {
		t.Fatalf("too long: %d %s", rec.Code, rec.Body)
	}

	if rec = doReq(t, h, "PATCH", "/api/users/anna", testToken, `{"displayName":"Anna Petrova"}`); rec.Code != 200 {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	tok, code := login(t, h, "anna", "anna-password-1")
	if code != 200 {
		t.Fatalf("login: %d", code)
	}
	rec = doReq(t, h, "GET", "/api/me", tok, "")
	var me map[string]any
	unmarshal(t, rec, &me)
	if me["displayName"] != "Anna Petrova" {
		t.Fatalf("GET /api/me = %v", me)
	}
}

func TestACompanyLoginsNameCannotBeReplaced(t *testing.T) {
	s := newSlackFlow(t, false)
	seedUser(t, s.f.db, "anna")
	if rec := doReq(t, s.f.h, "PATCH", "/api/users/anna", testToken, `{"displayName":"Admin Typed"}`); rec.Code != 200 {
		t.Fatalf("naming before the bind: %d %s", rec.Code, rec.Body)
	}
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: "U-ANNA", Username: "anna", DisplayName: "Anna P."}, false, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	stored := func() string {
		t.Helper()
		u, err := s.f.db.User("anna")
		if err != nil {
			t.Fatal(err)
		}
		return u.DisplayName
	}
	for _, body := range []string{`{"displayName":"Other"}`, `{"displayName":"Other","quotaBytes":2048}`} {
		rec := doReq(t, s.f.h, "PATCH", "/api/users/anna", testToken, body)
		if rec.Code != 409 || !strings.Contains(rec.Body.String(), `"display-name-fixed"`) {
			t.Fatalf("PATCH %s = %d %s, want 409 display-name-fixed", body, rec.Code, rec.Body)
		}
		if got := stored(); got != "Admin Typed" {
			t.Fatalf("after PATCH %s the stored name is %q, want it unchanged", body, got)
		}
		if u, err := s.f.db.User("anna"); err != nil || u.QuotaBytes != 0 {
			t.Fatalf("after PATCH %s the quota is %d (%v), want it unchanged", body, u.QuotaBytes, err)
		}
	}
	listed := func(q string) int {
		t.Helper()
		var page struct{ Total int }
		unmarshal(t, doReq(t, s.f.h, "GET", "/api/users?q="+q, testToken, ""), &page)
		return page.Total
	}
	if n := listed("typed"); n != 1 {
		t.Fatalf("the stored name finds %d accounts, want anna", n)
	}
	// The name behind the login's can be cleared: nothing shown changes, and
	// a search for the cleared name finds nothing.
	if rec := doReq(t, s.f.h, "PATCH", "/api/users/anna", testToken, `{"displayName":""}`); rec.Code != 200 {
		t.Fatalf("clearing the stored name = %d %s", rec.Code, rec.Body)
	}
	if got := stored(); got != "" {
		t.Fatalf("after the clear the stored name is %q", got)
	}
	if n := listed("typed"); n != 0 {
		t.Fatalf("the cleared name still finds %d accounts", n)
	}
	rec := doReq(t, s.f.h, "GET", "/api/users/anna", testToken, "")
	var got map[string]any
	unmarshal(t, rec, &got)
	if got["displayName"] != "Anna P." || got["displayNameFixed"] != true {
		t.Fatalf("GET user = %v, want the provider's name, fixed", got)
	}
	rec = doReq(t, s.f.h, "GET", "/api/users", testToken, "")
	var list struct {
		Users []map[string]any `json:"users"`
	}
	unmarshal(t, rec, &list)
	for _, u := range list.Users {
		if u["username"] == "anna" && (u["displayName"] != "Anna P." || u["displayNameFixed"] != true) {
			t.Fatalf("listed anna = %v", u)
		}
	}
}

func TestAnIdentityWithoutANameDoesNotFixTheName(t *testing.T) {
	s := newSlackFlow(t, false)
	seedUser(t, s.f.db, "anna")
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: "U-ANNA", Username: "anna"}, false, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	rec := doReq(t, s.f.h, "PATCH", "/api/users/anna", testToken, `{"displayName":"Anna Typed"}`)
	if rec.Code != 200 {
		t.Fatalf("naming: %d %s", rec.Code, rec.Body)
	}
	var named struct {
		User map[string]any `json:"user"`
	}
	unmarshal(t, rec, &named)
	if named.User["displayName"] != "Anna Typed" {
		t.Fatalf("answer = %v, want the admin-set name", named.User)
	}
	if _, fixed := named.User["displayNameFixed"]; fixed {
		t.Fatalf("a login that gives no name fixes the name: %v", named.User)
	}
	rec = doReq(t, s.f.h, "PATCH", "/api/users/anna", testToken, `{"displayName":""}`)
	if rec.Code != 200 {
		t.Fatalf("clearing: %d %s", rec.Code, rec.Body)
	}
	var cleared struct {
		User map[string]any `json:"user"`
	}
	unmarshal(t, rec, &cleared)
	if _, has := cleared.User["displayName"]; has {
		t.Fatalf("a cleared name is still answered: %v", cleared.User)
	}
}

func TestATooLongNameCreatesNoAccount(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	rec := doReq(t, h, "POST", "/api/users", testToken, `{"username":"anna","quotaBytes":1024,"displayName":"`+strings.Repeat("a", 121)+`"}`)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), `"bad-display-name"`) {
		t.Fatalf("create = %d %s, want 400 bad-display-name", rec.Code, rec.Body)
	}
	if _, err := db.User("anna"); !errors.Is(err, metadb.ErrUserNotFound) {
		t.Fatalf("the refused create left an account: %v", err)
	}
}

func TestAUserCannotNameThemselves(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	anna := seedUser(t, db, "anna")
	if rec := doReq(t, h, "PATCH", "/api/users/anna", anna, `{"displayName":"Anna"}`); rec.Code != 403 {
		t.Fatalf("PATCH own account = %d %s, want 403", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "PATCH", "/api/me/password", anna, `{"displayName":"x","currentPassword":"anna-pw","password":"another-pass-1"}`); rec.Code != 400 || !strings.Contains(rec.Body.String(), "displayName") {
		t.Fatalf("PATCH /api/me/password with displayName = %d %s, want 400 naming displayName", rec.Code, rec.Body)
	}
}

// A name sent decomposed (as a Mac file name spells it) is stored composed,
// on a create and on an edit.
func TestANameSentDecomposedIsStoredComposed(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	if rec := doReq(t, h, "POST", "/api/users", testToken, `{"username":"carol","quotaBytes":1024,"displayName":"Rene\u0301e Dupont"}`); rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	stored := func() string {
		t.Helper()
		u, err := db.User("carol")
		if err != nil {
			t.Fatal(err)
		}
		return u.DisplayName
	}
	if got := stored(); got != "Ren\u00e9e Dupont" {
		t.Fatalf("created with the name %q, want it composed", got)
	}
	if rec := doReq(t, h, "PATCH", "/api/users/carol", testToken, `{"displayName":"Zoe\u0308 Dupont"}`); rec.Code != 200 {
		t.Fatalf("edit: %d %s", rec.Code, rec.Body)
	}
	if got := stored(); got != "Zo\u00eb Dupont" {
		t.Fatalf("edited to the name %q, want it composed", got)
	}
}
