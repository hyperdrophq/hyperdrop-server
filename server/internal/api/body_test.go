package api

import (
	"net/http"
	"strings"
	"testing"
)

// A body past a route's cap is refused whole, never read up to the cap and
// decoded as if that prefix were the request.
func TestABodyPastItsCapIsRefusedNotTruncated(t *testing.T) {
	h := newTestAPI(t)
	pad := strings.Repeat(" ", 70<<10)
	for _, tc := range []struct{ method, path, token, body string }{
		{"POST", "/api/auth/login", "", loginBody("admin", testAdminPassword, "")},
		{"POST", "/api/me/totp", testToken, `{"currentPassword":"` + testAdminPassword + `"}`},
		{"PATCH", "/api/users/admin", testToken, `{"noEmbed":true}`},
	} {
		if rec := doReq(t, h, tc.method, tc.path, tc.token, tc.body); rec.Code >= 400 {
			t.Fatalf("%s %s within the cap = %d %s", tc.method, tc.path, rec.Code, rec.Body)
		}
		if rec := doReq(t, h, tc.method, tc.path, tc.token, tc.body+pad); rec.Code != http.StatusBadRequest {
			t.Errorf("%s %s past the cap = %d %s, want 400", tc.method, tc.path, rec.Code, rec.Body)
		}
	}
}

// The enrollment routes take an empty body as an empty request.
func TestAnOptionalBodyMayBeEmpty(t *testing.T) {
	h := newTestAPI(t)
	if rec := doReq(t, h, "POST", "/api/me/totp/confirm", testToken, ""); rec.Code == http.StatusBadRequest {
		t.Fatalf("empty confirm body = %d %s, want it read as no code", rec.Code, rec.Body)
	}
}
