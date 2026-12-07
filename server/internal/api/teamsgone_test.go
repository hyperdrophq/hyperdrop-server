package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// People, groups, Shared with me, change of owner and company logins are
// served on every server: on a fresh one with two accounts and nothing
// turned on, none of their routes answers 404 teams-off, no route switches
// them, and the settings carry no switch.
func TestNoRouteAnswersTeamsOff(t *testing.T) {
	h, hd := newTestAPIParts(t)
	bob := seedUser(t, hd.db, "bob")
	// Every people, groups, Shared with me, change of owner and company
	// login route, by its registered pattern.
	fill := strings.NewReplacer("{id}", "aaaaaaaaaaaaaaaaaaaaaa", "{provider}", "p1", "{name}", "bob",
		"{subject}", "U1", "{token}", "x", "{kind}", "user")
	for _, route := range []string{
		"GET /api/web/login-options",
		"POST /api/web/login/choose",
		"POST /api/web/login/code",
		"GET /api/web/login/device",
		"POST /api/web/login/device-confirm",
		"POST /api/me/identities/{provider}/connect",
		"DELETE /api/me/identities/{provider}",
		"POST /api/users/{name}/identities",
		"DELETE /api/users/{name}/identities/{provider}",
		"GET /api/login-providers",
		"POST /api/login-providers",
		"GET /api/login-providers/{id}",
		"PATCH /api/login-providers/{id}",
		"DELETE /api/login-providers/{id}",
		"POST /api/login-providers/{id}/credentials",
		"DELETE /api/login-providers/{id}/credentials",
		"POST /api/login-providers/{id}/test",
		"POST /api/login-providers/{id}/setup-link",
		"GET /api/login-providers/{id}/members",
		"GET /api/login-providers/{id}/picks",
		"POST /api/login-providers/{id}/picks",
		"POST /api/login-providers/{id}/picks/{subject}/message",
		"DELETE /api/login-providers/{id}/picks/{subject}",
		"GET /api/login-providers/{id}/announcement",
		"GET /api/login-providers/{id}/usergroups",
		"GET /api/web/login-setup/{token}",
		"POST /api/web/login-setup/{token}",
		"POST /api/auth/browser-sign-in",
		"POST /api/auth/browser-sign-in/cancel",
		"POST /api/auth/browser-sign-in/poll",
		"POST /api/shares/{id}/open",
		"GET /api/shared-with-me",
		"GET /api/shared-with-me/changes",
		"GET /api/people",
		"GET /api/shares/{id}/people",
		"POST /api/shares/{id}/people",
		"PATCH /api/shares/{id}/people/{kind}/{name}",
		"DELETE /api/shares/{id}/people/{kind}/{name}",
		"GET /api/shares/{id}/history",
		"GET /api/groups",
		"POST /api/groups",
		"GET /api/groups/{id}",
		"PATCH /api/groups/{id}",
		"DELETE /api/groups/{id}",
		"PUT /api/groups/{id}/members/{name}",
		"DELETE /api/groups/{id}/members/{name}",
		"POST /api/groups/{id}/sync",
		"POST /api/shares/{id}/owner",
		"GET /api/users/{name}/shares",
		"GET /login/{id}/start",
		"GET /login/{id}/callback",
	} {
		method, pattern, _ := strings.Cut(route, " ")
		body := ""
		if method != "GET" && method != "DELETE" {
			body = `{}`
		}
		for _, tok := range []string{testToken, bob} {
			rec := doReqBare(t, h, method, fill.Replace(pattern), tok, body)
			if rec.Code == http.StatusNotFound && strings.Contains(rec.Body.String(), "teams-off") {
				t.Errorf("%s = %d %s, want anything but 404 teams-off", route, rec.Code, rec.Body)
			}
			// A route that is served answers otherwise than a path never
			// registered under the same prefix does.
			never := "/api/no-such-route"
			if !strings.HasPrefix(pattern, "/api/") {
				never = "/login/no-such-route/x"
			}
			unknown := doReqBare(t, h, method, never, tok, body)
			if rec.Code == unknown.Code && rec.Body.String() == unknown.Body.String() {
				t.Errorf("%s = %d %s, the answer of a path never registered", route, rec.Code, rec.Body)
			}
		}
	}
	// No route takes a POST there: it answers as a path never registered.
	unknown := doReqBare(t, h, "POST", "/api/server/no-such-route", testToken, `{"on":true}`)
	if rec := doReqBare(t, h, "POST", "/api/server/teams", testToken, `{"on":true}`); rec.Code != unknown.Code || rec.Code < 400 {
		t.Errorf("POST /api/server/teams = %d %s, want %d as an unknown path", rec.Code, rec.Body, unknown.Code)
	}
	rec := doReqBare(t, h, "GET", "/api/server/settings", testToken, "")
	var settings map[string]json.RawMessage
	unmarshal(t, rec, &settings)
	if rec.Code != http.StatusOK {
		t.Fatalf("settings = %d %s", rec.Code, rec.Body)
	}
	if _, ok := settings["teams"]; ok {
		t.Errorf("settings carry teams: %s", rec.Body)
	}
}
