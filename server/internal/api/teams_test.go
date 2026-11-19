package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func postTeamsAsAdmin(t *testing.T, h http.Handler, on bool, extra string) *httptest.ResponseRecorder {
	t.Helper()
	body := fmt.Sprintf(`{"on":%v%s,"currentPassword":%q%s}`, on, extra, testAdminPassword, seededAdminTOTP(t))
	return doReq(t, h, "POST", "/api/server/teams", testToken, body)
}

func settingsTeams(t *testing.T, h http.Handler) bool {
	t.Helper()
	rec := doReq(t, h, "GET", "/api/server/settings", testToken, "")
	var out map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("GET /api/server/settings = %d %s", rec.Code, rec.Body)
	}
	raw, ok := out["teams"]
	if !ok {
		t.Fatalf("the settings answer has no teams: %s", rec.Body)
	}
	return string(raw) == "true"
}

func TestTeamsNeedsAnAdminAndTheStepUp(t *testing.T) {
	h, b := newTestAPIBackend(t)
	user := seedUser(t, b.DB, "alice")
	if rec := doReq(t, h, "POST", "/api/server/teams", user, `{"on":true,"currentPassword":"alice-pw"}`); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"admin only"`) {
		t.Fatalf("a user turning Teams on = %d %s, want 403 admin only", rec.Code, rec.Body)
	}
	rec := doReq(t, h, "POST", "/api/server/teams", testToken, `{"on":true}`)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"step-up-required"`) {
		t.Fatalf("an admin without the step-up = %d %s, want 403 step-up-required", rec.Code, rec.Body)
	}
	rec = doReq(t, h, "POST", "/api/server/teams", testToken, `{"on":true,"currentPassword":"wrong"}`)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"wrong-password"`) {
		t.Fatalf("a wrong password = %d %s, want 401 wrong-password", rec.Code, rec.Body)
	}
	if on, _ := b.DB.TeamsOn(); on {
		t.Fatal("a refused call turned Teams on")
	}
}

func TestTurningTeamsOnAndOffOverTheApi(t *testing.T) {
	h, b := newTestAPIBackend(t)
	seedUser(t, b.DB, "alice")
	seedUser(t, b.DB, "bob")
	if settingsTeams(t, h) {
		t.Fatal("a new server has Teams on")
	}
	if rec := postTeamsAsAdmin(t, h, true, `,"everyone":false,"team":["alice"]`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"teams":true`) {
		t.Fatalf("turning Teams on = %d %s, want 200 with teams true", rec.Code, rec.Body)
	}
	if !settingsTeams(t, h) {
		t.Fatal("the settings answer reads Teams off after turning it on")
	}
	if rec := postTeamsAsAdmin(t, h, false, `,"team":["alice"]`); rec.Code != http.StatusBadRequest {
		t.Fatalf("off with a team = %d %s, want 400", rec.Code, rec.Body)
	}
	if rec := postTeamsAsAdmin(t, h, false, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"teams":false`) {
		t.Fatalf("turning Teams off = %d %s, want 200 with teams false", rec.Code, rec.Body)
	}
	if settingsTeams(t, h) {
		t.Fatal("the settings answer reads Teams on after turning it off")
	}
	if rec := doReq(t, h, "POST", "/api/server/teams", testToken, `{"currentPassword":"x"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("a body without on = %d %s, want 400", rec.Code, rec.Body)
	}
}

func TestTeamsOffOverTheApiIsRefusedWhileAProviderIsOn(t *testing.T) {
	dir := t.TempDir()
	b := testBackendAt(t, dir)
	h := New(b, "2.0.0", testDomain(t), nil)
	if rec := postTeamsAsAdmin(t, h, true, `,"everyone":true`); rec.Code != http.StatusOK {
		t.Fatalf("turning Teams on = %d %s", rec.Code, rec.Body)
	}
	execRaw(t, dir, `INSERT INTO login_providers (id, kind, label, issuer, default_quota_bytes, enabled, created_at)
		VALUES ('p1', 'slack', 'Slack', 'https://slack.com', 0, 1, 1)`)
	if rec := doReq(t, h, "POST", "/api/server/teams", testToken, `{"on":false}`); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"provider-on"`) {
		t.Fatalf("with no step-up = %d %s, want 409 provider-on before the step-up", rec.Code, rec.Body)
	}
	rec := postTeamsAsAdmin(t, h, false, "")
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"provider-on"`) {
		t.Fatalf("turning Teams off with a provider on = %d %s, want 409 provider-on", rec.Code, rec.Body)
	}
	if !settingsTeams(t, h) {
		t.Fatal("a refused call turned Teams off")
	}
}

func TestTheTeamsGateAnswersNotFoundWhileOff(t *testing.T) {
	b := testBackend(t)
	hd := newHandler(b, "2.0.0", testDomain(t), nil, Deployment{})
	stub := hd.teamsOn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	probe := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		stub.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
		return rec
	}
	rec := probe()
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"code":"teams-off"`) {
		t.Fatalf("the gate with Teams off = %d %s, want 404 teams-off", rec.Code, rec.Body)
	}
	if err := b.DB.TurnTeamsOn(false, nil, "admin", time.Now()); err != nil {
		t.Fatal(err)
	}
	if rec := probe(); rec.Code != http.StatusTeapot {
		t.Fatalf("the gate with Teams on = %d, want the stub's 418", rec.Code)
	}
	if err := b.DB.Close(); err != nil {
		t.Fatal(err)
	}
	if rec := probe(); rec.Code != http.StatusNotFound {
		t.Fatalf("the gate with an unreadable setting = %d, want 404 (closed)", rec.Code)
	}
}

func TestAnUnknownAccountIsRefusedBeforeTheStepUp(t *testing.T) {
	h, b := newTestAPIBackend(t)
	rec := doReq(t, h, "POST", "/api/server/teams", testToken, `{"on":true,"team":["nobody"]}`)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"user-not-found"`) || !strings.Contains(rec.Body.String(), "nobody") {
		t.Fatalf("an unknown account with no step-up = %d %s, want 404 user-not-found naming it", rec.Code, rec.Body)
	}
	if on, _ := b.DB.TeamsOn(); on {
		t.Fatal("Teams is on after a refused call")
	}
}

func TestAMalformedTeamsBodyIsRefusedAsTheSettingsRouteRefusesIt(t *testing.T) {
	h, _ := newTestAPIBackend(t)
	for _, body := range []string{`{"on":true,"bogus":1}`, `not json`, `{"on":"yes"}`, `{}`} {
		rec := doReq(t, h, "POST", "/api/server/teams", testToken, body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"invalid"`) {
			t.Errorf("body %s = %d %s, want 400 invalid", body, rec.Code, rec.Body)
		}
	}
}
