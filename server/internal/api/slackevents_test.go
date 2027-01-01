package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login/slacktest"
	"hyperdrop/server/internal/metadb"
)

const testSigningSecret = "test-slack-signing-secret-123456"

func slackEventFixture(t *testing.T) (setupFixture, string) {
	t.Helper()
	s := newSetupFixture(t)
	p := s.create(t)
	if p.SlackEventsURL != "https://"+webAppHost+"/login/"+p.ID+"/slack-events" {
		t.Fatalf("events URL %q", p.SlackEventsURL)
	}
	body := strings.Replace(credsBody(t), "{", `{"slackSigningSecret":"`+testSigningSecret+`",`, 1)
	rec := s.admin(t, "POST", providerPath(p.ID, "/credentials"), body)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), testSigningSecret) || !strings.Contains(rec.Body.String(), `"hasSlackSigningSecret":true`) {
		t.Fatal("expected saved, redacted signing secret")
	}
	if _, err := s.f.db.SetProviderEnabled(p.ID, true, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	bindTo(t, s.f, p.ID, "alice", anna.ID)
	return s, p.ID
}

func sendSlackEvent(t *testing.T, s setupFixture, id, body, secret string, when time.Time, want int) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", "/login/"+id+"/slack-events", strings.NewReader(body))
	r.Host = webAppHost
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	stamp := strconv.FormatInt(when.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "v0:%s:%s", stamp, body)
	r.Header.Set("X-Slack-Request-Timestamp", stamp)
	r.Header.Set("X-Slack-Signature", fmt.Sprintf("v0=%x", mac.Sum(nil)))
	rec := httptest.NewRecorder()
	s.f.h.ServeHTTP(rec, r)
	if rec.Code != want {
		t.Fatalf("event answered %d, want %d", rec.Code, want)
	}
	return rec
}

const userChanged = `{"type":"event_callback","team_id":"T1","api_app_id":"A1","event_id":"Ev1","event":{"type":"user_change","user":{"id":"U1","deleted":true}}}`

func TestSlackEventRequiresSignedCurrentDeliveryAndBoundWorkspace(t *testing.T) {
	s, id := slackEventFixture(t)
	now := time.Now()
	challenge := `{"type":"url_verification","challenge":"verify-this"}`
	rec := sendSlackEvent(t, s, id, challenge, testSigningSecret, now, 200)
	if !strings.Contains(rec.Body.String(), `"challenge":"verify-this"`) {
		t.Fatal("URL verification failed")
	}
	sendSlackEvent(t, s, id, challenge, slacktest.ClientSecret, now, 401)
	sendSlackEvent(t, s, id, userChanged, testSigningSecret, now.Add(-6*time.Minute), 401)
	sendSlackEvent(t, s, id, userChanged, testSigningSecret, now.Add(6*time.Minute), 401)
	sendSlackEvent(t, s, id, strings.Replace(userChanged, "T1", "T2", 1), testSigningSecret, now, 403)
	sendSlackEvent(t, s, id, strings.Replace(userChanged, "U1", "U2", 1), testSigningSecret, now, 200)
	sendSlackEvent(t, s, id, strings.Replace(userChanged, "user_change", "team_join", 1), testSigningSecret, now, 200)
	if s.f.hd.processSlackCheck(context.Background()) {
		t.Fatal("unexpected queued work")
	}
	// Signed payload claims deletion, but Slack still calls Alice a member.
	sendSlackEvent(t, s, id, userChanged, testSigningSecret, now, 200)
	if !s.f.hd.processSlackCheck(context.Background()) || meCode(t, s.f, s.f.aliceDevice) != 200 {
		t.Fatal("trusted the event instead of the directory")
	}
	sendSlackEvent(t, s, id, userChanged, testSigningSecret, now, 200)
	if s.f.hd.processSlackCheck(context.Background()) {
		t.Fatal("duplicate event was processed twice")
	}
	if _, err := s.f.db.ClearProviderCredentials(id, time.Now()); err != nil {
		t.Fatal(err)
	}
	sendSlackEvent(t, s, id, challenge, testSigningSecret, now, 401)
}

func TestSlackEventRevokesWebAndDeviceAndKeepsShares(t *testing.T) {
	s, id := slackEventFixture(t)
	f := s.f
	_, session, err := f.db.MintWebSessionForIdentity(metadb.IdentitySignIn{ProviderID: id, Subject: anna.ID, Username: "alice", Label: webSignInLabelPrefix + "test"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec := doReq(t, f.h, "POST", "/api/shares", f.aliceDevice, `{"name":"report"}`)
	var share struct{ ID string }
	unmarshal(t, rec, &share)
	slug := uploadGetSlugAs(t, f.h, f.aliceDevice, share.ID, "a.txt", "hello")
	// Start the real consumer after delivery, with no periodic pass.
	gone := anna
	gone.Deleted = true
	s.fake.AddUser(gone)
	sendSlackEvent(t, s, id, userChanged, testSigningSecret, time.Now(), 200)
	f.hd.startSlackEvents()
	defer f.hd.slackEvents.stop()
	waitFor := func(want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if identityOf(t, f, id, anna.ID).LastCheck == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("event did not record %s", want)
	}
	waitFor("deactivated")
	check := func() {
		t.Helper()
		if meCode(t, f, f.aliceDevice) != 401 || f.req(t, "GET", "/api/me", session, "").Code != 401 {
			t.Fatal("revoked session still usable")
		}
	}
	check()
	r := httptest.NewRequest("GET", "/download/"+share.ID+"/"+slug, nil)
	r.Host = ShareHost(webAppHost)
	pub := httptest.NewRecorder()
	f.h.ServeHTTP(pub, r)
	if pub.Code != http.StatusOK || pub.Body.String() != "hello" {
		t.Fatal("share lost")
	}
	s.fake.AddUser(anna)
	sendSlackEvent(t, s, id, strings.Replace(userChanged, "Ev1", "Ev2", 1), testSigningSecret, time.Now(), 200)
	waitFor("member")
	check()
}

func TestSlackEventRetriesDirectoryOutage(t *testing.T) {
	s, id := slackEventFixture(t)
	s.fake.Down(true)
	sendSlackEvent(t, s, id, userChanged, testSigningSecret, time.Now(), 200)
	if !s.f.hd.processSlackCheck(context.Background()) || meCode(t, s.f, s.f.aliceDevice) != 200 {
		t.Fatal("outage signed someone out")
	}
	if _, due, err := s.f.db.NextSlackCheck(time.Now()); err != nil || due {
		t.Fatal("retry had no backoff")
	}
	if _, due, err := s.f.db.NextSlackCheck(time.Now().Add(2 * time.Minute)); err != nil || !due {
		t.Fatal("retry lost")
	}
}

func TestSlackEventMissingPersonRequiresHomeWorkspace(t *testing.T) {
	s, id := slackEventFixture(t)
	f := s.f
	token := seedUser(t, f.db, "bobby")
	bindTo(t, f, id, "bobby", "UGONE")
	other := slacktest.New(t)
	other.SetTeam("T-OTHER", "Other")
	other.AddUser(anna)
	f.hd.logins = newLoginRegistry(f.db, other.Endpoints())
	body := strings.Replace(userChanged, "U1", "UGONE", 1)
	sendSlackEvent(t, s, id, body, testSigningSecret, time.Now(), 200)
	if !f.hd.processSlackCheck(context.Background()) || meCode(t, f, token) != 200 {
		t.Fatal("another workspace signed someone out")
	}
	if identityOf(t, f, id, "UGONE").LastCheckAt != nil {
		t.Fatal("wrong workspace marked someone as checked")
	}
	f.hd.logins = newLoginRegistry(f.db, s.fake.Endpoints())
	sendSlackEvent(t, s, id, strings.Replace(body, "Ev1", "Ev2", 1), testSigningSecret, time.Now(), 200)
	if !f.hd.processSlackCheck(context.Background()) || meCode(t, f, token) != 401 {
		t.Fatal("confirmed departure did not revoke access")
	}
}

func TestSlackEventHonorsRateLimit(t *testing.T) {
	s, id := slackEventFixture(t)
	s.fake.RateLimit("users.info", 1, 3*time.Minute)
	now := time.Now()
	sendSlackEvent(t, s, id, userChanged, testSigningSecret, now, 200)
	if !s.f.hd.processSlackCheck(context.Background()) || s.f.hd.slackEvents.pauseUntil.Before(now.Add(3*time.Minute)) {
		t.Fatal("worker did not respect Retry-After")
	}
	if _, ok, err := s.f.db.NextSlackCheck(now.Add(2 * time.Minute)); err != nil || ok {
		t.Fatal("limited check due too soon")
	}
	if _, ok, err := s.f.db.NextSlackCheck(now.Add(4 * time.Minute)); err != nil || !ok {
		t.Fatal("limited check lost")
	}
}

func TestSlackEventKeyReplacement(t *testing.T) {
	s, id := slackEventFixture(t)
	challenge := `{"type":"url_verification","challenge":"test"}`
	replace := func(secret string, want int) {
		t.Helper()
		body := credsBody(t)
		if secret != "" {
			body = strings.Replace(body, "{", `{"slackSigningSecret":"`+secret+`",`, 1)
		}
		if rec := s.admin(t, "POST", providerPath(id, "/credentials"), body); rec.Code != want {
			t.Fatalf("unexpected save status %d", rec.Code)
		}
	}
	replace("short", 400)
	sendSlackEvent(t, s, id, challenge, testSigningSecret, time.Now(), 200)
	const updated = "replacement-slack-signing-key"
	replace(updated, 200)
	sendSlackEvent(t, s, id, challenge, testSigningSecret, time.Now(), 401)
	sendSlackEvent(t, s, id, challenge, updated, time.Now(), 200)
	replace("", 200)
	sendSlackEvent(t, s, id, challenge, updated, time.Now(), 401)
	if p := s.stored(t, id); !p.Enabled || p.HasSlackSigningSecret {
		t.Fatal("omitting the key should leave scheduled checks enabled")
	}
}

func TestSlackEventDelegatedCredentials(t *testing.T) {
	s := newSetupFixture(t)
	id := s.create(t).ID
	raw := s.mintSetupLink(t, id)
	path := "/api/web/login-setup/" + raw
	info := s.f.req(t, "GET", path, "", "")
	if !strings.Contains(info.Body.String(), "/login/"+id+"/slack-events") {
		t.Fatal("missing request URL")
	}
	body := fmt.Sprintf(`{"clientId":%q,"clientSecret":%q,"rosterToken":%q,"slackSigningSecret":%q}`, slacktest.ClientID, slacktest.ClientSecret, slacktest.BotToken, testSigningSecret)
	rec := s.f.req(t, "POST", path, "", body)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), testSigningSecret) {
		t.Fatalf("delegation %d", rec.Code)
	}
	challenge := `{"type":"url_verification","challenge":"ok"}`
	sendSlackEvent(t, s, id, challenge, testSigningSecret, time.Now(), 401)
	list := s.admin(t, "GET", "/api/login-providers", "")
	if strings.Contains(list.Body.String(), testSigningSecret) || !strings.Contains(list.Body.String(), `"hasSlackSigningSecret":true`) {
		t.Fatal("expected only the pending secret flag")
	}
	rec = s.admin(t, "POST", providerPath(id, "/credentials"), `{"confirmPending":true`+adminStepUp(t)+`}`)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), testSigningSecret) {
		t.Fatal("confirmation failed")
	}
	sendSlackEvent(t, s, id, challenge, testSigningSecret, time.Now(), 200)
	bindTo(t, s.f, id, "alice", anna.ID)
	sendSlackEvent(t, s, id, userChanged, testSigningSecret, time.Now(), 200)
	if s.f.hd.processSlackCheck(context.Background()) {
		t.Fatal("disabled login queued a check")
	}
}
