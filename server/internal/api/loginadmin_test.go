package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/login/slacktest"
	"hyperdrop/server/internal/metadb"
)

// setupFixture is a server on webAppHost serving the web client, its
// company logins reaching a fake Slack whose workspace is labelled
// providerLabel and knows anna, bob, the guest, a bot and boss.
type setupFixture struct {
	f    webFixture
	fake *slacktest.Fake
}

var slackBot = slacktest.User{ID: "UBOT1", TeamID: slacktest.Team, Name: "deploybot", IsBot: true}

func newSetupFixture(t *testing.T) setupFixture {
	t.Helper()
	return newSetupFixtureOn(t, newWebFixture(t, true))
}

func newSetupFixtureOn(t *testing.T, f webFixture) setupFixture {
	t.Helper()
	fake := slacktest.New(t)
	fake.SetTeam(slacktest.Team, providerLabel)
	for _, u := range []slacktest.User{anna, bob, guest, slackBot, boss} {
		fake.AddUser(u)
	}
	f.hd.logins = newLoginRegistry(f.db, fake.Endpoints())
	if err := f.db.SetWhoSeesWhom(metadb.WhoGroup, time.Now()); err != nil {
		t.Fatal(err)
	}
	return setupFixture{f: f, fake: fake}
}

// admin is a request from the seeded admin's device token.
func (s setupFixture) admin(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	return doReq(t, s.f.h, method, path, testToken, body)
}

// providerPath is the admin route of the login id, with rest appended.
func providerPath(id, rest string) string { return "/api/login-providers/" + id + rest }

// create sets a company login up over the API and answers its record.
func (s setupFixture) create(t *testing.T) providerOut {
	t.Helper()
	rec := s.admin(t, "POST", "/api/login-providers", `{"kind":"slack","defaultQuotaBytes":1073741824}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s, want 201", rec.Code, rec.Body)
	}
	var p providerOut
	unmarshal(t, rec, &p)
	return p
}

// credsBody is the three values the fake's app holds, with the admin's
// step-up.
func credsBody(t *testing.T) string {
	return `{"clientId":"` + slacktest.ClientID + `","clientSecret":"` + slacktest.ClientSecret +
		`","rosterToken":"` + slacktest.BotToken + `"` + adminStepUp(t) + `}`
}

// configured creates a login and saves the fake's credentials.
func (s setupFixture) configured(t *testing.T) string {
	t.Helper()
	id := s.create(t).ID
	if rec := s.admin(t, "POST", providerPath(id, "/credentials"), credsBody(t)); rec.Code != http.StatusOK {
		t.Fatalf("credentials = %d %s", rec.Code, rec.Body)
	}
	return id
}

// enabled is configured, and the login turned on.
func (s setupFixture) enabled(t *testing.T) string {
	t.Helper()
	id := s.configured(t)
	if rec := s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":true,`+stepUpOnly(t)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("turning on = %d %s", rec.Code, rec.Body)
	}
	return id
}

func (s setupFixture) stored(t *testing.T, id string) metadb.LoginProvider {
	t.Helper()
	p, err := s.f.db.LoginProvider(id)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// noSecretIn fails t when the answer carries one of the fake's secrets.
func noSecretIn(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	for _, secret := range []string{slacktest.ClientSecret, slacktest.BotToken} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("%s carries a secret: %s", what, rec.Body)
		}
	}
}

func TestSetupRefusedWithoutADomain(t *testing.T) {
	s := newSetupFixtureOn(t, newWebFixture(t, false))
	rec := s.admin(t, "POST", "/api/login-providers", `{"kind":"slack","defaultQuotaBytes":0}`)
	wantRefusal(t, "a setup on a server without a domain", rec, http.StatusConflict, "provider-not-ready")
	if !strings.Contains(rec.Body.String(), `"reason":"domain"`) {
		t.Fatalf("the refusal names no reason: %s", rec.Body)
	}
	if list, _ := s.f.db.LoginProviders(); len(list) != 0 {
		t.Fatalf("a login was stored: %+v", list)
	}
}

func TestSetupRefusedWithTheWebClientOff(t *testing.T) {
	s := newSetupFixture(t)
	if err := s.f.hd.setWebSwitch(false); err != nil {
		t.Fatal(err)
	}
	rec := s.admin(t, "POST", "/api/login-providers", `{"kind":"slack","defaultQuotaBytes":0}`)
	wantRefusal(t, "a setup with the web client off", rec, http.StatusConflict, "provider-not-ready")
	if !strings.Contains(rec.Body.String(), `"reason":"web"`) {
		t.Fatalf("the refusal names no reason: %s", rec.Body)
	}
	if list, _ := s.f.db.LoginProviders(); len(list) != 0 {
		t.Fatalf("a login was stored: %+v", list)
	}
}

func TestTheManifestNamesTheRedirectURL(t *testing.T) {
	s := newSetupFixture(t)
	p := s.create(t)
	redirect := "https://" + webAppHost + "/login/" + p.ID + "/callback"
	if p.RedirectURL != redirect {
		t.Fatalf("redirectURL = %q, want %q", p.RedirectURL, redirect)
	}
	for _, line := range []string{
		"display_information:\n  name: \"HyperDrop (" + webAppHost + ")\"\n",
		"  bot_user:\n    display_name: HyperDrop\n",
		"    messages_tab_enabled: true\n",
		"    messages_tab_read_only_enabled: true\n",
		"  redirect_urls:\n    - \"" + redirect + "\"\n",
		"    user:\n      - openid\n      - email\n      - profile\n",
		"    bot:\n      - users:read\n      - users:read.email\n      - chat:write\n",
		"settings:\n  org_deploy_enabled: true\n",
	} {
		if !strings.Contains(p.Manifest, line) {
			t.Errorf("the manifest lacks %q:\n%s", line, p.Manifest)
		}
	}
	const prefix = "https://api.slack.com/apps?new_app=1&manifest_yaml="
	if !strings.HasPrefix(p.CreateAppURL, prefix) {
		t.Fatalf("createAppURL = %q", p.CreateAppURL)
	}
	u, err := url.Parse(p.CreateAppURL)
	if err != nil || u.Query().Get("manifest_yaml") != p.Manifest {
		t.Fatalf("createAppURL does not carry the manifest: %v", err)
	}
	var got providerOut
	unmarshal(t, s.admin(t, "GET", providerPath(p.ID, ""), ""), &got)
	if got.Manifest != p.Manifest || got.RedirectURL != redirect {
		t.Fatalf("GET answers another manifest: %+v", got)
	}
	var list struct {
		Providers []providerOut `json:"providers"`
	}
	unmarshal(t, s.admin(t, "GET", "/api/login-providers", ""), &list)
	if len(list.Providers) != 1 || list.Providers[0].ID != p.ID {
		t.Fatalf("list = %+v", list)
	}
}

// Slack requires team:read for team.info during setup, even on a single workspace.
func TestSlackManifestBotScopes(t *testing.T) {
	m := slackManifest(webAppHost, "https://"+webAppHost+"/login/p1/callback")
	const bot = "    bot:\n      - users:read\n      - users:read.email\n      - chat:write\n      - usergroups:read\n      - team:read\n"
	if !strings.Contains(m, bot) {
		t.Fatalf("the manifest's bot scopes are not %q:\n%s", bot, m)
	}
	for _, scope := range slacktest.DefaultScopes {
		if strings.Count(m, "      - "+scope+"\n") != 1 {
			t.Fatalf("the manifest must name %s exactly once:\n%s", scope, m)
		}
	}
}

func TestSlackSetupWithoutTeamRead(t *testing.T) {
	s := newSetupFixture(t)
	id := s.create(t).ID
	s.fake.SetScopes("users:read", "users:read.email", "chat:write", "usergroups:read")
	rec := s.admin(t, "POST", providerPath(id, "/credentials"), credsBody(t))
	wantRefusal(t, "Slack app without team:read", rec, http.StatusBadRequest, "invalid")
	for _, hint := range []string{"team:read", "Bot Token Scopes", "reinstall"} {
		if !strings.Contains(rec.Body.String(), hint) {
			t.Errorf("missing %q in %s", hint, rec.Body)
		}
	}
	var p providerOut
	unmarshal(t, s.admin(t, "GET", providerPath(id, ""), ""), &p)
	if p.HasCredentials || p.Enabled {
		t.Fatal("an unverified Slack login must stay unconfigured and off")
	}
}

// Slack's PKCE turns the app into a public client for good, so the
// manifest never asks for it.
func TestManifestLeavesPKCEOff(t *testing.T) {
	s := newSetupFixture(t)
	if p := s.create(t); strings.Contains(strings.ToLower(p.Manifest), "pkce") {
		t.Fatalf("the manifest names PKCE:\n%s", p.Manifest)
	}
}

func TestASecondLoginIsRefused(t *testing.T) {
	s := newSetupFixture(t)
	s.create(t)
	rec := s.admin(t, "POST", "/api/login-providers", `{"kind":"slack","defaultQuotaBytes":0}`)
	wantRefusal(t, "a second login", rec, http.StatusConflict, "provider-exists")
	rec = s.admin(t, "POST", "/api/login-providers", `{"kind":"other","defaultQuotaBytes":0}`)
	wantRefusal(t, "an unknown kind", rec, http.StatusBadRequest, "invalid")
}

// A create naming no kind this server runs is told every kind the table holds.
func TestAnUnknownKindIsToldTheKinds(t *testing.T) {
	s := newSetupFixture(t)
	rec := s.admin(t, "POST", "/api/login-providers", `{"kind":"other","defaultQuotaBytes":0}`)
	wantRefusal(t, "an unknown kind", rec, http.StatusBadRequest, "invalid")
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	want := `expected {"kind": "authentik" | "google" | "keycloak" | "microsoft" | "oidc" | "okta" | "saml" | "slack", "defaultQuotaBytes": <bytes, 0 for no limit>}`
	if body.Error != want {
		t.Fatalf("message = %q, want %q", body.Error, want)
	}
	for kind := range loginKinds {
		if !strings.Contains(body.Error, `"`+kind+`"`) {
			t.Errorf("the message leaves out %q", kind)
		}
	}
}

func TestCredentialsNeedTheStepUp(t *testing.T) {
	s := newSetupFixture(t)
	id := s.create(t).ID
	plain := `{"clientId":"` + slacktest.ClientID + `","clientSecret":"` + slacktest.ClientSecret + `","rosterToken":"` + slacktest.BotToken + `"`
	wantRefusal(t, "credentials without the step-up", s.admin(t, "POST", providerPath(id, "/credentials"), plain+`}`),
		http.StatusForbidden, "step-up-required")
	wantRefusal(t, "credentials with a wrong password", s.admin(t, "POST", providerPath(id, "/credentials"), plain+`,"currentPassword":"wrong-pw"}`),
		http.StatusUnauthorized, "wrong-password")
	if p := s.stored(t, id); p.HasCredentials {
		t.Fatal("credentials were stored without the step-up")
	}
	rec := s.admin(t, "POST", providerPath(id, "/credentials"), credsBody(t))
	if rec.Code != http.StatusOK {
		t.Fatalf("credentials with the step-up = %d %s", rec.Code, rec.Body)
	}
	noSecretIn(t, "the credentials answer", rec)
	var out credentialsOut
	unmarshal(t, rec, &out)
	if !out.Saved || out.Workspace.Name != providerLabel || out.Provider == nil || out.Provider.Label != providerLabel {
		t.Fatalf("credentials answer = %+v", out)
	}
	p := s.stored(t, id)
	if !p.HasCredentials || p.ClientID != slacktest.ClientID || p.Label != providerLabel ||
		len(p.Tenants) != 1 || p.Tenants[0].ID != slacktest.Team || p.RedirectURL != "https://"+webAppHost+"/login/"+id+"/callback" {
		t.Fatalf("stored = %+v", p)
	}
	noSecretIn(t, "GET of the login", s.admin(t, "GET", providerPath(id, ""), ""))
	noSecretIn(t, "the list of logins", s.admin(t, "GET", "/api/login-providers", ""))

	wantRefusal(t, "clearing without the step-up", s.admin(t, "DELETE", providerPath(id, "/credentials"), `{}`),
		http.StatusForbidden, "step-up-required")
	rec = s.admin(t, "DELETE", providerPath(id, "/credentials"), `{"currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"signedOut":0`) {
		t.Fatalf("clearing = %d %s, want 200 signedOut 0", rec.Code, rec.Body)
	}
	if p := s.stored(t, id); p.HasCredentials {
		t.Fatal("the credentials stayed")
	}
}

// A token Slack refuses is a 400 before the step-up is checked, so it
// spends no code and stores nothing; Slack not answering is
// provider-unavailable.
func TestCredentialsAreVerifiedBeforeSaving(t *testing.T) {
	s := newSetupFixture(t)
	id := s.create(t).ID
	code := seededAdminCode(t)
	body := func(token string) string {
		return `{"clientId":"` + slacktest.ClientID + `","clientSecret":"` + slacktest.ClientSecret + `","rosterToken":"` + token +
			`","currentPassword":"` + testAdminPassword + `","totp":"` + code + `"}`
	}
	wantRefusal(t, "a wrong bot token", s.admin(t, "POST", providerPath(id, "/credentials"), body("xoxb-wrong")),
		http.StatusBadRequest, "invalid")
	s.fake.Down(true)
	wantRefusal(t, "credentials while Slack is down", s.admin(t, "POST", providerPath(id, "/credentials"), body(slacktest.BotToken)),
		http.StatusServiceUnavailable, "provider-unavailable")
	s.fake.Down(false)
	if p := s.stored(t, id); p.HasCredentials || p.Label != "" || len(p.Tenants) != 0 {
		t.Fatalf("refused credentials were stored: %+v", p)
	}
	if rec := s.admin(t, "POST", providerPath(id, "/credentials"), body(slacktest.BotToken)); rec.Code != http.StatusOK {
		t.Fatalf("the right token with the code the refusals were sent = %d %s, want 200", rec.Code, rec.Body)
	}
}

func TestEnterpriseNeedsATickedWorkspace(t *testing.T) {
	s := newSetupFixture(t)
	s.fake.SetTeam("E1", "Fake Org")
	s.fake.SetTeam("T2", "Second Workspace")
	s.fake.SetEnterprise("E1", slacktest.Team, "T2", "T3")
	id := s.create(t).ID
	plain := `{"clientId":"` + slacktest.ClientID + `","clientSecret":"` + slacktest.ClientSecret + `","rosterToken":"` + slacktest.BotToken + `"`

	rec := s.admin(t, "POST", providerPath(id, "/credentials"), plain+adminStepUp(t)+`}`)
	var out credentialsOut
	unmarshal(t, rec, &out)
	if rec.Code != http.StatusOK || out.Saved || len(out.Choices) != 3 || out.Workspace.EnterpriseID != "E1" {
		t.Fatalf("an organisation's credentials without a tick = %d %s, want 200 with the choices, saved false", rec.Code, rec.Body)
	}
	if p := s.stored(t, id); p.HasCredentials {
		t.Fatal("an organisation's credentials were saved without a ticked workspace")
	}
	wantRefusal(t, "a workspace outside the choices", s.admin(t, "POST", providerPath(id, "/credentials"),
		plain+`,"tenants":["T9"]`+adminStepUp(t)+`}`), http.StatusBadRequest, "invalid")
	wantRefusal(t, "a workspace team.info does not answer", s.admin(t, "POST", providerPath(id, "/credentials"),
		plain+`,"tenants":["T3"]`+adminStepUp(t)+`}`), http.StatusBadRequest, "invalid")
	if p := s.stored(t, id); p.HasCredentials {
		t.Fatal("a refused tick saved the credentials")
	}
	rec = s.admin(t, "POST", providerPath(id, "/credentials"), plain+`,"tenants":["T2"]`+adminStepUp(t)+`}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("a ticked workspace = %d %s", rec.Code, rec.Body)
	}
	p := s.stored(t, id)
	if !p.HasCredentials || p.EnterpriseID != "E1" || len(p.Tenants) != 1 || p.Tenants[0] != (metadb.LoginTenant{ID: "T2", Label: "Second Workspace"}) {
		t.Fatalf("stored = %+v", p)
	}
	// The ticked set changes with the stored credentials alone.
	rec = s.admin(t, "POST", providerPath(id, "/credentials"), `{"tenants":["`+slacktest.Team+`","T2"]`+adminStepUp(t)+`}`)
	if rec.Code != http.StatusOK || len(s.stored(t, id).Tenants) != 2 {
		t.Fatalf("ticking another workspace = %d %s, tenants %+v", rec.Code, rec.Body, s.stored(t, id).Tenants)
	}
}

// mintSetupLink asks for a paste link over the API and answers its raw
// value.
func (s setupFixture) mintSetupLink(t *testing.T, id string) string {
	t.Helper()
	wantRefusal(t, "a setup link without the step-up", s.admin(t, "POST", providerPath(id, "/setup-link"), `{}`),
		http.StatusForbidden, "step-up-required")
	rec := s.admin(t, "POST", providerPath(id, "/setup-link"), `{"currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`)
	var out struct {
		URL     string `json:"url"`
		Request string `json:"request"`
	}
	unmarshal(t, rec, &out)
	prefix := "https://" + webAppHost + "/app/login-setup/"
	if rec.Code != http.StatusOK || !strings.HasPrefix(out.URL, prefix) || !strings.Contains(out.Request, out.URL) {
		t.Fatalf("setup link = %d %s", rec.Code, rec.Body)
	}
	return strings.TrimPrefix(out.URL, prefix)
}

func (s setupFixture) paste(t *testing.T, raw, token string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	return s.f.req(t, "POST", "/api/web/login-setup/"+raw, "", `{"clientId":"`+slacktest.ClientID+`","clientSecret":"`+
		slacktest.ClientSecret+`","rosterToken":"`+token+`"}`, edit...)
}

func TestThePasteLinkStoresPendingOnly(t *testing.T) {
	s := newSetupFixture(t)
	id := s.create(t).ID
	raw := s.mintSetupLink(t, id)
	rec := s.f.req(t, "GET", "/api/web/login-setup/"+raw, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"server":"`+webAppHost+`"`) {
		t.Fatalf("the paste page's read = %d %s", rec.Code, rec.Body)
	}
	wantRefusal(t, "a paste with a wrong token", s.paste(t, raw, "xoxb-wrong"), http.StatusBadRequest, "invalid")
	rec = s.paste(t, raw, slacktest.BotToken)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"workspace":"`+providerLabel+`"`) {
		t.Fatalf("the paste = %d %s", rec.Code, rec.Body)
	}
	noSecretIn(t, "the paste answer", rec)
	p := s.stored(t, id)
	if !p.HasPending || p.HasCredentials || p.Enabled || p.Label != "" {
		t.Fatalf("after the paste = %+v, want pending only", p)
	}
	get := s.admin(t, "GET", providerPath(id, ""), "")
	noSecretIn(t, "GET of a login with pending details", get)
	if !strings.Contains(get.Body.String(), `"hasPending":true`) {
		t.Fatalf("GET = %s", get.Body)
	}
}

func TestPendingNeedsTheAdminsConfirmation(t *testing.T) {
	s := newSetupFixture(t)
	id := s.create(t).ID
	wantRefusal(t, "confirming with nothing pending", s.admin(t, "POST", providerPath(id, "/credentials"),
		`{"confirmPending":true`+adminStepUp(t)+`}`), http.StatusNotFound, "not-found")
	raw := s.mintSetupLink(t, id)
	if rec := s.paste(t, raw, slacktest.BotToken); rec.Code != http.StatusOK {
		t.Fatalf("the paste = %d %s", rec.Code, rec.Body)
	}
	wantRefusal(t, "confirming without the step-up", s.admin(t, "POST", providerPath(id, "/credentials"), `{"confirmPending":true}`),
		http.StatusForbidden, "step-up-required")
	if p := s.stored(t, id); p.HasCredentials || !p.HasPending {
		t.Fatalf("after a refused confirmation = %+v", p)
	}
	rec := s.admin(t, "POST", providerPath(id, "/credentials"), `{"confirmPending":true`+adminStepUp(t)+`}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("confirming = %d %s", rec.Code, rec.Body)
	}
	if p := s.stored(t, id); !p.HasCredentials || p.HasPending || p.Label != providerLabel {
		t.Fatalf("after confirming = %+v", p)
	}
}

func TestAPasteLinkIsOneUse(t *testing.T) {
	s := newSetupFixture(t)
	id := s.create(t).ID
	raw := s.mintSetupLink(t, id)
	if rec := s.paste(t, raw, slacktest.BotToken); rec.Code != http.StatusOK {
		t.Fatalf("the paste = %d %s", rec.Code, rec.Body)
	}
	spentGet := s.f.req(t, "GET", "/api/web/login-setup/"+raw, "", "")
	spentPost := s.paste(t, raw, slacktest.BotToken)
	unknown := s.f.req(t, "GET", "/api/web/login-setup/not-a-link", "", "")
	expiredRaw := s.mintSetupLink(t, id)
	execRaw(t, s.f.dir, `UPDATE login_providers SET setup_link_expires_at = 1`)
	expired := s.f.req(t, "GET", "/api/web/login-setup/"+expiredRaw, "", "")
	for what, rec := range map[string]*httptest.ResponseRecorder{
		"a spent link's read": spentGet, "a spent link's paste": spentPost, "an unknown link": unknown, "an expired link": expired,
	} {
		wantRefusal(t, what, rec, http.StatusGone, "login-expired")
		if rec.Body.String() != unknown.Body.String() {
			t.Fatalf("%s answers %s, an unknown link %s", what, rec.Body, unknown.Body)
		}
		if strings.Contains(rec.Body.String(), raw) {
			t.Fatalf("%s echoes the link", what)
		}
	}
}

// Wrong links count on the address's own lockout, which then refuses even
// a right one.
func TestThePastePageLocksOutAGuessingAddress(t *testing.T) {
	s := newSetupFixture(t)
	id := s.create(t).ID
	raw := s.mintSetupLink(t, id)
	addr := from("198.51.100.40:5000")
	for i := 0; i < pwFailLimit; i++ {
		wantRefusal(t, "a wrong link", s.f.req(t, "GET", "/api/web/login-setup/wrong", "", "", addr), http.StatusGone, "login-expired")
	}
	wantRefusal(t, "a right link from a locked-out address", s.paste(t, raw, slacktest.BotToken, addr),
		http.StatusTooManyRequests, "locked-out")
	if rec := s.paste(t, raw, slacktest.BotToken, from("198.51.100.41:5000")); rec.Code != http.StatusOK {
		t.Fatalf("the link from another address = %d %s", rec.Code, rec.Body)
	}
}

type memberRow struct {
	Subject string `json:"subject"`
	State   string `json:"state"`
	Account string `json:"account"`
}

func (s setupFixture) members(t *testing.T, id, query string) []memberRow {
	t.Helper()
	rec := s.admin(t, "GET", providerPath(id, "/members"+query), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("members = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Members []memberRow `json:"members"`
	}
	unmarshal(t, rec, &out)
	return out.Members
}

func TestMembersHidesGuestsAndBots(t *testing.T) {
	s := newSetupFixture(t)
	id := s.configured(t)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: anna.ID, Username: "alice"}, true, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.f.db.PutPick(metadb.Pick{ProviderID: id, Subject: bob.ID, PickedBy: metadb.DefaultAdminName, PickedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	got := map[string]memberRow{}
	for _, m := range s.members(t, id, "") {
		got[m.Subject] = m
	}
	if len(got) != 3 || got[anna.ID].State != "account" || got[anna.ID].Account != "alice" || got[bob.ID].State != "picked" ||
		got[boss.ID].State != "none" {
		t.Fatalf("members = %+v, want anna (account alice), bob (picked) and boss (none)", got)
	}
	if found := s.members(t, id, "?q=JONES"); len(found) != 1 || found[0].Subject != bob.ID {
		t.Fatalf("a search for bob = %+v", found)
	}
	wantRefusal(t, "members of a workspace the login does not admit", s.admin(t, "GET", providerPath(id, "/members?tenant=T9"), ""),
		http.StatusBadRequest, "invalid")
	s.fake.Down(true)
	wantRefusal(t, "members while Slack is down", s.admin(t, "GET", providerPath(id, "/members"), ""),
		http.StatusServiceUnavailable, "provider-unavailable")
}

type picksOut struct {
	Results     []pickResult `json:"results"`
	NotMessaged []string     `json:"notMessaged"`
	SignInURL   string       `json:"signInURL"`
}

func (s setupFixture) pick(t *testing.T, id, subjects string) picksOut {
	t.Helper()
	rec := s.admin(t, "POST", providerPath(id, "/picks"), `{"subjects":[`+subjects+`],"quotaBytes":5368709120}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("picks = %d %s", rec.Code, rec.Body)
	}
	var out picksOut
	unmarshal(t, rec, &out)
	return out
}

func TestPickWithMessageSendsOneSlackMessage(t *testing.T) {
	s := newSetupFixture(t)
	id := s.enabled(t)
	out := s.pick(t, id, `"`+bob.ID+`"`)
	if len(out.Results) != 1 || out.Results[0].Result != "picked" || out.Results[0].Messaged == nil || !*out.Results[0].Messaged {
		t.Fatalf("pick = %+v", out)
	}
	msgs := s.fake.Messages()
	signIn := "https://" + webAppHost + "/app/sign-in"
	if len(msgs) != 1 || msgs[0].To != bob.ID || !strings.Contains(msgs[0].Text, signIn) || !strings.Contains(msgs[0].Text, bob.RealName) {
		t.Fatalf("messages = %+v, want one to bob with the sign-in address", msgs)
	}
	picks, err := s.f.db.Picks(id)
	if err != nil || len(picks) != 1 || picks[0].QuotaBytes != 5368709120 || picks[0].MessagedAt == nil || picks[0].DisplayName == "" {
		t.Fatalf("picks = %+v, %v", picks, err)
	}
}

func TestPickingSeveralAtOnce(t *testing.T) {
	s := newSetupFixture(t)
	id := s.enabled(t)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: boss.ID, Username: metadb.DefaultAdminName}, false, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	out := s.pick(t, id, `"`+anna.ID+`","`+bob.ID+`","`+guest.ID+`","`+boss.ID+`"`)
	got := map[string]string{}
	for _, r := range out.Results {
		got[r.Subject] = r.Result
	}
	if len(got) != 4 || got[anna.ID] != "picked" || got[bob.ID] != "picked" || got[guest.ID] != "not-a-member" || got[boss.ID] != "has-account" {
		t.Fatalf("results = %+v", out.Results)
	}
	picks, err := s.f.db.Picks(id)
	if err != nil || len(picks) != 2 {
		t.Fatalf("picks = %+v, %v, want anna and bob", picks, err)
	}
	if n := len(s.fake.Messages()); n != 2 {
		t.Fatalf("messages = %d, want 2", n)
	}
	s.fake.Down(true)
	rec := s.admin(t, "POST", providerPath(id, "/picks"), `{"subjects":["`+guest.ID+`"],"quotaBytes":0}`)
	wantRefusal(t, "a pick while Slack is down", rec, http.StatusServiceUnavailable, "provider-unavailable")
}

// The sign-in link always goes with a pick: there is no way to ask for a
// pick without it.
func TestAPickAlwaysMessages(t *testing.T) {
	s := newSetupFixture(t)
	id := s.enabled(t)
	rec := s.admin(t, "POST", providerPath(id, "/picks"), `{"subjects":["`+anna.ID+`"],"quotaBytes":0,"message":false}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a pick asking for no message = %d %s, want 400", rec.Code, rec.Body)
	}
	s.pick(t, id, `"`+anna.ID+`","`+bob.ID+`"`)
	to := map[string]int{}
	for _, m := range s.fake.Messages() {
		to[m.To]++
	}
	if len(to) != 2 || to[anna.ID] != 1 || to[bob.ID] != 1 {
		t.Fatalf("messages = %+v, want one to each", to)
	}
}

func TestAFailedMessageKeepsThePick(t *testing.T) {
	s := newSetupFixture(t)
	id := s.enabled(t)
	s.fake.RefuseMessages("messages_tab_disabled")
	out := s.pick(t, id, `"`+bob.ID+`"`)
	if len(out.Results) != 1 || out.Results[0].Result != "picked" || out.Results[0].Messaged == nil || *out.Results[0].Messaged ||
		len(out.NotMessaged) != 1 || out.NotMessaged[0] != bob.ID || out.SignInURL != "https://"+webAppHost+"/app/sign-in" {
		t.Fatalf("pick = %+v, want bob picked, not messaged", out)
	}
	if p, err := s.f.db.PickOf(id, bob.ID); err != nil || p.MessagedAt != nil {
		t.Fatalf("pick = %+v, %v, want kept and not messaged", p, err)
	}
	again := providerPath(id, "/picks/"+bob.ID+"/message")
	wantRefusal(t, "sending again while Slack refuses", s.admin(t, "POST", again, ""), http.StatusServiceUnavailable, "provider-unavailable")
	s.fake.RefuseMessages("")
	if rec := s.admin(t, "POST", again, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"messaged":true`) {
		t.Fatalf("sending again = %d %s", rec.Code, rec.Body)
	}
	rec := s.admin(t, "POST", again, "")
	wantRefusal(t, "sending again within a minute", rec, http.StatusTooManyRequests, "rate-limited")
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	wantRefusal(t, "sending to someone not picked", s.admin(t, "POST", providerPath(id, "/picks/"+anna.ID+"/message"), ""),
		http.StatusNotFound, "not-found")

	var list struct {
		Picks []struct {
			Subject    string     `json:"subject"`
			MessagedAt *time.Time `json:"messagedAt"`
		} `json:"picks"`
	}
	unmarshal(t, s.admin(t, "GET", providerPath(id, "/picks"), ""), &list)
	if len(list.Picks) != 1 || list.Picks[0].Subject != bob.ID || list.Picks[0].MessagedAt == nil {
		t.Fatalf("picks = %+v", list)
	}
	if rec := s.admin(t, "DELETE", providerPath(id, "/picks/"+bob.ID), ""); rec.Code != http.StatusNoContent {
		t.Fatalf("removing the pick = %d %s", rec.Code, rec.Body)
	}
	if picks, _ := s.f.db.Picks(id); len(picks) != 0 {
		t.Fatalf("picks after the removal = %+v", picks)
	}
}

// A pick whose message claim cannot be written was not sent the link: it
// is answered not messaged, and no message goes.
func TestAPickWhoseClaimFailsIsNotMessaged(t *testing.T) {
	s := newSetupFixture(t)
	id := s.enabled(t)
	execRaw(t, s.f.dir, `CREATE TRIGGER refuse_claims BEFORE UPDATE OF messaged_at ON login_picks
		BEGIN SELECT RAISE(ABORT, 'claims refused'); END`)
	out := s.pick(t, id, `"`+bob.ID+`"`)
	if len(out.Results) != 1 || out.Results[0].Messaged == nil || *out.Results[0].Messaged ||
		len(out.NotMessaged) != 1 || out.NotMessaged[0] != bob.ID {
		t.Fatalf("pick = %+v, want bob picked and not messaged", out)
	}
	if n := len(s.fake.Messages()); n != 0 {
		t.Fatalf("messages = %d, want none", n)
	}
}

func stepUpOnly(t *testing.T) string {
	return `"currentPassword":"` + testAdminPassword + `"` + seededAdminTOTP(t)
}

func TestTurningOffAnswersHowManyAreSignedOut(t *testing.T) {
	s := newSetupFixture(t)
	id := s.configured(t)
	wantRefusal(t, "turning on without the step-up", s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":true}`),
		http.StatusForbidden, "step-up-required")
	if rec := s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":true,`+stepUpOnly(t)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("turning on = %d %s", rec.Code, rec.Body)
	}
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: anna.ID, Username: "alice"}, true, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	var p providerOut
	unmarshal(t, s.admin(t, "GET", providerPath(id, ""), ""), &p)
	if p.Accounts != 1 || !p.Enabled {
		t.Fatalf("login = %+v, want on with one account", p)
	}
	wantRefusal(t, "turning off without the step-up", s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":false}`),
		http.StatusForbidden, "step-up-required")
	rec := s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":false,`+stepUpOnly(t)+`}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"signedOut":1`) {
		t.Fatalf("turning off = %d %s, want 200 signedOut 1", rec.Code, rec.Body)
	}
	if rec := doReq(t, s.f.h, "GET", "/api/me", s.f.aliceDevice, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("alice's device after turning off = %d, want 401", rec.Code)
	}
}

// Enabling needs verified credentials, refused before the step-up, so the
// code the refusal was sent turns the login on once they are there.
func TestAProviderNeedsVerifiedCredentials(t *testing.T) {
	s := newSetupFixture(t)
	id := s.create(t).ID
	code := seededAdminCode(t)
	on := `{"enabled":true,"currentPassword":"` + testAdminPassword + `","totp":"` + code + `"}`
	wantRefusal(t, "turning on without credentials", s.admin(t, "PATCH", providerPath(id, ""), on), http.StatusConflict, "provider-not-ready")
	if err := s.f.db.SetProviderCredentials(id, slacktest.ClientID, providerLabel, "",
		[]metadb.LoginTenant{{ID: slacktest.Team, Label: providerLabel}},
		metadb.ProviderSecrets{ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken}, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	if rec := s.admin(t, "PATCH", providerPath(id, ""), on); rec.Code != http.StatusOK {
		t.Fatalf("turning on with the code the refusal was sent = %d %s, want 200", rec.Code, rec.Body)
	}
}

func TestAutoCreateWaitsForTheMatchStep(t *testing.T) {
	s := newSetupFixture(t)
	if err := s.f.db.SetWhoSeesWhom(metadb.WhoGroup, time.Now()); err != nil {
		t.Fatal(err)
	}
	id := s.configured(t)
	wantRefusal(t, "auto-create before the match step", s.admin(t, "PATCH", providerPath(id, ""), `{"autoCreate":true}`),
		http.StatusConflict, "match-first")
	if s.stored(t, id).AutoCreate {
		t.Fatal("auto-create was turned on")
	}
	if rec := s.admin(t, "PATCH", providerPath(id, ""), `{"matchDone":true}`); rec.Code != http.StatusOK {
		t.Fatalf("passing the match step = %d %s", rec.Code, rec.Body)
	}
	if rec := s.admin(t, "PATCH", providerPath(id, ""), `{"autoCreate":true,"defaultQuotaBytes":42}`); rec.Code != http.StatusOK {
		t.Fatalf("auto-create after the match step = %d %s", rec.Code, rec.Body)
	}
	if p := s.stored(t, id); !p.AutoCreate || p.DefaultQuotaBytes != 42 || !p.MatchDone {
		t.Fatalf("stored = %+v", p)
	}

	// With every account matched, auto-create needs no match step.
	other := newSetupFixture(t)
	if err := other.f.db.SetWhoSeesWhom(metadb.WhoGroup, time.Now()); err != nil {
		t.Fatal(err)
	}
	oid := other.configured(t)
	if err := other.f.db.BindIdentity(metadb.Identity{ProviderID: oid, Subject: anna.ID, Username: "alice"}, true, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if rec := other.admin(t, "PATCH", providerPath(oid, ""), `{"autoCreate":true}`); rec.Code != http.StatusOK {
		t.Fatalf("auto-create with every account matched = %d %s", rec.Code, rec.Body)
	}
}

func TestDeletingALoginNeedsTheStepUpAndNoAccounts(t *testing.T) {
	s := newSetupFixture(t)
	id := s.configured(t)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: anna.ID, Username: "alice"}, true, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, "deleting a login accounts sign in with", s.admin(t, "DELETE", providerPath(id, ""), `{}`),
		http.StatusConflict, "provider-in-use")
	if err := s.f.db.UnbindIdentity("alice", time.Now()); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, "deleting without the step-up", s.admin(t, "DELETE", providerPath(id, ""), `{}`),
		http.StatusForbidden, "step-up-required")
	if rec := s.admin(t, "DELETE", providerPath(id, ""), `{`+stepUpOnly(t)+`}`); rec.Code != http.StatusNoContent {
		t.Fatalf("deleting = %d %s", rec.Code, rec.Body)
	}
	if _, err := s.f.db.LoginProvider(id); err == nil {
		t.Fatal("the login stayed")
	}
	wantRefusal(t, "an unknown login", s.admin(t, "GET", providerPath(id, ""), ""), http.StatusNotFound, "not-found")
}

// Slack can return the same token on reinstall. Seed different, obsolete
// credentials so this test also catches a save that keeps the old pair.
func TestReplaceSlackCredentialsWhileSignInIsOn(t *testing.T) {
	s := newSetupFixture(t)
	id := s.enabled(t)
	p := s.stored(t, id)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: anna.ID, Username: "alice"}, true, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	old := metadb.ProviderSecrets{ClientSecret: "former-secret", RosterToken: "xoxb-former"}
	if err := s.f.db.SetProviderCredentials(id, p.ClientID, p.Label, p.EnterpriseID, p.Tenants, old, p.RedirectURL, time.Now()); err != nil {
		t.Fatal(err)
	}
	path := providerPath(id, "/credentials")
	body := credsBody(t)
	wrong := strings.Replace(body, slacktest.BotToken, "xoxb-wrong", 1)
	wantRefusal(t, "invalid replacement", s.admin(t, "POST", path, wrong), http.StatusBadRequest, "invalid")
	if got, err := s.f.db.ProviderSecrets(id); err != nil || got.ClientSecret != old.ClientSecret || got.RosterToken != old.RosterToken {
		t.Fatalf("refused replacement did not preserve the previous credentials (read error %v)", err)
	}
	rec := s.admin(t, "POST", path, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("replacement = %d %s", rec.Code, rec.Body)
	}
	noSecretIn(t, "replacement response", rec)
	if got, err := s.f.db.ProviderSecrets(id); err != nil || got.ClientSecret != slacktest.ClientSecret || got.RosterToken != slacktest.BotToken {
		t.Fatalf("replacement did not save both credentials (read error %v)", err)
	}
	if after := s.stored(t, id); !after.Enabled || after.AutoCreate || after.DefaultQuotaBytes != p.DefaultQuotaBytes {
		t.Fatalf("sign-in policy changed on replacement: %+v", after)
	}
	for _, m := range s.members(t, id, "") {
		if m.Subject == anna.ID && m.State == "account" && m.Account == "alice" {
			return
		}
	}
	t.Fatal("the replaced credentials did not return the linked account")
}

// Cleared credentials keep the workspace the accounts belong to, so
// another workspace's are refused while accounts are bound.
func TestAnotherWorkspaceIsRefusedWhileAccountsAreBound(t *testing.T) {
	s := newSetupFixture(t)
	id := s.enabled(t)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: anna.ID, Username: "alice"}, true, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if rec := s.admin(t, "DELETE", providerPath(id, "/credentials"), `{`+stepUpOnly(t)+`}`); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"signedOut":1`) {
		t.Fatalf("clearing = %d %s, want signedOut 1", rec.Code, rec.Body)
	}
	// The refusal comes before the step-up, so the code it was sent stays
	// good for the request that follows.
	code := seededAdminCode(t)
	body := `{"clientId":"` + slacktest.ClientID + `","clientSecret":"` + slacktest.ClientSecret + `","rosterToken":"` +
		slacktest.BotToken + `","currentPassword":"` + testAdminPassword + `","totp":"` + code + `"}`
	s.fake.SetTeam("T5", "Another Workspace")
	wantRefusal(t, "another workspace's credentials", s.admin(t, "POST", providerPath(id, "/credentials"), body),
		http.StatusConflict, "tenant-mismatch")
	if p := s.stored(t, id); p.HasCredentials {
		t.Fatal("another workspace's credentials were stored")
	}
	s.fake.SetTeam(slacktest.Team, providerLabel)
	if rec := s.admin(t, "POST", providerPath(id, "/credentials"), body); rec.Code != http.StatusOK {
		t.Fatalf("the same workspace's credentials with the code the refusal was sent = %d %s, want 200", rec.Code, rec.Body)
	}
}

// The admin sees which workspace pasted details reach before confirming
// them, and a confirmation saves that workspace and no other.
func TestPastedDetailsShowTheirWorkspace(t *testing.T) {
	s := newSetupFixture(t)
	id := s.create(t).ID
	raw := s.mintSetupLink(t, id)
	if rec := s.paste(t, raw, slacktest.BotToken); rec.Code != http.StatusOK {
		t.Fatalf("the paste = %d %s", rec.Code, rec.Body)
	}
	var p providerOut
	unmarshal(t, s.admin(t, "GET", providerPath(id, ""), ""), &p)
	if p.PendingWorkspace == nil || p.PendingWorkspace.ID != slacktest.Team || p.PendingWorkspace.Name != providerLabel {
		t.Fatalf("pendingWorkspace = %+v, want %s %q", p.PendingWorkspace, slacktest.Team, providerLabel)
	}
	// The same values reaching another workspace now are not saved.
	s.fake.SetTeam("T5", "Another Workspace")
	wantRefusal(t, "confirming details that reach another workspace now", s.admin(t, "POST", providerPath(id, "/credentials"),
		`{"confirmPending":true`+adminStepUp(t)+`}`), http.StatusBadRequest, "invalid")
	if got := s.stored(t, id); got.HasCredentials || !got.HasPending {
		t.Fatalf("after the refused confirmation = %+v", got)
	}
	s.fake.SetTeam(slacktest.Team, providerLabel)
	if rec := s.admin(t, "POST", providerPath(id, "/credentials"), `{"confirmPending":true`+adminStepUp(t)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("confirming = %d %s", rec.Code, rec.Body)
	}
	got := s.stored(t, id)
	if !got.HasCredentials || got.Label != providerLabel || len(got.Tenants) != 1 || got.Tenants[0].ID != slacktest.Team {
		t.Fatalf("saved = %+v, want the pasted workspace", got)
	}
	var after providerOut
	unmarshal(t, s.admin(t, "GET", providerPath(id, ""), ""), &after)
	if after.PendingWorkspace != nil {
		t.Fatalf("pendingWorkspace after the confirmation = %+v", after.PendingWorkspace)
	}
}

func TestPickingTheSamePersonTwiceSendsOneMessage(t *testing.T) {
	s := newSetupFixture(t)
	id := s.enabled(t)
	s.pick(t, id, `"`+bob.ID+`"`)
	before, err := s.f.db.PickOf(id, bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec := s.admin(t, "POST", providerPath(id, "/picks"), `{"subjects":["`+bob.ID+`"],"quotaBytes":1}`)
	var out picksOut
	unmarshal(t, rec, &out)
	if rec.Code != http.StatusOK || len(out.Results) != 1 || out.Results[0].Result != "picked" || out.Results[0].Messaged == nil ||
		!*out.Results[0].Messaged {
		t.Fatalf("picking bob again = %d %s, want picked and messaged", rec.Code, rec.Body)
	}
	if n := len(s.fake.Messages()); n != 1 {
		t.Fatalf("messages = %d, want 1", n)
	}
	after, err := s.f.db.PickOf(id, bob.ID)
	if err != nil || after.QuotaBytes != before.QuotaBytes || after.MessagedAt == nil || !after.MessagedAt.Equal(*before.MessagedAt) ||
		!after.PickedAt.Equal(before.PickedAt) {
		t.Fatalf("pick after picking again = %+v, want %+v", after, before)
	}
}

// A pick made while the login is off waits: turning the login on sends the
// link to each waiting pick, and a pick made while it is on is sent at once.
func TestAPickWhileOffWaitsForTheLoginToBeOn(t *testing.T) {
	s := newSetupFixture(t)
	id := s.configured(t)
	rec := s.admin(t, "POST", providerPath(id, "/picks"), `{"subjects":["`+anna.ID+`","`+bob.ID+`"],"quotaBytes":0}`)
	var out picksOut
	unmarshal(t, rec, &out)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"heldUntilOn":true`) || len(out.Results) != 2 ||
		out.Results[0].Messaged == nil || *out.Results[0].Messaged || len(out.NotMessaged) != 0 {
		t.Fatalf("a pick while off = %d %s, want held and not messaged", rec.Code, rec.Body)
	}
	if n := len(s.fake.Messages()); n != 0 {
		t.Fatalf("messages while off = %d, want none", n)
	}
	wantRefusal(t, "sending again while off", s.admin(t, "POST", providerPath(id, "/picks/"+bob.ID+"/message"), ""),
		http.StatusConflict, "provider-not-ready")
	s.fake.RefuseMessages("")
	rec = s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":true,`+stepUpOnly(t)+`}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"messaged":2`) {
		t.Fatalf("turning on = %d %s, want messaged 2", rec.Code, rec.Body)
	}
	to := map[string]int{}
	for _, m := range s.fake.Messages() {
		to[m.To]++
	}
	if len(to) != 2 || to[anna.ID] != 1 || to[bob.ID] != 1 {
		t.Fatalf("messages after turning on = %+v, want one to each pick", to)
	}
	// Turning on again sends nothing more: every pick has been sent it.
	if rec := s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":true,`+stepUpOnly(t)+`}`); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"messaged":0`) {
		t.Fatalf("turning on again = %d %s, want messaged 0", rec.Code, rec.Body)
	}
	out = s.pick(t, id, `"`+boss.ID+`"`)
	if len(out.Results) != 1 || out.Results[0].Messaged == nil || !*out.Results[0].Messaged || len(s.fake.Messages()) != 3 {
		t.Fatalf("a pick while on = %+v, messages %d", out, len(s.fake.Messages()))
	}
}

// A pick the daily sync found gone from the directory is sent nothing:
// turning the login on skips it, neither messaged nor named as not
// reached, and sending again is 409 conflict.
func TestAPickWhoLeftIsNotMessaged(t *testing.T) {
	s := newSetupFixture(t)
	id := s.configured(t)
	if rec := s.admin(t, "POST", providerPath(id, "/picks"), `{"subjects":["`+anna.ID+`","`+bob.ID+`"],"quotaBytes":0}`); rec.Code != http.StatusOK {
		t.Fatalf("picking while off = %d %s", rec.Code, rec.Body)
	}
	if err := s.f.db.MarkPicks(id, []string{bob.ID}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	rec := s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":true,`+stepUpOnly(t)+`}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"messaged":1`) || strings.Contains(rec.Body.String(), "notMessaged") {
		t.Fatalf("turning on = %d %s, want anna messaged and nobody not reached", rec.Code, rec.Body)
	}
	if msgs := s.fake.Messages(); len(msgs) != 1 || msgs[0].To != anna.ID {
		t.Fatalf("messages = %+v, want one to anna", msgs)
	}
	wantRefusal(t, "sending to a pick who left", s.admin(t, "POST", providerPath(id, "/picks/"+bob.ID+"/message"), ""),
		http.StatusConflict, "conflict")
	if n := len(s.fake.Messages()); n != 1 {
		t.Fatalf("messages after sending to a pick who left = %d, want 1", n)
	}
	if k, err := s.f.db.PickOf(id, bob.ID); err != nil || k.MessagedAt != nil {
		t.Fatalf("bob's pick = %+v, %v, want no message recorded", k, err)
	}
}

// A failed message while turning the login on leaves it on and names who
// was not reached.
func TestTurningOnWithAFailedMessageStaysOn(t *testing.T) {
	s := newSetupFixture(t)
	id := s.configured(t)
	s.pick(t, id, `"`+bob.ID+`"`)
	s.fake.RefuseMessages("messages_tab_disabled")
	rec := s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":true,`+stepUpOnly(t)+`}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"messaged":0`) ||
		!strings.Contains(rec.Body.String(), `"notMessaged":["`+bob.ID+`"]`) {
		t.Fatalf("turning on = %d %s, want messaged 0, bob not messaged", rec.Code, rec.Body)
	}
	if !s.stored(t, id).Enabled {
		t.Fatal("a failed message undid the enable")
	}
}

func TestASetupWriteFromTheWebNeedsElevation(t *testing.T) {
	s := newSetupFixture(t)
	session := s.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	rec := s.f.req(t, "POST", "/api/login-providers", session, `{"kind":"slack","defaultQuotaBytes":0}`)
	wantRefusal(t, "a create from an unelevated session", rec, http.StatusForbidden, "web-elevation-required")
	if list, _ := s.f.db.LoginProviders(); len(list) != 0 {
		t.Fatalf("a login was stored: %+v", list)
	}
}

func TestTheAnnouncementNamesTheSignInPage(t *testing.T) {
	s := newSetupFixture(t)
	id := s.configured(t)
	var out struct {
		Text string `json:"text"`
	}
	unmarshal(t, s.admin(t, "GET", providerPath(id, "/announcement"), ""), &out)
	app, browser := strings.Index(out.Text, "https://"+webAppHost+"/join"), strings.Index(out.Text, "https://"+webAppHost+"/app/sign-in")
	if app < 0 || app >= browser {
		t.Fatalf("expected the app link before the browser link in %q", out.Text)
	}
	for _, want := range []string{webAppHost, "https://" + webAppHost + "/app/sign-in",
		// The two buttons the sign-in page shows, named as the page names them.
		"now works with Slack.", "choose Continue with Slack.",
		"Already have a HyperDrop account? Choose I already have an account."} {
		if !strings.Contains(out.Text, want) {
			t.Fatalf("the announcement %q lacks %q", out.Text, want)
		}
	}
}

// A search reads on past a directory page that holds nobody it matches.
func TestASearchReadsOnPastTheFirstPage(t *testing.T) {
	s := newSetupFixture(t)
	id := s.configured(t)
	for i := range 250 {
		s.fake.AddUser(slacktest.User{ID: fmt.Sprintf("UX%03d", i), TeamID: slacktest.Team, Name: fmt.Sprintf("person%03d", i)})
	}
	s.fake.AddUser(slacktest.User{ID: "UFAR", TeamID: slacktest.Team, Name: "zed", RealName: "Zed Faraway"})
	for _, m := range s.members(t, id, "") {
		if m.Subject == "UFAR" {
			t.Fatal("the person searched for is on the first page")
		}
	}
	found := s.members(t, id, "?q=faraway")
	if len(found) != 1 || found[0].Subject != "UFAR" {
		t.Fatalf("a search for someone past the first page = %+v", found)
	}
}

// serveTogether serves the requests at once and answers their answers in
// order; no goroutine touches t.
func serveTogether(h http.Handler, reqs ...*http.Request) []*httptest.ResponseRecorder {
	recs := make([]*httptest.ResponseRecorder, len(reqs))
	var wg sync.WaitGroup
	for i, r := range reqs {
		recs[i] = httptest.NewRecorder()
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.ServeHTTP(recs[i], r)
		}()
	}
	wg.Wait()
	return recs
}

// adminRequest is a request from the seeded admin's device token.
func adminRequest(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+testToken)
	return r
}

// Two turn-ons at once (a double click, a retried request) send each
// waiting pick one message between them.
func TestTwoTurnOnsAtOnceSendEachWaitingPickOnce(t *testing.T) {
	s := newSetupFixture(t)
	id := s.configured(t)
	s.pick(t, id, `"`+anna.ID+`","`+bob.ID+`"`)
	s.fake.Slow(200 * time.Millisecond)
	recs := serveTogether(s.f.h,
		adminRequest("PATCH", providerPath(id, ""), `{"enabled":true,`+stepUpOnly(t)+`}`),
		adminRequest("PATCH", providerPath(id, ""), `{"enabled":true,`+stepUpOnly(t)+`}`))
	for i, rec := range recs {
		if rec.Code != http.StatusOK {
			t.Fatalf("turn-on %d = %d %s", i, rec.Code, rec.Body)
		}
	}
	to := map[string]int{}
	for _, m := range s.fake.Messages() {
		to[m.To]++
	}
	if len(to) != 2 || to[anna.ID] != 1 || to[bob.ID] != 1 {
		t.Fatalf("messages = %+v, want one to each waiting pick", to)
	}
}

// Two picks of the same new person at once store one pick and send one
// message.
func TestTwoPicksOfOnePersonAtOnceSendOneMessage(t *testing.T) {
	s := newSetupFixture(t)
	id := s.enabled(t)
	s.fake.Slow(100 * time.Millisecond)
	body := `{"subjects":["` + bob.ID + `"],"quotaBytes":0}`
	for i, rec := range serveTogether(s.f.h, adminRequest("POST", providerPath(id, "/picks"), body),
		adminRequest("POST", providerPath(id, "/picks"), body)) {
		if rec.Code != http.StatusOK {
			t.Fatalf("pick %d = %d %s", i, rec.Code, rec.Body)
		}
	}
	if n := len(s.fake.Messages()); n != 1 {
		t.Fatalf("messages = %d, want 1", n)
	}
}

// A message that fails while turning the login on gives its claim back, so
// the next turn-on sends it.
func TestAFailedSendIsSentByTheNextTurnOn(t *testing.T) {
	s := newSetupFixture(t)
	id := s.configured(t)
	s.pick(t, id, `"`+bob.ID+`"`)
	s.fake.RefuseMessages("messages_tab_disabled")
	rec := s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":true,`+stepUpOnly(t)+`}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"notMessaged":["`+bob.ID+`"]`) {
		t.Fatalf("turning on = %d %s, want bob not messaged", rec.Code, rec.Body)
	}
	if k, err := s.f.db.PickOf(id, bob.ID); err != nil || k.MessagedAt != nil {
		t.Fatalf("pick after the failed send = %+v, %v, want no message recorded", k, err)
	}
	s.fake.RefuseMessages("")
	rec = s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":true,`+stepUpOnly(t)+`}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"messaged":1`) {
		t.Fatalf("turning on again = %d %s, want messaged 1", rec.Code, rec.Body)
	}
	if msgs := s.fake.Messages(); len(msgs) != 1 || msgs[0].To != bob.ID {
		t.Fatalf("messages = %+v, want one to bob", msgs)
	}
}

// A pick the daily sync found gone from the directory lists leftAt with the
// stored time; one that has not left, or has come back, has no such key.
func TestAPickListsWhenThePersonLeft(t *testing.T) {
	s := newSetupFixture(t)
	id := s.enabled(t)
	s.pick(t, id, `"`+anna.ID+`","`+bob.ID+`"`)
	left := time.Date(2026, 11, 3, 9, 30, 0, 0, time.UTC)
	if err := s.f.db.MarkPicks(id, []string{bob.ID}, nil, left); err != nil {
		t.Fatal(err)
	}
	list := func() map[string]map[string]any {
		var body struct {
			Picks []map[string]any `json:"picks"`
		}
		unmarshal(t, s.admin(t, "GET", providerPath(id, "/picks"), ""), &body)
		out := map[string]map[string]any{}
		for _, p := range body.Picks {
			out[p["subject"].(string)] = p
		}
		return out
	}
	got := list()
	if v, ok := got[bob.ID]["leftAt"].(string); !ok || v != "2026-11-03T09:30:00Z" {
		t.Fatalf("bob's pick = %+v, want leftAt 2026-11-03T09:30:00Z", got[bob.ID])
	}
	if _, ok := got[anna.ID]["leftAt"]; ok {
		t.Fatalf("anna's pick = %+v, want no leftAt", got[anna.ID])
	}
	if err := s.f.db.MarkPicks(id, nil, []string{bob.ID}, left); err != nil {
		t.Fatal(err)
	}
	if _, ok := list()[bob.ID]["leftAt"]; ok {
		t.Fatalf("bob's pick after coming back = %+v, want no leftAt", list()[bob.ID])
	}
}
