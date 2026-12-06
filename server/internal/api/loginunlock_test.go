package api

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/core/loginunlock"
	"hyperdrop/server/internal/login/slacktest"
	"hyperdrop/server/internal/metadb"
)

// The company login unlock: what a locked server refuses, what it keeps
// doing for a login that exists, and which code unlocks which domain.

// testUnlockKey is the key pair every web fixture trusts for unlock codes.
var testUnlockKey = sync.OnceValues(func() (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	return pub, priv
})

func testUnlockKeys() []ed25519.PublicKey {
	pub, _ := testUnlockKey()
	return []ed25519.PublicKey{pub}
}

// unlockCodeBy is a code priv signs for domain.
func unlockCodeBy(t testing.TB, priv ed25519.PrivateKey, domain string) string {
	t.Helper()
	code, err := loginunlock.Mint(priv, domain, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// unlockLogins stores an unlock code the fixture's key signed for domain,
// replacing the one held.
func (f webFixture) unlockLogins(t testing.TB, domain string) {
	t.Helper()
	_, priv := testUnlockKey()
	if err := f.db.SetLoginUnlockCode(unlockCodeBy(t, priv, domain)); err != nil {
		t.Fatal(err)
	}
}

// lockLogins takes the fixture's unlock code away, as an operator's
// `company-login lock` does.
func (f webFixture) lockLogins(t testing.TB) {
	t.Helper()
	if err := f.db.ClearLoginUnlockCode(); err != nil {
		t.Fatal(err)
	}
}

const lockedMessage = "Sign in with Slack is by invitation: this server has no unlock code."

// wantLocked fails unless rec is the lock's refusal.
func wantLocked(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusConflict ||
		body["code"] != "provider-not-ready" || body["reason"] != "code" || body["error"] != lockedMessage || len(body) != 3 {
		t.Fatalf("%s = %d %s, want 409 provider-not-ready with reason code", what, rec.Code, rec.Body)
	}
}

// providerList is GET /api/login-providers as the admin, its body trimmed.
func providerList(t *testing.T, f webFixture) string {
	t.Helper()
	rec := doReq(t, f.h, "GET", "/api/login-providers", testToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("the list = %d %s", rec.Code, rec.Body)
	}
	return strings.TrimSpace(rec.Body.String())
}

// listedLocked reports whether the list's answer carries "locked": true; it
// fails on any other value of the field.
func listedLocked(t *testing.T, f webFixture) bool {
	t.Helper()
	var body map[string]json.RawMessage
	if err := json.Unmarshal([]byte(providerList(t, f)), &body); err != nil {
		t.Fatal(err)
	}
	locked, ok := body["locked"]
	if ok && string(locked) != "true" {
		t.Fatalf(`"locked" is %s: the field is true or absent`, locked)
	}
	return ok
}

const createLogin = `{"kind":"slack","defaultQuotaBytes":0}`

func TestALockedServerRefusesToStartALogin(t *testing.T) {
	s := newSetupFixture(t)
	s.f.lockLogins(t)
	wantLocked(t, "creating a login", s.admin(t, "POST", "/api/login-providers", createLogin))
	if list, err := s.f.db.LoginProviders(); err != nil || len(list) != 0 {
		t.Fatalf("a login was stored: %+v, %v", list, err)
	}
	if got := providerList(t, s.f); got != `{"providers":[],"locked":true}` {
		t.Fatalf("the list of a locked server = %s", got)
	}
	// A body that is not well formed is told so first.
	wantRefusal(t, "a malformed create", s.admin(t, "POST", "/api/login-providers", `{"kind":"nope"}`), http.StatusBadRequest, "invalid")
}

func TestAnUnlockedServerListsNoLockedField(t *testing.T) {
	s := newSetupFixture(t)
	if got := providerList(t, s.f); got != `{"providers":[]}` {
		t.Fatalf("the list of an unlocked server = %s", got)
	}
	s.create(t)
	if listedLocked(t, s.f) {
		t.Fatal("an unlocked server with a login answers locked")
	}
}

// A code unlocks exactly the domain it names, however that domain is
// spelled; a parent's, a child's, another server's or another signer's code
// unlocks nothing.
func TestACodeForAnotherDomainLocks(t *testing.T) {
	s := newSetupFixture(t)
	for _, domain := range []string{"other.example.com", "example.com", "files." + webAppHost, "x" + webAppHost} {
		s.f.unlockLogins(t, domain)
		if !listedLocked(t, s.f) {
			t.Fatalf("a code for %s unlocked %s", domain, webAppHost)
		}
		wantLocked(t, "creating a login under a code for "+domain, s.admin(t, "POST", "/api/login-providers", createLogin))
	}
	_, foreign, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.SetLoginUnlockCode(unlockCodeBy(t, foreign, webAppHost)); err != nil {
		t.Fatal(err)
	}
	if !listedLocked(t, s.f) {
		t.Fatal("a code another key signed unlocked the server")
	}
	if err := s.f.db.SetLoginUnlockCode("not a code"); err != nil {
		t.Fatal(err)
	}
	if !listedLocked(t, s.f) {
		t.Fatal("a stored value that is no code unlocked the server")
	}
	s.f.unlockLogins(t, strings.ToUpper(webAppHost)+".")
	if listedLocked(t, s.f) {
		t.Fatalf("a code minted for %s. in capitals does not unlock it", webAppHost)
	}
	s.create(t)
}

// A server that trusts no key is locked whatever it stores.
func TestAServerWithoutUnlockKeysIsLocked(t *testing.T) {
	s := newSetupFixture(t)
	s.f.hd.dep.LoginUnlockKeys = nil
	if !listedLocked(t, s.f) {
		t.Fatal("a server trusting no key is unlocked")
	}
}

// A server without a domain is locked, and names the domain as what is
// missing: no code can name it.
func TestAServerWithoutADomainIsLocked(t *testing.T) {
	s := newSetupFixtureOn(t, newWebFixture(t, false))
	if !listedLocked(t, s.f) {
		t.Fatal("a server without a domain is unlocked")
	}
	rec := s.admin(t, "POST", "/api/login-providers", createLogin)
	wantRefusal(t, "creating a login without a domain", rec, http.StatusConflict, "provider-not-ready")
	if !strings.Contains(rec.Body.String(), `"reason":"domain"`) {
		t.Fatalf("the refusal = %s, want reason domain", rec.Body)
	}
}

func TestADomainChangeLocksAtTheNextRequest(t *testing.T) {
	s := newSetupFixture(t)
	if listedLocked(t, s.f) {
		t.Fatal("the fixture starts locked")
	}
	if err := s.f.hd.dom.Adopt(movedHost); err != nil {
		t.Fatal(err)
	}
	if !listedLocked(t, s.f) {
		t.Fatalf("the code for %s still unlocks the server at %s", webAppHost, movedHost)
	}
	wantLocked(t, "creating a login after the move", s.admin(t, "POST", "/api/login-providers", createLogin))
	s.f.unlockLogins(t, movedHost)
	if listedLocked(t, s.f) {
		t.Fatal("a code for the new domain does not unlock the server")
	}
	if err := s.f.hd.dom.Adopt(webAppHost); err != nil {
		t.Fatal(err)
	}
	if !listedLocked(t, s.f) {
		t.Fatal("the code for the new domain unlocks the old one")
	}
}

// lockedLogin is a setup fixture whose login is on, with bob picked and
// messaged and anna picked, all done while unlocked, and then locked. It
// answers the fixture, the login's id and a browser flow over it.
func lockedLogin(t *testing.T) (setupFixture, string, slackFlow) {
	t.Helper()
	s := newSetupFixture(t)
	s.f.hd.recheckGap = 0
	id := s.enabled(t)
	s.pick(t, id, `"`+bob.ID+`","`+anna.ID+`"`)
	if n := len(s.fake.Messages()); n != 2 {
		t.Fatalf("the picks sent %d messages, want 2", n)
	}
	s.f.lockLogins(t)
	return s, id, slackFlow{f: s.f, fake: s.fake, id: id}
}

func TestALockedServerKeepsAnExistingLoginWorking(t *testing.T) {
	s, id, flow := lockedLogin(t)
	if !listedLocked(t, s.f) {
		t.Fatal("the server is not locked")
	}
	// A picked person signs in, and the sign-in page still offers the login.
	if ids := flow.loginOptionIDs(t); !slices.Equal(ids, []string{id}) {
		t.Fatalf("login options on a locked server = %v, want the login", ids)
	}
	rec, _ := flow.signIn(t, bob.ID, true)
	landsOn(t, rec, "/app/")
	if webCookieOf(t, rec) == "" {
		t.Fatal("the sign-in set no session")
	}
	// The link is sent again to a person already picked: one a minute, so
	// the second answer within it is the pace's, never the lock's.
	wantRefusal(t, "sending a pick its link again", s.admin(t, "POST", providerPath(id, "/picks/"+anna.ID+"/message"), ""),
		http.StatusTooManyRequests, "rate-limited")
	// An account already bound connects again: nobody new is admitted.
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: boss.ID, Username: metadb.DefaultAdminName},
		false, false,
		time.Now()); err != nil {
		t.Fatal(err)
	}
	flow.connectStart(t, s.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword), adminConnect(t, false))
	// Reads, and every edit that narrows or ends.
	for _, path := range []string{"", "/picks", "/members", "/announcement", "/usergroups"} {
		if rec := s.admin(t, "GET", providerPath(id, path), ""); rec.Code != http.StatusOK {
			t.Errorf("GET %s on a locked server = %d %s", providerPath(id, path), rec.Code, rec.Body)
		}
	}
	for _, body := range []string{`{"defaultQuotaBytes":5}`, `{"autoCreate":false}`, `{"matchDone":true}`, `{"defaultGroups":[]}`,
		`{"enabled":true,` + stepUpOnly(t) + `}`} {
		if rec := s.admin(t, "PATCH", providerPath(id, ""), body); rec.Code != http.StatusOK {
			t.Errorf("PATCH %s on a locked server = %d %s", body, rec.Code, rec.Body)
		}
	}
	if rec := s.admin(t, "DELETE", providerPath(id, "/picks/"+anna.ID), ""); rec.Code != http.StatusNoContent {
		t.Fatalf("removing a pick = %d %s", rec.Code, rec.Body)
	}
	rec = s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":false,`+stepUpOnly(t)+`}`)
	if rec.Code != http.StatusOK || s.stored(t, id).Enabled {
		t.Fatalf("turning off = %d %s", rec.Code, rec.Body)
	}
	if rec := s.admin(t, "DELETE", providerPath(id, "/credentials"), `{`+stepUpOnly(t)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("deleting the credentials = %d %s", rec.Code, rec.Body)
	}
}

// A login nobody signs in with is deleted on a locked server.
func TestALockedServerDeletesALogin(t *testing.T) {
	s := newSetupFixture(t)
	id := s.configured(t)
	s.f.lockLogins(t)
	if rec := s.admin(t, "DELETE", providerPath(id, ""), `{`+stepUpOnly(t)+`}`); rec.Code != http.StatusNoContent {
		t.Fatalf("deleting a login = %d %s", rec.Code, rec.Body)
	}
	if got := providerList(t, s.f); got != `{"providers":[],"locked":true}` {
		t.Fatalf("the list after the delete = %s", got)
	}
}

// "Also send in Slack", unlinking a group from its user group and syncing
// one that follows keep working on a locked server.
func TestALockedServerKeepsSharingMessagesAndFollowedGroups(t *testing.T) {
	p, eng := newFollowFix(t)
	p.follow(t, eng.ID, "T1/S1")
	if err := p.f.db.BindIdentity(metadb.Identity{ProviderID: p.login, Subject: boss.ID, Username: "alice", DisplayName: "Anna"},
		false, false,
		time.Now()); err != nil {
		t.Fatal(err)
	}
	p.f.lockLogins(t)
	if got := statuses(p.add(t, "alice", `{"people":[{"kind":"user","name":"bob"}],"slack":true}`)); !slices.Equal(got, []string{"bob added sent"}) {
		t.Fatalf("results = %v", got)
	}
	if msgs := p.fake.Messages(); len(msgs) != 1 || msgs[0].To != bob.ID {
		t.Fatalf("messages = %+v, want one to bob", msgs)
	}
	if rec := p.syncNow(t, eng.ID); rec.Code != http.StatusOK {
		t.Fatalf("sync now = %d %s", rec.Code, rec.Body)
	}
	// Following the user group it follows already reaches no further.
	p.follow(t, eng.ID, "T1/S1")
	if rec := p.do(t, "PATCH", "/api/groups/"+eng.ID, "admin", `{"follows":null}`); rec.Code != http.StatusOK || p.readFollows(t, eng.ID) != nil {
		t.Fatalf("unlinking = %d %s", rec.Code, rec.Body)
	}
	wantLocked(t, "following again after unlinking", p.do(t, "PATCH", "/api/groups/"+eng.ID, "admin", p.followBody("T1/S1")))
	if p.readFollows(t, eng.ID) != nil {
		t.Fatal("a refused follow was written")
	}
}

func TestALockedServerRefusesToWiden(t *testing.T) {
	s, id, flow := lockedLogin(t)
	g, err := s.f.db.CreateGroup("Eng", metadb.DefaultAdminName, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s.fake.AddUserGroup(slacktest.Team, "S1", "eng", "Engineering", anna.ID)
	before := s.stored(t, id)
	creds := `{"clientId":"` + slacktest.ClientID + `","clientSecret":"` + slacktest.ClientSecret + `","rosterToken":"` + slacktest.BotToken + `"}`
	// None of these bodies carries a step-up: the lock answers first.
	widen := func(when string) {
		t.Helper()
		for what, rec := range map[string]*httptest.ResponseRecorder{
			"adding accounts automatically": s.admin(t, "PATCH", providerPath(id, ""), `{"autoCreate":true}`),
			"picking a person":              s.admin(t, "POST", providerPath(id, "/picks"), `{"subjects":["`+boss.ID+`"],"quotaBytes":0}`),
			"saving credentials":            s.admin(t, "POST", providerPath(id, "/credentials"), creds),
			"confirming pasted credentials": s.admin(t, "POST", providerPath(id, "/credentials"), `{"confirmPending":true}`),
			"ticking a workspace":           s.admin(t, "POST", providerPath(id, "/credentials"), `{"tenants":["`+slacktest.Team+`"]}`),
			"a paste link":                  s.admin(t, "POST", providerPath(id, "/setup-link"), `{}`),
			"an administrator's link":       s.admin(t, "POST", "/api/users/alice/identities", `{"provider":"`+id+`","subject":"`+boss.ID+`"}`),
			"an account's own connect":      s.f.req(t, "POST", connectPath(id), s.f.signIn(t, false), `{"dropPassword":true}`),
			"an administrator's own connect": s.f.req(t, "POST", connectPath(id),
				s.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword), adminConnect(t, false)),
			"a parked connect": s.f.req(t, "POST", connectPath(id), s.f.signIn(t, false), `{"dropPassword":true,"parked":true}`),
			"a group following a user group": doReq(t, s.f.h, "PATCH", "/api/groups/"+g.ID, testToken,
				`{"follows":{"provider":"`+id+`","userGroup":"`+slacktest.Team+`/S1"}}`),
			"another login": s.admin(t, "POST", "/api/login-providers", createLogin),
		} {
			wantLocked(t, what+" "+when, rec)
		}
	}
	widen("while the login is on")
	if rec := s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":false,`+stepUpOnly(t)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("turning off = %d %s", rec.Code, rec.Body)
	}
	wantLocked(t, "turning on", s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":true}`))
	wantLocked(t, "turning on with a quota", s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":true,"defaultQuotaBytes":9}`))
	widen("while the login is off")

	after := s.stored(t, id)
	if after.Enabled || after.AutoCreate || after.DefaultQuotaBytes != before.DefaultQuotaBytes || len(after.Tenants) != len(before.Tenants) {
		t.Fatalf("a refused edit was written: %+v", after)
	}
	if picks, err := s.f.db.Picks(id); err != nil || len(picks) != 2 {
		t.Fatalf("picks after the refusals = %+v, %v; want bob and anna", picks, err)
	}
	if n := len(s.fake.Messages()); n != 2 {
		t.Fatalf("%d messages were sent, want the 2 from before the lock", n)
	}
	if _, err := s.f.db.IdentityOf("alice"); err == nil {
		t.Fatal("alice was bound on a locked server")
	}
	if list, _ := s.f.db.LoginProviders(); len(list) != 1 {
		t.Fatalf("logins = %d, want 1", len(list))
	}
	if got, _ := s.f.db.Group(g.ID); got.ProviderID != "" {
		t.Fatalf("the group follows %+v", got)
	}
	// A body that is not well formed is told so before the lock, and an
	// unknown login before a PATCH's lock.
	wantRefusal(t, "a malformed pick", s.admin(t, "POST", providerPath(id, "/picks"), `{"subjects":[]}`), http.StatusBadRequest, "invalid")
	wantRefusal(t, "a malformed credentials body", s.admin(t, "POST", providerPath(id, "/credentials"), `{}`), http.StatusBadRequest, "invalid")
	wantRefusal(t, "an empty PATCH", s.admin(t, "PATCH", providerPath(id, ""), `{}`), http.StatusBadRequest, "invalid")
	// With a code again everything widens as before.
	s.f.unlockLogins(t, webAppHost)
	if rec := s.admin(t, "PATCH", providerPath(id, ""), `{"enabled":true,`+stepUpOnly(t)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("turning on once unlocked = %d %s", rec.Code, rec.Body)
	}
	_ = flow
}

func TestThePastePageOfALockedServer(t *testing.T) {
	s := newSetupFixture(t)
	id := s.create(t).ID
	raw := s.mintSetupLink(t, id)
	unknown := s.f.req(t, "GET", "/api/web/login-setup/"+strings.Repeat("0", len(raw)), "", "")
	s.f.lockLogins(t)
	// The page of a locked server reads as an unknown link's.
	rec := s.f.req(t, "GET", "/api/web/login-setup/"+raw, "", "")
	if rec.Code != unknown.Code || rec.Body.String() != unknown.Body.String() || rec.Code == http.StatusOK {
		t.Fatalf("the paste page's read on a locked server = %d %s, want an unknown link's %d %s",
			rec.Code, rec.Body, unknown.Code, unknown.Body)
	}
	wantLocked(t, "a paste on a locked server", s.paste(t, raw, slacktest.BotToken))
	if p := s.stored(t, id); p.HasPending {
		t.Fatal("a refused paste was stored")
	}
	// The link is not spent: with a code again it takes the paste.
	s.f.unlockLogins(t, webAppHost)
	if rec := s.paste(t, raw, slacktest.BotToken); rec.Code != http.StatusOK || !s.stored(t, id).HasPending {
		t.Fatalf("the paste once unlocked = %d %s", rec.Code, rec.Body)
	}
}
