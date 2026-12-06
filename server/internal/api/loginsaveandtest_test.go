package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login/oidctest"
	"hyperdrop/server/internal/metadb"
)

// Saving a login's details and starting their test in one request: the
// credentials route with "test": true saves the details to the pending slot
// and starts the test sign-in of exactly that save, behind the test route's
// gates and one step-up.

// saveAndTestLogin creates a login of k's kind whose live credentials are
// the client id "old-client" at k's fake issuer, adopted straight in the
// store and turned on, and answers its id. The fake issuer is served over
// http, which a development server takes.
func saveAndTestLogin(t *testing.T, k kindFlow) string {
	t.Helper()
	f := k.routes().f
	op := k.(*oidcKindFlow).op
	f.hd.dep.AllowPrivate = true
	now := time.Now()
	if err := f.db.SetWhoSeesWhom(metadb.WhoGroup, now); err != nil {
		t.Fatal(err)
	}
	p, err := f.db.CreateLoginProvider(k.kind(), 1<<30, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SavePendingCredentials(p.ID, metadb.PendingCredentials{ClientID: "old-client",
		ClientSecret: "old-secret", Issuer: op.Issuer(), Label: providerLabel,
		Tenants: []metadb.LoginTenant{{ID: flowTenantOf(k), Label: providerLabel}}}); err != nil {
		t.Fatal(err)
	}
	pc, err := f.db.PendingCredentials(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := f.hd.redirectURL(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.AdoptPendingCredentials(p.ID, metadb.Adoption{Proven: pc, RedirectURL: redirect}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.SetProviderEnabled(p.ID, true, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	return p.ID
}

// flowTenantOf is the tenant a login of k's kind admits at k's fake issuer.
func flowTenantOf(k kindFlow) string {
	switch k.kind() {
	case "google":
		return flowDomain
	case "microsoft":
		return flowTenant
	}
	return k.(*oidcKindFlow).op.Issuer()
}

// saveAndTestBody is the details reaching k's fake issuer, with "test" set
// to test and the step-up an elevated web session gives (the password), or
// none when password is "".
func saveAndTestBody(t *testing.T, k kindFlow, test bool, password string) string {
	t.Helper()
	fields := pasteFields(k.kind(), k.(*oidcKindFlow).op)
	if test {
		fields["test"] = true
	}
	if password != "" {
		fields["currentPassword"] = password
	}
	return jsonBody(t, fields, false)
}

// saveAndTestOut is the credentials route's answer to a save.
type saveAndTestOut struct {
	Pending  bool         `json:"pending"`
	Provider *providerOut `json:"provider"`
	URL      string       `json:"url"`
}

// saveAndTest posts the details reaching k's fake issuer with "test": true
// from the web session session to the login id's credentials route.
func saveAndTest(t *testing.T, k kindFlow, session, id string) *httptest.ResponseRecorder {
	t.Helper()
	return k.routes().f.req(t, "POST", providerPath(id, "/credentials"), session,
		saveAndTestBody(t, k, true, testAdminPassword))
}

// startsHeld is how many sign-in starts hold a place on the server's caps.
func startsHeld(f webFixture) int {
	f.hd.loginStarts.mu.Lock()
	defer f.hd.loginStarts.mu.Unlock()
	return len(f.hd.loginStarts.m)
}

// noStart fails unless no start is stored and none holds a place on the
// caps.
func noStart(t *testing.T, what string, f webFixture) {
	t.Helper()
	if n, held := loginStartRows(t, f.dir), startsHeld(f); n != 0 || held != 0 {
		t.Fatalf("%s: %d starts stored, %d places held; want none", what, n, held)
	}
}

// slotDigest is the digest of the save waiting in the login id's pending
// slot, "" for none.
func slotDigest(t *testing.T, f webFixture, id string) string {
	t.Helper()
	_, digest, err := f.db.PendingSlot(id)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

// meterSpent is how many correct passwords the seeded admin has spent on
// the sign-in meter.
func meterSpent(f webFixture) int {
	f.hd.signInMeter.mu.Lock()
	defer f.hd.signInMeter.mu.Unlock()
	if e := f.hd.signInMeter.accounts[metadb.DefaultAdminName]; e != nil {
		return e.spent
	}
	return 0
}

// stepUpGuesses is how many wrong guesses the step-up lockout holds against
// the account name (stepUpAccountKey).
func stepUpGuesses(f webFixture, name string) int {
	l := f.hd.limits.login
	l.mu.Lock()
	defer l.mu.Unlock()
	if a := l.accounts[stepUpAccountKey(name)]; a != nil {
		return len(a.failures)
	}
	return 0
}

// testStartRow is the one stored start's purpose, account and pending
// digest.
func testStartRow(t *testing.T, f webFixture) (purpose, username, digest string) {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(f.dir, metadb.FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var u, d sql.NullString
	if err := raw.QueryRow(`SELECT purpose, username, pending_digest FROM login_starts`).Scan(&purpose, &u, &d); err != nil {
		t.Fatal(err)
	}
	return purpose, u.String, d.String
}

// startedTest fails unless rec is a save that started a test, and answers
// the provider's address and the sign-in cookie.
func startedTest(t *testing.T, rec *httptest.ResponseRecorder) (string, string) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("save and test = %d %s, want 200", rec.Code, rec.Body)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("save and test answered Cache-Control %q, want no-store", cc)
	}
	var out saveAndTestOut
	unmarshal(t, rec, &out)
	cookie := loginCookieOf(rec)
	if !out.Pending || out.Provider == nil || out.URL == "" || cookie == "" {
		t.Fatalf("save and test answered %s and set %v", rec.Body, rec.Header().Values("Set-Cookie"))
	}
	noOIDCSecretIn(t, "save and test", rec)
	return out.URL, cookie
}

// backFrom is the browser's way back from k's fake issuer, as the person k
// names, to the login id's callback.
func backFrom(t *testing.T, k kindFlow, id, authURL string) *url.URL {
	t.Helper()
	return &url.URL{Path: "/login/" + id + "/callback", RawQuery: k.(*oidcKindFlow).op.Authorize(t, authURL).Encode()}
}

func TestSavingCanStartTheTest(t *testing.T) {
	eachKindIn(t, noDirectoryKinds, func(t *testing.T, k kindFlow) {
		f := k.routes().f
		op := k.(*oidcKindFlow).op
		id := saveAndTestLogin(t, k)
		session := elevatedAdmin(t, f)
		spent := meterSpent(f)
		authURL, cookie := startedTest(t, saveAndTest(t, k, session, id))
		if n := meterSpent(f) - spent; n != 1 {
			t.Fatalf("save and test checked the password %d times, want once", n)
		}
		u, err := url.Parse(authURL)
		if err != nil {
			t.Fatal(err)
		}
		base, err := url.Parse(op.Base())
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if u.Host != base.Host || q.Get("client_id") != oidctest.ClientID || q.Get("code_challenge") == "" || q.Get("state") == "" {
			t.Fatalf("the provider's address = %s, want the fake issuer's with the new client id, a challenge and a state", authURL)
		}
		if got := mustStored(t, f, id); got.ClientID != "old-client" || !got.HasPending {
			t.Fatalf("the login before the test's callback = %+v, want the old credentials live and the new pending", got)
		}

		asBoss(k)
		landsOn(t, slackFlow{f: f, id: id}.callback(t, backFrom(t, k, id, authURL), cookie), "/app/admin/teams/logins?tested="+id)
		p := mustStored(t, f, id)
		if p.ClientID != oidctest.ClientID || p.Issuer != op.Issuer() || p.HasPending || p.VerifiedAt == nil || !p.Enabled ||
			len(p.Tenants) != 1 || p.Tenants[0].ID != flowTenantOf(k) {
			t.Fatalf("the login after the test = %+v, want the saved details adopted", p)
		}
		if bound, err := f.db.IdentityBySubject(id, boss.ID); err != nil || bound.Username != metadb.DefaultAdminName {
			t.Fatalf("the proven person = %+v, %v; want bound to the admin", bound, err)
		}
	})
}

// mustStored is the login id as stored.
func mustStored(t *testing.T, f webFixture, id string) metadb.LoginProvider {
	t.Helper()
	p, err := f.db.LoginProvider(id)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSaveAndTestTakesTheTestsGates(t *testing.T) {
	eachKindIn(t, noDirectoryKinds, func(t *testing.T, k kindFlow) {
		f := k.routes().f
		op := k.(*oidcKindFlow).op
		id := saveAndTestLogin(t, k)
		// Something waits in the pending slot already, so a refused save
		// shows as the slot left as it was.
		if rec := doReq(t, f.h, "POST", providerPath(id, "/credentials"), testToken,
			jsonBody(t, pasteFields(k.kind(), op), true)); rec.Code != http.StatusOK {
			t.Fatalf("the first save = %d %s", rec.Code, rec.Body)
		}
		digest := slotDigest(t, f, id)
		before := mustStored(t, f, id)
		unchanged := func(what string) {
			t.Helper()
			if d := slotDigest(t, f, id); d != digest {
				t.Fatalf("%s saved the details", what)
			}
			if p := mustStored(t, f, id); p.ClientID != before.ClientID || p.Enabled != before.Enabled ||
				!p.VerifiedAt.Equal(*before.VerifiedAt) {
				t.Fatalf("%s changed the login: %+v, was %+v", what, p, before)
			}
			noStart(t, what, f)
		}
		session := elevatedAdmin(t, f)

		wantRefusal(t, "save and test from a device token", doReq(t, f.h, "POST", providerPath(id, "/credentials"), testToken,
			saveAndTestBody(t, k, true, testAdminPassword)), http.StatusBadRequest, "web-session-only")
		unchanged("save and test from a device token")

		wantRefusal(t, "save and test without the step-up", f.req(t, "POST", providerPath(id, "/credentials"), session,
			saveAndTestBody(t, k, true, "")), http.StatusForbidden, "step-up-required")
		unchanged("save and test without the step-up")

		guesses := stepUpGuesses(f, metadb.DefaultAdminName)
		wantRefusal(t, "save and test with a wrong password", f.req(t, "POST", providerPath(id, "/credentials"), session,
			saveAndTestBody(t, k, true, "wrong")), http.StatusUnauthorized, "wrong-password")
		if n := stepUpGuesses(f, metadb.DefaultAdminName) - guesses; n != 1 {
			t.Fatalf("a wrong password counted %d guesses on the step-up lockout, want 1", n)
		}
		unchanged("save and test with a wrong password")

		op.Down(true)
		wantRefusal(t, "save and test while the issuer is down", saveAndTest(t, k, session, id),
			http.StatusServiceUnavailable, "provider-unavailable")
		op.Down(false)
		unchanged("save and test while the issuer is down")

		f.lockLogins(t)
		wantLocked(t, "save and test on a locked server", saveAndTest(t, k, session, id))
		f.unlockLogins(t, webAppHost)
		unchanged("save and test on a locked server")

		clearSeededAdminTOTP(t, f.db)
		wantRefusal(t, "save and test by an administrator owing a second factor", saveAndTest(t, k, session, id),
			http.StatusForbidden, "two-factor-setup-required")
		unchanged("save and test by an administrator owing a second factor")
	})
}

func TestSaveAndTestIsTheSameStart(t *testing.T) {
	eachKindIn(t, noDirectoryKinds, func(t *testing.T, k kindFlow) {
		f := k.routes().f
		op := k.(*oidcKindFlow).op
		id := saveAndTestLogin(t, k)
		session := elevatedAdmin(t, f)
		resaves := []struct {
			name string
			save func()
		}{
			{"a typed save", func() {
				if rec := doReq(t, f.h, "POST", providerPath(id, "/credentials"), testToken,
					jsonBody(t, pasteFields(k.kind(), op), true)); rec.Code != http.StatusOK {
					t.Fatalf("the typed save = %d %s", rec.Code, rec.Body)
				}
			}},
			{"a paste", func() { pasteInto(t, k, id) }},
		}
		for _, c := range resaves {
			authURL, cookie := startedTest(t, saveAndTest(t, k, session, id))
			purpose, username, digest := testStartRow(t, f)
			if purpose != purposeTest || username != metadb.DefaultAdminName || digest == "" || digest != slotDigest(t, f, id) {
				t.Fatalf("the start = %q for %q at %q, want a test for the admin of the save %q", purpose, username, digest,
					slotDigest(t, f, id))
			}
			c.save()
			asBoss(k)
			landsOn(t, slackFlow{f: f, id: id}.callback(t, backFrom(t, k, id, authURL), cookie),
				"/app/admin/teams/logins?login=login-expired")
			if p := mustStored(t, f, id); p.ClientID != "old-client" || !p.HasPending {
				t.Fatalf("after %s the login = %+v, want nothing adopted", c.name, p)
			}
		}
	})
}

func TestSlackRefusesTest(t *testing.T) {
	s := newSetupFixture(t)
	id := s.create(t).ID
	before := s.stored(t, id)
	wantRefusal(t, "a Slack save with a test", s.admin(t, "POST", providerPath(id, "/credentials"),
		`{"clientId":"c","clientSecret":"s","rosterToken":"xoxb-1","test":true`+adminStepUp(t)+`}`),
		http.StatusBadRequest, "invalid")
	if p := s.stored(t, id); p.HasCredentials != before.HasCredentials || p.HasPending || p.ClientID != before.ClientID {
		t.Fatalf("a refused Slack save changed the login: %+v, was %+v", p, before)
	}
}

// A paste link starts no test: its body has no "test", and a paste that
// carries one is refused and stores nothing.
func TestAPasteTakesNoTest(t *testing.T) {
	eachKindIn(t, noDirectoryKinds, func(t *testing.T, k kindFlow) {
		f := k.routes().f
		id := saveAndTestLogin(t, k)
		raw := setupFixture{f: f}.mintSetupLink(t, id)
		fields := pasteFields(k.kind(), k.(*oidcKindFlow).op)
		fields["test"] = true
		if rec := pasteBody(t, f, raw, jsonBody(t, fields, false)); rec.Code != http.StatusBadRequest {
			t.Fatalf("a paste with a test = %d %s, want 400", rec.Code, rec.Body)
		}
		if p := mustStored(t, f, id); p.HasPending {
			t.Fatalf("a refused paste stored details: %+v", p)
		}
		noStart(t, "a paste with a test", f)
	})
}

func TestSaveWithoutTestIsUnchanged(t *testing.T) {
	eachKindIn(t, noDirectoryKinds, func(t *testing.T, k kindFlow) {
		f := k.routes().f
		id := saveAndTestLogin(t, k)
		session := elevatedAdmin(t, f)
		rec := f.req(t, "POST", providerPath(id, "/credentials"), session, saveAndTestBody(t, k, false, testAdminPassword))
		if rec.Code != http.StatusOK {
			t.Fatalf("the save = %d %s", rec.Code, rec.Body)
		}
		var fields map[string]any
		unmarshal(t, rec, &fields)
		if _, has := fields["url"]; has || fields["pending"] != true || fields["provider"] == nil || len(fields) != 2 {
			t.Fatalf("the save answered %s, want pending and the login alone", rec.Body)
		}
		if loginCookieOf(rec) != "" {
			t.Fatalf("the save set %v", rec.Header().Values("Set-Cookie"))
		}
		noStart(t, "a save without a test", f)
		if p := mustStored(t, f, id); !p.HasPending || p.ClientID != "old-client" {
			t.Fatalf("the login after the save = %+v", p)
		}
	})
}

// downAfterDiscovery is a transport that takes the fake issuer down once it
// has answered its first discovery document.
type downAfterDiscovery struct {
	inner http.RoundTripper
	op    *oidctest.Fake
}

// Unwrap names the transport it wraps, whose scheme rule it keeps.
func (d downAfterDiscovery) Unwrap() http.RoundTripper { return d.inner }

func (d downAfterDiscovery) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := d.inner.RoundTrip(r)
	if strings.HasSuffix(r.URL.Path, wellKnown) {
		d.op.Down(true)
	}
	return resp, err
}

// A save that holds but whose test cannot start keeps the details pending,
// stores no start, and the administrator presses Test again.
func TestSaveAndTestKeepsTheSaveWhenTheStartFails(t *testing.T) {
	eachKindIn(t, noDirectoryKinds, func(t *testing.T, k kindFlow) {
		f := k.routes().f
		op := k.(*oidcKindFlow).op
		id := saveAndTestLogin(t, k)
		session := elevatedAdmin(t, f)
		client := op.HTTP()
		client.Transport = downAfterDiscovery{inner: client.Transport, op: op}
		f.hd.logins.outbound = client
		rec := saveAndTest(t, k, session, id)
		wantRefusal(t, "save and test with the issuer gone after its discovery", rec,
			http.StatusServiceUnavailable, "provider-unavailable")
		if loginCookieOf(rec) != "" {
			t.Fatalf("a failed start set %v", rec.Header().Values("Set-Cookie"))
		}
		noStart(t, "a save whose start failed", f)
		pc, err := f.db.PendingCredentials(id)
		if err != nil || pc.ClientID != oidctest.ClientID || pc.Issuer != op.Issuer() {
			t.Fatalf("pending after a failed start = %+v, %v; want the saved details", pc, err)
		}
		if p := mustStored(t, f, id); p.ClientID != "old-client" {
			t.Fatalf("the login after a failed start = %+v", p)
		}

		op.Down(false)
		f.hd.logins.outbound = op.HTTP()
		if rec := f.req(t, "POST", providerPath(id, "/test"), session, naming(t, f, id, testPassword)); rec.Code != http.StatusOK {
			t.Fatalf("the test after a failed start = %d %s", rec.Code, rec.Body)
		}
	})
}

// A save-and-test starts the test of the very save it made: once a later
// save has replaced it, even with the same values, the start is refused
// 410 login-expired before the provider is asked, and none is stored.
func TestSaveAndTestBindsToItsOwnSave(t *testing.T) {
	eachKindIn(t, []string{"oidc"}, func(t *testing.T, k kindFlow) {
		f := k.routes().f
		op := k.(*oidcKindFlow).op
		id := saveAndTestLogin(t, k)
		pc := metadb.PendingCredentials{ClientID: oidctest.ClientID, ClientSecret: oidctest.ClientSecret,
			Issuer: op.Issuer(), Label: providerLabel, Tenants: []metadb.LoginTenant{{ID: op.Issuer(), Label: providerLabel}}}
		mine, err := f.db.SavePendingSlot(id, pc)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.SavePendingSlot(id, pc); err != nil {
			t.Fatal(err)
		}
		served := op.Served()
		rec := httptest.NewRecorder()
		r := httptest.NewRequest("POST", providerPath(id, "/credentials"), nil)
		if _, ok := f.hd.testSaved(rec, r, &testHold{state: "a-held-state", now: time.Now()}, mustStored(t, f, id), mine); ok {
			t.Fatal("a test started for a save another save of the same values replaced")
		}
		wantRefusal(t, "a test of a replaced save", rec, http.StatusGone, "login-expired")
		if got := savedIn(t, rec); got != mine || got == slotDigest(t, f, id) {
			t.Fatalf("a test of a replaced save names the save %q, want this request's %q, not the one waiting", got, mine)
		}
		noStart(t, "a test of a replaced save", f)
		if n := op.Served() - served; n != 0 {
			t.Fatalf("a test of a replaced save sent the issuer %d requests", n)
		}
	})
}

// savedIn is the "saved" a refusal's body names, "" for none; it fails when
// the body names one that is not a string.
func savedIn(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]any
	unmarshal(t, rec, &body)
	v, has := body["saved"]
	if !has {
		return ""
	}
	d, ok := v.(string)
	if !ok || d == "" {
		t.Fatalf("the refusal names the save %v", v)
	}
	return d
}

// A save-and-test refused after its save names that save ("saved", its
// digest), so the web client tells its own save from one made earlier; a
// refusal before the save names none.
func TestARefusalAfterTheSaveNamesTheSave(t *testing.T) {
	eachKindIn(t, noDirectoryKinds, func(t *testing.T, k kindFlow) {
		f := k.routes().f
		op := k.(*oidcKindFlow).op
		id := saveAndTestLogin(t, k)
		session := elevatedAdmin(t, f)

		// Before the save: nothing names a save.
		op.Down(true)
		rec := saveAndTest(t, k, session, id)
		wantRefusal(t, "save and test while the issuer is down", rec, http.StatusServiceUnavailable, "provider-unavailable")
		op.Down(false)
		if d := savedIn(t, rec); d != "" {
			t.Fatalf("a refusal before the save names the save %q", d)
		}
		rec = f.req(t, "POST", providerPath(id, "/credentials"), session, saveAndTestBody(t, k, true, "wrong"))
		wantRefusal(t, "save and test with a wrong password", rec, http.StatusUnauthorized, "wrong-password")
		if d := savedIn(t, rec); d != "" {
			t.Fatalf("a wrong password names the save %q", d)
		}
		now := time.Now()
		for i := range loginStartsHeldMax {
			ip := fmt.Sprintf("10.%d.%d.1", i/256, i%256)
			if _, ok, err := f.hd.loginStarts.hold("full-"+ip, ip, now); !ok || err != nil {
				t.Fatalf("hold %d: %v %v", i, ok, err)
			}
		}
		rec = saveAndTest(t, k, session, id)
		if rec.Code != http.StatusServiceUnavailable || savedIn(t, rec) != "" {
			t.Fatalf("save and test with the book full = %d %s, want 503 naming no save", rec.Code, rec.Body)
		}
		f.hd.loginStarts.mu.Lock()
		clear(f.hd.loginStarts.m)
		f.hd.loginStarts.mu.Unlock()
		if mustStored(t, f, id).HasPending {
			t.Fatal("a refusal before the save saved the details")
		}

		// After the save: the issuer gone once its discovery answered.
		client := op.HTTP()
		client.Transport = downAfterDiscovery{inner: client.Transport, op: op}
		f.hd.logins.outbound = client
		rec = saveAndTest(t, k, session, id)
		wantRefusal(t, "save and test with the issuer gone after its discovery", rec,
			http.StatusServiceUnavailable, "provider-unavailable")
		if d := savedIn(t, rec); d == "" || d != slotDigest(t, f, id) {
			t.Fatalf("a refusal after the save names the save %q, want the one waiting %q", d, slotDigest(t, f, id))
		}
		op.Down(false)
		f.hd.logins.outbound = op.HTTP()

		// After the save: the stored starts at their cap.
		defer func(n int) { metadb.LoginStartsMax = n }(metadb.LoginStartsMax)
		metadb.LoginStartsMax = 0
		rec = saveAndTest(t, k, session, id)
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("save and test past the stored starts' cap = %d %s, want 503 with Retry-After", rec.Code, rec.Body)
		}
		if d := savedIn(t, rec); d == "" || d != slotDigest(t, f, id) {
			t.Fatalf("a refusal past the stored starts' cap names the save %q, want the one waiting %q", d, slotDigest(t, f, id))
		}
		noOIDCSecretIn(t, "a refusal after the save", rec)
		noStart(t, "a refusal after the save", f)
	})
}
