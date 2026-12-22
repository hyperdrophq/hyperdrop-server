package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login/oidctest"
	"hyperdrop/server/internal/login/slacktest"
	"hyperdrop/server/internal/metadb"
)

func TestThePickMessageNamesTheAccountAndTheAppsButton(t *testing.T) {
	got := pickMessage("Chris", "https://files.example.com", metadb.LoginProvider{Kind: "slack", Label: "Acme"})
	want := "Hi Chris, you can now sign in to files.example.com with your Acme Slack account.\n" +
		"On your phone or computer, go to https://files.example.com/join and choose Open in HyperDrop. In the app, choose Continue with Slack.\n" +
		"To use just your browser, go to https://files.example.com/app/sign-in and choose Continue with Slack."
	if got != want {
		t.Fatalf("the pick message\n got %q\nwant %q", got, want)
	}
	for _, label := range []string{"", "Slack"} {
		got := pickMessage("", "https://h", metadb.LoginProvider{Kind: "slack", Label: label})
		if !strings.HasPrefix(got, "Hi, you can now sign in to h with your Slack account.\n") {
			t.Fatalf("the pick message of a login labelled %q = %q", label, got)
		}
	}
}

// The paste link of every kind: whoever holds it reads the addresses to
// enter in the provider's app and pastes the app's details back, which wait
// in the login's pending slot until the administrator brings them in, Slack's
// by confirming them, every other kind's by a test sign-in.

// pasteFields are a well-shaped paste for a login of kind, reaching the fake
// issuer op as eachKind's flows do.
func pasteFields(kind string, op *oidctest.Fake) map[string]any {
	fields := map[string]any{"clientId": oidctest.ClientID, "clientSecret": oidctest.ClientSecret}
	switch kind {
	case "google":
		fields["domains"] = []string{flowDomain}
	case "microsoft":
		fields["tenantId"] = flowTenant
	case "okta":
		fields["issuer"] = op.Issuer()
	case "oidc", "authentik":
		fields["issuer"], fields["label"] = op.Issuer(), providerLabel
	case "keycloak":
		fields["issuer"], fields["label"] = op.Issuer(), providerLabel
		fields["requiredClaim"], fields["requiredValue"] = "groups", flowGroup
	}
	return fields
}

// pasteInfo is the paste page's read.
type pasteInfo struct {
	Server        string  `json:"server"`
	Name          string  `json:"name"`
	Kind          string  `json:"kind"`
	WorkspaceHint *string `json:"workspaceHint"`
	RedirectURL   *string `json:"redirectUrl"`
	StartURL      *string `json:"startUrl"`
}

// readPaste is the paste page's read of the link raw, failing unless it is
// 200.
func readPaste(t *testing.T, f webFixture, raw string, edit ...func(*http.Request)) pasteInfo {
	t.Helper()
	rec := f.req(t, "GET", "/api/web/login-setup/"+raw, "", "", edit...)
	if rec.Code != http.StatusOK {
		t.Fatalf("the paste page's read = %d %s", rec.Code, rec.Body)
	}
	noSecretIn(t, "the paste page's read", rec)
	noOIDCSecretIn(t, "the paste page's read", rec)
	var info pasteInfo
	unmarshal(t, rec, &info)
	return info
}

// pasteBody posts body to the paste link raw.
func pasteBody(t *testing.T, f webFixture, raw, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	return f.req(t, "POST", "/api/web/login-setup/"+raw, "", body, edit...)
}

// setupGuessesLeft is how many wrong guesses the address addr (host:port)
// has left on the paste page.
func setupGuessesLeft(f webFixture, addr string) int {
	host, _, _ := strings.Cut(addr, ":")
	return f.hd.limits.login.left(setupGuessPrefix+addrKey(host), time.Now())
}

// elevatedAdmin signs the seeded admin in on the web and elevates the
// session.
func elevatedAdmin(t *testing.T, f webFixture) string {
	t.Helper()
	session := f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	if rec := f.req(t, "POST", "/api/web/session/elevate", session, `{"currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("elevate = %d %s", rec.Code, rec.Body)
	}
	return session
}

func TestAPasteLinkForEachKind(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		switch k := k.(type) {
		case *slackKindFlow:
			s := newSetupFixtureOn(t, k.f)
			id := s.create(t).ID
			raw := s.mintSetupLink(t, id)
			info := readPaste(t, s.f, raw)
			if info.Kind != "slack" || info.Name != "Slack" || info.Server != webAppHost || info.WorkspaceHint == nil ||
				info.RedirectURL != nil || info.StartURL != nil {
				t.Fatalf("the paste page's read = %+v", info)
			}
			rec := s.paste(t, raw, slacktest.BotToken)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"workspace":"`+providerLabel+`"`) {
				t.Fatalf("the paste = %d %s", rec.Code, rec.Body)
			}
			noSecretIn(t, "the paste answer", rec)
			if p := s.stored(t, id); !p.HasPending || p.HasCredentials {
				t.Fatalf("after the paste = %+v, want pending only", p)
			}
			wantRefusal(t, "the spent link", s.f.req(t, "GET", "/api/web/login-setup/"+raw, "", ""), http.StatusGone, "login-expired")
			if rec := s.admin(t, "POST", providerPath(id, "/credentials"), `{"confirmPending":true`+adminStepUp(t)+`}`); rec.Code != http.StatusOK {
				t.Fatalf("confirming = %d %s", rec.Code, rec.Body)
			}
			if p := s.stored(t, id); !p.HasCredentials || p.HasPending || p.ClientID != slacktest.ClientID {
				t.Fatalf("after confirming = %+v", p)
			}
		case detailsFlow:
			f := k.routes().f
			f.hd.dep.AllowPrivate = true
			s := oidcFixture{setupFixture: setupFixture{f: f}}
			if err := f.db.SetWhoSeesWhom(metadb.WhoGroup, time.Now()); err != nil {
				t.Fatal(err)
			}
			id := s.createKind(t, k.kind())
			raw := s.mintSetupLink(t, id)
			info := readPaste(t, f, raw)
			base := "https://" + webAppHost + "/login/" + id
			if info.Kind != k.kind() || info.Server != webAppHost || info.WorkspaceHint != nil ||
				info.RedirectURL == nil || *info.RedirectURL != base+"/callback" || info.StartURL == nil || *info.StartURL != base+"/start" {
				t.Fatalf("the paste page's read = %+v", info)
			}
			rec := pasteBody(t, f, raw, jsonBody(t, k.fields(), false))
			if rec.Code != http.StatusOK {
				t.Fatalf("the paste = %d %s", rec.Code, rec.Body)
			}
			noOIDCSecretIn(t, "the paste answer", rec)
			p := s.stored(t, id)
			if !p.HasPending || p.HasCredentials || p.ClientID != "" || p.VerifiedAt != nil || p.Enabled {
				t.Fatalf("after the paste = %+v, want pending only", p)
			}
			pc, err := f.db.PendingCredentials(id)
			if err != nil {
				t.Fatal(err)
			}
			if !k.pendingIsNew(pc) || len(pc.Tenants) == 0 {
				t.Fatalf("pending = %+v", pc)
			}
			wantRefusal(t, "the spent link", f.req(t, "GET", "/api/web/login-setup/"+raw, "", ""), http.StatusGone, "login-expired")
			wantRefusal(t, "confirming pasted details", s.admin(t, "POST", providerPath(id, "/credentials"),
				`{"confirmPending":true`+adminStepUp(t)+`}`), http.StatusBadRequest, "invalid")
			if p := s.stored(t, id); p.HasCredentials || !p.HasPending {
				t.Fatalf("after a refused confirmation = %+v", p)
			}
			asAnna(k)
			lt := loginTestFixture{oidcFixture: s, session: elevatedAdmin(t, f)}
			authURL, cookie := lt.beginTest(t, id)
			landsOn(t, slackFlow{f: f, id: id}.callback(t, k.back(t, id, authURL), cookie), "/app/admin/teams/logins?tested="+id)
			if p := s.stored(t, id); !p.HasCredentials || p.HasPending || !k.isNew(p) || p.VerifiedAt == nil {
				t.Fatalf("after the test sign-in = %+v", p)
			}
		default:
			t.Fatalf("no paste steps for a %s login", k.kind())
		}
	})
}

// The paste page's read of a login holding live credentials names none of
// them.
func TestThePastePageNamesNoLiveCredentials(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.adopted(t, "okta")
	raw := s.mintSetupLink(t, id)
	rec := s.f.req(t, "GET", "/api/web/login-setup/"+raw, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("the paste page's read = %d %s", rec.Code, rec.Body)
	}
	for _, live := range []string{oidctest.ClientID, oidctest.ClientSecret, s.op.Issuer(), "Acme SSO"} {
		if strings.Contains(rec.Body.String(), live) {
			t.Fatalf("the paste page's read names %q: %s", live, rec.Body)
		}
	}
}

func TestAPasteLinkChecksTheShape(t *testing.T) {
	s := newOIDCFixture(t, false)
	base, cases := credentialShapes()
	cases = append(cases, credentialShape{"okta", map[string]any{"clientSecret": nil}, "secret"},
		credentialShape{"slack", map[string]any{"issuer": "https://acme.okta.com"}, "expected"},
		credentialShape{"slack", map[string]any{"rosterToken": nil}, "expected"})
	base["slack"] = map[string]any{"rosterToken": slacktest.BotToken}
	ids, raws := map[string]string{}, map[string]string{}
	current, n := "", 0
	good := func(kind string) map[string]any {
		fields := map[string]any{"clientId": oidctest.ClientID, "clientSecret": oidctest.ClientSecret}
		if kind == "slack" {
			fields["clientId"], fields["clientSecret"] = slacktest.ClientID, slacktest.ClientSecret
		}
		for k, v := range base[kind] {
			fields[k] = v
		}
		return fields
	}
	// done takes a good paste through the link of kind, which the refusals
	// left usable, and drops the login.
	done := func(kind string) {
		if kind == "" {
			return
		}
		if s.stored(t, ids[kind]).HasPending {
			t.Fatalf("%s: a refused paste was stored", kind)
		}
		readPaste(t, s.f, raws[kind])
		s.f.hd.dep.AllowPrivate = true
		fields := good(kind)
		switch kind {
		case "okta", "oidc":
			fields["issuer"] = s.op.Issuer()
		case "keycloak":
			op := oidctest.New(t)
			op.IssuerPath("/realms/acme")
			fields["issuer"] = op.Issuer()
		case "authentik":
			op := oidctest.New(t)
			op.IssuerPath("/application/o/hyperdrop/")
			fields["issuer"] = op.Issuer()
		}
		if rec := pasteBody(t, s.f, raws[kind], jsonBody(t, fields, false)); rec.Code != http.StatusOK {
			t.Fatalf("%s: a good paste after the refusals = %d %s", kind, rec.Code, rec.Body)
		}
		s.f.hd.dep.AllowPrivate = false
		s.drop(t, ids[kind])
	}
	for _, c := range cases {
		if current != c.kind {
			done(current)
			if c.kind == "slack" {
				ids[c.kind] = s.create(t).ID
			} else {
				ids[c.kind] = s.createKind(t, c.kind)
			}
			raw, err := s.f.db.MintSetupLink(ids[c.kind], time.Now())
			if err != nil {
				t.Fatal(err)
			}
			raws[c.kind] = raw
			current = c.kind
		}
		fields := good(c.kind)
		for k, v := range c.fields {
			fields[k] = v
		}
		n++
		addr := fmt.Sprintf("198.51.100.%d:5000", n)
		served := s.op.Served()
		rec := pasteBody(t, s.f, raws[c.kind], jsonBody(t, fields, false), from(addr))
		what := c.kind + " " + jsonBody(t, c.fields, false)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: the paste = %d %s, want 400", what, rec.Code, rec.Body)
		}
		noOIDCSecretIn(t, what, rec)
		if _, field := c.fields["confirmPending"]; !field {
			wantRefusal(t, what, rec, http.StatusBadRequest, "invalid")
			var body struct {
				Error string `json:"error"`
			}
			unmarshal(t, rec, &body)
			if !strings.Contains(strings.ToLower(body.Error), c.word) {
				t.Errorf("%s: the refusal %q does not name the %s", what, body.Error, c.word)
			}
		}
		if left := setupGuessesLeft(s.f, addr); left != pwFailLimit-1 {
			t.Fatalf("%s: %d guesses left, want %d: the refusal counts as a wrong guess", what, left, pwFailLimit-1)
		}
		if s.op.Served() != served {
			t.Fatalf("%s: a refused shape reached the issuer", what)
		}
	}
	done(current)
}

func TestAPastedIssuerIsRead(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.createKind(t, "okta")
	raw := s.mintSetupLink(t, id)
	body := jsonBody(t, pasteFields("okta", s.op), false)
	addr := "198.51.100.60:5000"

	// Nothing is fetched for a link that is not valid.
	served := s.op.Served()
	wantRefusal(t, "a paste through a wrong link", pasteBody(t, s.f, "wrong", body, from(addr)), http.StatusGone, "login-expired")
	s.f.lockLogins(t)
	wantLocked(t, "a paste on a locked server", pasteBody(t, s.f, raw, body, from(addr)))
	s.f.unlockLogins(t, webAppHost)
	if s.op.Served() != served {
		t.Fatal("a refused link reached the issuer")
	}
	left := setupGuessesLeft(s.f, addr)
	clock := &testClock{now: time.Now()}
	s.f.hd.pasteReads.now = clock.Now

	s.op.Down(true)
	rec := pasteBody(t, s.f, raw, body, from(addr))
	wantRefusal(t, "a paste while the issuer is down", rec, http.StatusServiceUnavailable, "provider-unavailable")
	noOIDCSecretIn(t, "the refusal", rec)
	if got := setupGuessesLeft(s.f, addr); got != left {
		t.Fatalf("%d guesses left after an unreachable issuer, %d before: it counted", got, left)
	}
	s.op.Down(false)
	clock.advance(pasteReadSpacing)
	s.op.DiscoveryIssuer("https://other.example")
	wantRefusal(t, "a paste of an address reporting another issuer", pasteBody(t, s.f, raw, body, from(addr)),
		http.StatusBadRequest, "invalid")
	s.op.DiscoveryIssuer("")
	clock.advance(pasteReadSpacing)
	if s.stored(t, id).HasPending {
		t.Fatal("a refused paste was stored")
	}
	readPaste(t, s.f, raw)
	if rec := pasteBody(t, s.f, raw, body, from(addr)); rec.Code != http.StatusOK {
		t.Fatalf("the paste once the issuer answers = %d %s", rec.Code, rec.Body)
	}
	if pc, _ := s.f.db.PendingCredentials(id); pc.Issuer != s.op.Issuer() {
		t.Fatalf("pending = %+v", pc)
	}
}

// A paste link whose issuer could not be read waits pasteReadSpacing before
// its issuer is read again: a paste inside the wait is 429 locked-out,
// fetching nothing and counting no guess, while a paste of the wrong shape
// is refused as ever.
func TestAFailedPasteWaitsBeforeTheNextRead(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.createKind(t, "okta")
	raw := s.mintSetupLink(t, id)
	body := jsonBody(t, pasteFields("okta", s.op), false)
	addr := "198.51.100.64:5000"
	clock := &testClock{now: time.Now()}
	s.f.hd.pasteReads.now = clock.Now

	for _, c := range []struct {
		what   string
		break_ func(bool)
		status int
		code   string
	}{
		{"an issuer that is down", s.op.Down, http.StatusServiceUnavailable, "provider-unavailable"},
		{"an address reporting another issuer", func(on bool) {
			if on {
				s.op.DiscoveryIssuer("https://other.example")
			} else {
				s.op.DiscoveryIssuer("")
			}
		}, http.StatusBadRequest, "invalid"},
	} {
		c.break_(true)
		wantRefusal(t, c.what, pasteBody(t, s.f, raw, body, from(addr)), c.status, c.code)
		left, served := setupGuessesLeft(s.f, addr), s.op.Served()
		c.break_(false)

		clock.advance(pasteReadSpacing - time.Second)
		rec := pasteBody(t, s.f, raw, body, from(addr))
		wantRefusal(t, c.what+": a paste inside the wait", rec, http.StatusTooManyRequests, "locked-out")
		if ra := rec.Header().Get("Retry-After"); ra != "1" {
			t.Fatalf("%s: Retry-After %q, want 1", c.what, ra)
		}
		if n := s.op.Served() - served; n != 0 {
			t.Fatalf("%s: a paste inside the wait sent the issuer %d requests", c.what, n)
		}
		if got := setupGuessesLeft(s.f, addr); got != left {
			t.Fatalf("%s: %d guesses left after a paste inside the wait, %d before", c.what, got, left)
		}
		wantRefusal(t, c.what+": a paste of the wrong shape inside the wait",
			pasteBody(t, s.f, raw, `{"clientId":"","clientSecret":"x","issuer":"`+s.op.Issuer()+`"}`, from(addr)),
			http.StatusBadRequest, "invalid")
		if got := setupGuessesLeft(s.f, addr); got != left-1 {
			t.Fatalf("%s: %d guesses left after a refused shape, want %d", c.what, got, left-1)
		}
		if s.stored(t, id).HasPending {
			t.Fatalf("%s: a refused paste was stored", c.what)
		}
		clock.advance(time.Second)
	}
	if rec := pasteBody(t, s.f, raw, body, from(addr)); rec.Code != http.StatusOK {
		t.Fatalf("the paste once the wait is over = %d %s", rec.Code, rec.Body)
	}
	if pc, _ := s.f.db.PendingCredentials(id); pc.Issuer != s.op.Issuer() {
		t.Fatalf("pending = %+v", pc)
	}
}

// Saving details into the pending slot, typed or pasted, changes nothing
// the live login signs people in with, so the provider built from it stays
// and a start goes on while the issuer is down.
func TestAPendingSaveKeepsTheLiveProvider(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.adopted(t, "okta")
	startsWithTheLiveClient := func(what string) {
		t.Helper()
		start, _ := s.start(t, id)
		loc, err := url.Parse(start.Header().Get("Location"))
		if start.Code != http.StatusFound || err != nil || loc.Query().Get("client_id") != oidctest.ClientID {
			t.Fatalf("%s: start = %d %s, want a redirect with the live client id", what, start.Code, start.Header().Get("Location"))
		}
	}
	startsWithTheLiveClient("the first start")
	if rec := s.credentials(t, id, jsonBody(t, map[string]any{"issuer": s.op.Issuer(), "clientId": "typed-client",
		"clientSecret": "typed-secret"}, true)); rec.Code != http.StatusOK {
		t.Fatalf("typed credentials = %d %s", rec.Code, rec.Body)
	}
	raw := s.mintSetupLink(t, id)
	s.op.Down(true)
	startsWithTheLiveClient("a start after a typed save and a new paste link, the issuer down")
	s.op.Down(false)
	if rec := pasteBody(t, s.f, raw, jsonBody(t, map[string]any{"issuer": s.op.Issuer(), "clientId": "pasted-client",
		"clientSecret": "pasted-secret"}, false)); rec.Code != http.StatusOK {
		t.Fatalf("the paste = %d %s", rec.Code, rec.Body)
	}
	if pc, _ := s.f.db.PendingCredentials(id); pc.ClientID != "pasted-client" {
		t.Fatalf("pending = %+v", pc)
	}
	s.op.Down(true)
	startsWithTheLiveClient("a start after a paste, the issuer down")
}

// A paste's refusal names only what a paste can send: never a confirmation,
// workspaces or a step-up, which only the administrator's route takes.
func TestAPasteRefusalNamesOnlyThePastesFields(t *testing.T) {
	s := newOIDCFixture(t, false)
	unsendable := []string{"confirmpending", "tenants", "currentpassword", "totp"}
	refusal := func(what string, rec *httptest.ResponseRecorder) string {
		t.Helper()
		wantRefusal(t, what, rec, http.StatusBadRequest, "invalid")
		var body struct {
			Error string `json:"error"`
		}
		unmarshal(t, rec, &body)
		for _, word := range unsendable {
			if strings.Contains(strings.ToLower(body.Error), word) {
				t.Fatalf("%s: the refusal %q names %s, which a paste cannot send", what, body.Error, word)
			}
		}
		return body.Error
	}

	id := s.create(t).ID
	raw, err := s.f.db.MintSetupLink(id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("x", setupValueMax+1)
	msg := refusal("a Slack paste with an over-long secret", pasteBody(t, s.f, raw, `{"clientId":"`+slacktest.ClientID+
		`","clientSecret":"`+long+`","rosterToken":"`+slacktest.BotToken+`"}`))
	if want := `expected {"clientId", "clientSecret", "rosterToken"}`; msg != want {
		t.Fatalf("a Slack paste's refusal = %q, want %q", msg, want)
	}
	s.drop(t, id)

	for kind, fields := range map[string]map[string]any{
		"google":    {"domains": []string{"acme"}},
		"microsoft": {"tenantId": "common"},
		"okta":      {"issuer": "http://acme.okta.com"},
		"oidc":      {"issuer": "https://sso.acme.com", "rosterToken": "xoxb-1", "label": "Acme SSO"},
	} {
		id := s.createKind(t, kind)
		raw, err := s.f.db.MintSetupLink(id, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		fields["clientId"], fields["clientSecret"] = oidctest.ClientID, oidctest.ClientSecret
		refusal("a malformed "+kind+" paste", pasteBody(t, s.f, raw, jsonBody(t, fields, false)))
		s.drop(t, id)
	}
}
