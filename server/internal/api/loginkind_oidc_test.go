package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/oidctest"
	"hyperdrop/server/internal/metadb"
)

// oidcFixture is a setupFixture whose company logins reach a fake OpenID
// Connect issuer (op) through its client, with Google's and Microsoft's
// issuers at bases, a discovery server that reports every address it is
// asked about as its own issuer, with the three endpoints under it.
type oidcFixture struct {
	setupFixture
	op    *oidctest.Fake
	bases string
}

// newOIDCFixture is an oidcFixture; private is whether the server runs as a
// development server, where an issuer may be an http:// address.
func newOIDCFixture(t *testing.T, private bool) oidcFixture {
	t.Helper()
	s := newSetupFixture(t)
	op := oidctest.New(t)
	bases := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const doc = "/.well-known/openid-configuration"
		if !strings.HasSuffix(r.URL.Path, doc) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		issuer := "http://" + r.Host + strings.TrimSuffix(r.URL.Path, doc)
		json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
			"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys"})
	}))
	t.Cleanup(bases.Close)
	o := oidcFixture{setupFixture: s, op: op, bases: bases.URL}
	o.freshRegistry()
	s.f.hd.dep.AllowPrivate = private
	return o
}

// freshRegistry gives the server a new login registry reaching the fakes.
func (s oidcFixture) freshRegistry() {
	s.f.hd.logins = newLoginRegistry(s.f.db, s.fake.Endpoints())
	s.f.hd.logins.outbound = s.op.HTTP()
	s.f.hd.logins.oidcBases = OIDCBases{Google: s.bases, Microsoft: s.bases}
}

// createKind creates a login of kind over the API and answers its id.
func (s oidcFixture) createKind(t *testing.T, kind string) string {
	t.Helper()
	rec := s.admin(t, "POST", "/api/login-providers", `{"kind":"`+kind+`","defaultQuotaBytes":0}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("creating a %s login = %d %s", kind, rec.Code, rec.Body)
	}
	var p providerOut
	unmarshal(t, rec, &p)
	return p.ID
}

// drop deletes the login id, so another can be created.
func (s oidcFixture) drop(t *testing.T, id string) {
	t.Helper()
	if err := s.f.db.DeleteLoginProvider(id); err != nil {
		t.Fatal(err)
	}
}

// adopted is a login of kind holding the fake issuer's credentials,
// adopted as if a test sign-in had proved them, and turned on.
func (s oidcFixture) adopted(t *testing.T, kind string) string {
	t.Helper()
	id := s.createKind(t, kind)
	redirect, err := s.f.hd.redirectURL(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.SavePendingCredentials(id, metadb.PendingCredentials{ClientID: oidctest.ClientID,
		ClientSecret: oidctest.ClientSecret, Issuer: s.op.Issuer(), Label: "Acme SSO",
		Tenants: []metadb.LoginTenant{{ID: s.op.Issuer(), Label: "Acme SSO"}}}); err != nil {
		t.Fatal(err)
	}
	pc, err := s.f.db.PendingCredentials(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.AdoptPendingCredentials(id, metadb.Adoption{Proven: pc, RedirectURL: redirect}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.f.db.SetProviderEnabled(id, true, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	return id
}

// start begins a sign-in through the login id and answers the answer and
// the sign-in cookie.
func (s oidcFixture) start(t *testing.T, id string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	rec := s.f.req(t, "GET", "/login/"+id+"/start?keep=0&purpose=sign-in", "", "", navigation("same-origin"))
	return rec, loginCookieOf(rec)
}

// credentials posts body to the login id's credentials route.
func (s oidcFixture) credentials(t *testing.T, id, body string) *httptest.ResponseRecorder {
	t.Helper()
	return s.admin(t, "POST", providerPath(id, "/credentials"), body)
}

// jsonBody is fields as a JSON object, with the admin's step-up when
// stepUp; a nil field is left out.
func jsonBody(t *testing.T, fields map[string]any, stepUp bool) string {
	t.Helper()
	m := map[string]any{}
	for k, v := range fields {
		if v != nil {
			m[k] = v
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if !stepUp {
		return string(b)
	}
	return strings.TrimSuffix(string(b), "}") + adminStepUp(t) + "}"
}

// noOIDCSecretIn fails t when the answer carries the fake issuer's secret.
func noOIDCSecretIn(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if strings.Contains(rec.Body.String(), oidctest.ClientSecret) {
		t.Fatalf("%s carries the client secret: %s", what, rec.Body)
	}
}

func TestCreateEachKind(t *testing.T) {
	s := newOIDCFixture(t, false)
	for _, c := range []struct {
		kind, name string
		slack      bool
	}{
		{"slack", "Slack", true},
		{"google", "Google Workspace", false},
		{"microsoft", "Microsoft Entra ID", false},
		{"okta", "Okta", false},
		{"oidc", "", false},
	} {
		rec := s.admin(t, "POST", "/api/login-providers", `{"kind":"`+c.kind+`","defaultQuotaBytes":0}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("creating a %s login = %d %s", c.kind, rec.Code, rec.Body)
		}
		var raw map[string]json.RawMessage
		unmarshal(t, rec, &raw)
		var p struct {
			ID           string          `json:"id"`
			Kind         string          `json:"kind"`
			Name         *string         `json:"name"`
			Capabilities map[string]bool `json:"capabilities"`
			Directory    map[string]any  `json:"directory"`
			StartURL     string          `json:"startUrl"`
			RedirectURL  string          `json:"redirectURL"`
		}
		unmarshal(t, rec, &p)
		if p.Kind != c.kind || p.Name == nil || *p.Name != c.name {
			t.Fatalf("%s: kind and name = %s %s", c.kind, raw["kind"], raw["name"])
		}
		want := map[string]bool{"groups": c.slack, "messages": c.slack, "picks": c.slack, "scim": false}
		if len(p.Capabilities) != len(want) {
			t.Fatalf("%s: capabilities = %v, want %v", c.kind, p.Capabilities, want)
		}
		for k, v := range want {
			if got, ok := p.Capabilities[k]; !ok || got != v {
				t.Fatalf("%s: capabilities = %v, want %v", c.kind, p.Capabilities, want)
			}
		}
		if p.Directory["kind"] != "none" || p.Directory["state"] != "none" {
			t.Fatalf("%s: directory = %v, want none and none", c.kind, p.Directory)
		}
		base := "https://" + webAppHost + "/login/" + p.ID
		if p.StartURL != base+"/start" || p.RedirectURL != base+"/callback" {
			t.Fatalf("%s: startUrl %q, redirectURL %q", c.kind, p.StartURL, p.RedirectURL)
		}
		s.drop(t, p.ID)
	}
	wantRefusal(t, "a SAML login", s.admin(t, "POST", "/api/login-providers", `{"kind":"saml","defaultQuotaBytes":0}`),
		http.StatusBadRequest, "invalid")
	s.f.lockLogins(t)
	wantLocked(t, "an Okta login on a locked server", s.admin(t, "POST", "/api/login-providers", `{"kind":"okta","defaultQuotaBytes":0}`))
	if list, _ := s.f.db.LoginProviders(); len(list) != 0 {
		t.Fatalf("logins = %+v, want none", list)
	}
}

func TestOIDCCredentialsLandPending(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.createKind(t, "oidc")
	fields := map[string]any{"issuer": s.op.Issuer(), "clientId": oidctest.ClientID,
		"clientSecret": oidctest.ClientSecret, "label": "Acme SSO"}
	wantRefusal(t, "credentials without the step-up", s.credentials(t, id, jsonBody(t, fields, false)),
		http.StatusForbidden, "step-up-required")
	if p := s.stored(t, id); p.HasPending || p.HasCredentials {
		t.Fatalf("credentials were stored without the step-up: %+v", p)
	}
	rec := s.credentials(t, id, jsonBody(t, fields, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("credentials = %d %s", rec.Code, rec.Body)
	}
	noOIDCSecretIn(t, "the credentials answer", rec)
	var out struct {
		Pending  bool `json:"pending"`
		Provider *struct {
			HasPending     bool `json:"hasPending"`
			HasCredentials bool `json:"hasCredentials"`
			Pending        *struct {
				Issuer   string `json:"issuer"`
				ClientID string `json:"clientId"`
				Label    string `json:"label"`
			} `json:"pending"`
		} `json:"provider"`
	}
	unmarshal(t, rec, &out)
	if !out.Pending || out.Provider == nil || !out.Provider.HasPending || out.Provider.HasCredentials ||
		out.Provider.Pending == nil || out.Provider.Pending.Issuer != s.op.Issuer() ||
		out.Provider.Pending.ClientID != oidctest.ClientID || out.Provider.Pending.Label != "Acme SSO" {
		t.Fatalf("credentials answer = %s", rec.Body)
	}
	get := s.admin(t, "GET", providerPath(id, ""), "")
	noOIDCSecretIn(t, "the login's answer", get)
	if !strings.Contains(get.Body.String(), `"pending":{`) {
		t.Fatalf("GET answers no pending details: %s", get.Body)
	}
	noOIDCSecretIn(t, "the list", s.admin(t, "GET", "/api/login-providers", ""))

	p := s.stored(t, id)
	if p.HasCredentials || p.ClientID != "" || p.VerifiedAt != nil || p.Enabled {
		t.Fatalf("the live login changed: %+v", p)
	}
	pc, err := s.f.db.PendingCredentials(id)
	if err != nil {
		t.Fatal(err)
	}
	if pc.ClientID != oidctest.ClientID || pc.ClientSecret != oidctest.ClientSecret || pc.Issuer != s.op.Issuer() ||
		pc.Label != "Acme SSO" || len(pc.Tenants) != 1 || pc.Tenants[0].ID != s.op.Issuer() {
		t.Fatalf("pending = %+v", pc)
	}
}

// credentialShape is one credentials request a login of kind refuses as 400
// invalid, naming word: base[kind] with fields set over it.
type credentialShape struct {
	kind   string
	fields map[string]any
	word   string
}

// credentialShapes answers the shape refusals of the OpenID Connect kinds:
// base is a well-shaped request's kind's own fields by kind, beside the
// client id and secret, and cases each change of one that is refused.
func credentialShapes() (base map[string]map[string]any, cases []credentialShape) {
	const guid = "6f1c2a3b-4d5e-4f60-8a9b-0c1d2e3f4a5b"
	base = map[string]map[string]any{
		"google":    {"domains": []string{"acme.com"}},
		"microsoft": {"tenantId": guid},
		"okta":      {"issuer": "https://acme.okta.com"},
		"oidc":      {"issuer": "https://sso.acme.com", "label": "Acme SSO"},
	}
	domains21 := make([]string, 21)
	for i := range domains21 {
		domains21[i] = "d" + strings.Repeat("x", i) + ".acme.com"
	}
	cases = []credentialShape{
		{"oidc", map[string]any{"label": nil}, "label"},
		{"oidc", map[string]any{"label": strings.Repeat("a", 61)}, "label"},
		{"oidc", map[string]any{"label": "Acme\nSSO"}, "label"},
		{"google", map[string]any{"domains": []string{}}, "domain"},
		{"google", map[string]any{"domains": nil}, "domain"},
		{"google", map[string]any{"domains": domains21}, "domain"},
		{"google", map[string]any{"domains": []string{"@acme.com"}}, "domain"},
		{"google", map[string]any{"domains": []string{"acme"}}, "domain"},
		{"google", map[string]any{"domains": []string{"acme.com", " ACME.com"}}, "domain"},
		{"microsoft", map[string]any{"tenantId": "common"}, "tenant"},
		{"microsoft", map[string]any{"tenantId": "organizations"}, "tenant"},
		{"microsoft", map[string]any{"tenantId": "consumers"}, "tenant"},
		{"microsoft", map[string]any{"tenantId": "acme.onmicrosoft.com"}, "tenant"},
		{"microsoft", map[string]any{"tenantId": guid + "0"}, "tenant"},
		{"microsoft", map[string]any{"tenantId": nil}, "tenant"},
		{"okta", map[string]any{"issuer": "http://acme.okta.com"}, "issuer"},
		{"oidc", map[string]any{"requiredValue": "staff"}, "claim"},
		{"okta", map[string]any{"requiredClaim": "groups", "requiredValue": "staff"}, "claim"},
		{"google", map[string]any{"issuer": "https://accounts.google.com"}, "issuer"},
		{"microsoft", map[string]any{"issuer": "https://login.microsoftonline.com/" + guid + "/v2.0"}, "issuer"},
	}
	for _, kind := range []string{"google", "microsoft", "okta", "oidc"} {
		cases = append(cases,
			credentialShape{kind, map[string]any{"confirmPending": true}, "confirm"},
			credentialShape{kind, map[string]any{"rosterToken": "xoxb-1"}, "bot token"})
	}
	return base, cases
}

func TestCredentialShapes(t *testing.T) {
	s := newOIDCFixture(t, false)
	base, cases := credentialShapes()
	ids := map[string]string{}
	current := ""
	for _, c := range cases {
		if current != c.kind {
			if id := ids[current]; id != "" {
				s.drop(t, id)
			}
			ids[c.kind] = s.createKind(t, c.kind)
			current = c.kind
		}
		fields := map[string]any{"clientId": oidctest.ClientID, "clientSecret": oidctest.ClientSecret}
		for k, v := range base[c.kind] {
			fields[k] = v
		}
		for k, v := range c.fields {
			fields[k] = v
		}
		// No step-up: the shape is answered before it is asked for.
		rec := s.credentials(t, ids[c.kind], jsonBody(t, fields, false))
		what := c.kind + " " + jsonBody(t, c.fields, false)
		wantRefusal(t, what, rec, http.StatusBadRequest, "invalid")
		var body struct {
			Error string `json:"error"`
		}
		unmarshal(t, rec, &body)
		if !strings.Contains(strings.ToLower(body.Error), c.word) {
			t.Errorf("%s: the refusal %q does not name the %s", what, body.Error, c.word)
		}
		if s.stored(t, ids[c.kind]).HasPending {
			t.Fatalf("%s: a refused shape was stored", what)
		}
	}
}

func TestGoogleAndMicrosoftIssuers(t *testing.T) {
	s := newOIDCFixture(t, false)
	id := s.createKind(t, "google")
	rec := s.credentials(t, id, jsonBody(t, map[string]any{"clientId": oidctest.ClientID,
		"clientSecret": oidctest.ClientSecret, "domains": []string{" Acme.COM ", "acme.org"}}, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("google credentials = %d %s", rec.Code, rec.Body)
	}
	pc, err := s.f.db.PendingCredentials(id)
	if err != nil {
		t.Fatal(err)
	}
	if pc.Issuer != s.bases || len(pc.Tenants) != 2 || pc.Tenants[0].ID != "acme.com" || pc.Tenants[1].ID != "acme.org" ||
		pc.Label != "acme.com" {
		t.Fatalf("google pending = %+v, want issuer %s and the lowercased domains", pc, s.bases)
	}
	var out providerOut
	unmarshal(t, s.admin(t, "GET", providerPath(id, ""), ""), &out)
	if out.Pending == nil || strings.Join(out.Pending.Domains, ",") != "acme.com,acme.org" {
		t.Fatalf("google pending answer = %+v", out.Pending)
	}
	s.drop(t, id)

	id = s.createKind(t, "microsoft")
	const tenant = "6F1C2A3B-4D5E-4F60-8A9B-0C1D2E3F4A5B"
	lower := strings.ToLower(tenant)
	rec = s.credentials(t, id, jsonBody(t, map[string]any{"clientId": oidctest.ClientID,
		"clientSecret": oidctest.ClientSecret, "tenantId": tenant}, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("microsoft credentials = %d %s", rec.Code, rec.Body)
	}
	if pc, err = s.f.db.PendingCredentials(id); err != nil {
		t.Fatal(err)
	}
	if pc.Issuer != s.bases+"/"+lower+"/v2.0" || len(pc.Tenants) != 1 || pc.Tenants[0].ID != lower || pc.Label != "" {
		t.Fatalf("microsoft pending = %+v", pc)
	}
	unmarshal(t, s.admin(t, "GET", providerPath(id, ""), ""), &out)
	if out.Pending == nil || out.Pending.TenantID != lower {
		t.Fatalf("microsoft pending answer = %+v", out.Pending)
	}
}

func TestIssuerSpellings(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.createKind(t, "okta")
	iss := s.op.Issuer()
	body := func(issuer string) string {
		return jsonBody(t, map[string]any{"issuer": issuer, "clientId": oidctest.ClientID,
			"clientSecret": oidctest.ClientSecret}, true)
	}
	s.op.DiscoveryIssuer("https://other.example")
	rec := s.credentials(t, id, body(iss))
	wantRefusal(t, "an address reporting another issuer", rec, http.StatusBadRequest, "invalid")
	if !strings.Contains(rec.Body.String(), "https://other.example") {
		t.Fatalf("the refusal does not name the reported issuer: %s", rec.Body)
	}
	s.op.DiscoveryIssuer("")
	s.op.Down(true)
	wantRefusal(t, "an issuer that is down", s.credentials(t, id, body(iss)), http.StatusServiceUnavailable, "provider-unavailable")
	if s.stored(t, id).HasPending {
		t.Fatal("a refused issuer was stored")
	}
	s.op.Down(false)
	host, _ := url.Parse(iss)
	for _, typed := range []string{"  " + iss + "  ", iss + "/", iss + "/.well-known/openid-configuration"} {
		if rec := s.credentials(t, id, body(typed)); rec.Code != http.StatusOK {
			t.Fatalf("%q = %d %s", typed, rec.Code, rec.Body)
		}
		pc, err := s.f.db.PendingCredentials(id)
		if err != nil {
			t.Fatal(err)
		}
		if pc.Issuer != iss || len(pc.Tenants) != 1 || pc.Tenants[0].ID != iss || pc.Label != host.Host {
			t.Fatalf("%q: pending = %+v, want issuer %s", typed, pc, iss)
		}
	}
	// An issuer that reports itself with a trailing slash is taken as it
	// reports itself.
	s.op.DiscoveryIssuer(iss + "/")
	if rec := s.credentials(t, id, body(iss)); rec.Code != http.StatusOK {
		t.Fatalf("an issuer with a trailing slash = %d %s", rec.Code, rec.Body)
	}
	if pc, _ := s.f.db.PendingCredentials(id); pc.Issuer != iss+"/" {
		t.Fatalf("pending issuer = %q, want %q", pc.Issuer, iss+"/")
	}
}

func TestSavingNewCredentialsLeavesTheLiveLoginAlone(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.adopted(t, "oidc")
	before := s.stored(t, id)
	rec := s.credentials(t, id, jsonBody(t, map[string]any{"issuer": s.op.Issuer(), "clientId": "new-client",
		"clientSecret": "new-secret", "label": "Acme SSO"}, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("new credentials = %d %s", rec.Code, rec.Body)
	}
	after := s.stored(t, id)
	if after.ClientID != oidctest.ClientID || !after.Enabled || after.VerifiedAt == nil || !after.VerifiedAt.Equal(*before.VerifiedAt) {
		t.Fatalf("the live login changed: %+v", after)
	}
	if pc, _ := s.f.db.PendingCredentials(id); pc.ClientID != "new-client" {
		t.Fatalf("pending = %+v", pc)
	}
	start, _ := s.start(t, id)
	loc, err := url.Parse(start.Header().Get("Location"))
	if start.Code != http.StatusFound || err != nil || loc.Query().Get("client_id") != oidctest.ClientID {
		t.Fatalf("start = %d %s, want a redirect with the live client id", start.Code, start.Header().Get("Location"))
	}
}

func TestAStartCarriesPKCE(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.adopted(t, "oidc")
	rec, cookie := s.start(t, id)
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusFound || cookie == "" || loc.Query().Get("code_challenge") == "" ||
		loc.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("start = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	st, err := s.f.db.ConsumeLoginStart(cookie, time.Now())
	if err != nil || st.PKCEVerifier == "" {
		t.Fatalf("the oidc start = %+v, %v; want a PKCE verifier", st, err)
	}

	flow := newSlackFlow(t, false)
	rec, cookie = flow.start(t, false)
	if rec.Code != http.StatusFound || cookie == "" {
		t.Fatalf("slack start = %d %s", rec.Code, rec.Body)
	}
	if st, err := flow.f.db.ConsumeLoginStart(cookie, time.Now()); err != nil || st.PKCEVerifier != "" {
		t.Fatalf("the slack start = %+v, %v; want no PKCE verifier", st, err)
	}
	if strings.Contains(rec.Header().Get("Location"), "code_challenge") {
		t.Fatalf("the slack start sends a PKCE challenge: %s", rec.Header().Get("Location"))
	}
}

func TestSessionLimitInTheAnswer(t *testing.T) {
	s := newOIDCFixture(t, false)
	id := s.createKind(t, "oidc")
	var out struct {
		SessionLimit map[string]int64 `json:"sessionLimit"`
	}
	unmarshal(t, s.admin(t, "GET", providerPath(id, ""), ""), &out)
	if len(out.SessionLimit) != 3 || out.SessionLimit["web"] != 604800 || out.SessionLimit["webIdle"] != 86400 ||
		out.SessionLimit["apps"] != 2592000 {
		t.Fatalf("sessionLimit = %v", out.SessionLimit)
	}
	s.drop(t, id)

	slack := s.configured(t)
	rec := s.admin(t, "GET", providerPath(slack, ""), "")
	if strings.Contains(rec.Body.String(), "sessionLimit") {
		t.Fatalf("a verified Slack login answers a session limit: %s", rec.Body)
	}
	var dir struct {
		Directory map[string]string `json:"directory"`
	}
	unmarshal(t, rec, &dir)
	if dir.Directory["kind"] != "pull" || dir.Directory["state"] != "active" {
		t.Fatalf("a verified Slack login's directory = %v", dir.Directory)
	}
}

// The registry builds a provider from the pending slot for its test, and
// keeps none of what it builds there.
func TestThePendingProviderIsNeverKept(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.createKind(t, "okta")
	if _, _, err := s.f.hd.logins.pending(context.Background(), s.stored(t, id)); !errors.Is(err, errNothingPending) {
		t.Fatalf("pending with nothing waiting = %v, want errNothingPending", err)
	}
	rec := s.credentials(t, id, jsonBody(t, map[string]any{"issuer": s.op.Issuer(), "clientId": oidctest.ClientID,
		"clientSecret": oidctest.ClientSecret}, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("credentials = %d %s", rec.Code, rec.Body)
	}
	prov, pc, err := s.f.hd.logins.pending(context.Background(), s.stored(t, id))
	if err != nil || prov == nil || pc.ClientID != oidctest.ClientID || pc.Issuer != s.op.Issuer() {
		t.Fatalf("pending = %v, %+v, %v", prov, pc, err)
	}
	if n := len(s.f.hd.logins.built); n != 0 {
		t.Fatalf("the registry keeps %d logins after building pending credentials", n)
	}
	s.op.Down(true)
	if _, _, err := s.f.hd.logins.pending(context.Background(), s.stored(t, id)); !errors.Is(err, companylogin.ErrUnreachable) {
		t.Fatalf("pending with the issuer down = %v, want unreachable", err)
	}
}

// A discovery document that leaves out the authorization endpoint, the
// token endpoint or the signing keys address is refused where the details
// are read, 400 invalid, before anything is saved or started: on a save,
// on a save that starts its test, and on a paste.
func TestAnIncompleteDiscoveryDocumentIsRefused(t *testing.T) {
	const want = "This address does not answer as a complete OpenID Connect issuer. Check the address and try again."
	for _, left := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri"} {
		t.Run(left, func(t *testing.T) {
			s := newLoginTestFixture(t)
			incomplete := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != wellKnown {
					http.NotFound(w, r)
					return
				}
				issuer := "http://" + r.Host
				doc := map[string]string{"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
					"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys"}
				delete(doc, left)
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(doc)
			}))
			t.Cleanup(incomplete.Close)
			id := s.createKind(t, "oidc")
			fields := map[string]any{"issuer": incomplete.URL, "clientId": oidctest.ClientID,
				"clientSecret": oidctest.ClientSecret, "label": "Acme SSO"}
			refused := func(what string, rec *httptest.ResponseRecorder) {
				t.Helper()
				wantRefusal(t, what, rec, http.StatusBadRequest, "invalid")
				var body struct {
					Error string `json:"error"`
				}
				unmarshal(t, rec, &body)
				if body.Error != want {
					t.Fatalf("%s says %q, want %q", what, body.Error, want)
				}
				if savedIn(t, rec) != "" {
					t.Fatalf("%s names a save: %s", what, rec.Body)
				}
				if p := s.stored(t, id); p.HasPending || p.HasCredentials {
					t.Fatalf("%s stored details: %+v", what, p)
				}
				noStart(t, what, s.f)
			}
			refused("a save", s.credentials(t, id, jsonBody(t, fields, true)))
			test := map[string]any{"test": true, "currentPassword": testAdminPassword}
			for k, v := range fields {
				test[k] = v
			}
			refused("a save and test", s.f.req(t, "POST", providerPath(id, "/credentials"), s.session, jsonBody(t, test, false)))
			raw := s.mintSetupLink(t, id)
			refused("a paste", pasteBody(t, s.f, raw, jsonBody(t, fields, false)))
		})
	}
}
