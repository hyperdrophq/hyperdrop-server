package api

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hyperdrop/server/internal/login/oidctest"
	"hyperdrop/server/internal/login/samltest"
	"hyperdrop/server/internal/login/slacktest"
	"hyperdrop/server/internal/metadb"
)

// The sign-in flow through a company login of every kind: the tests here
// run once per kind (eachKind), each against a server of its own, so what
// they assert holds for a login with a directory (Slack) and for one
// without (the OpenID Connect kinds, and SAML until its SCIM directory is
// active), whose provider's answer at sign-in is the membership.

// flowKinds are the kinds eachKind runs, by their stored names.
var flowKinds = []string{"slack", "google", "microsoft", "okta", "oidc", "keycloak", "authentik", "saml"}

// callbackKinds are the kinds whose provider's answer is judged at the
// callback; a SAML answer is judged at the ACS (loginacs.go).
var callbackKinds = []string{"slack", "google", "microsoft", "okta", "oidc", "keycloak", "authentik"}

// noDirectoryKinds are the kinds whose login has no directory.
var noDirectoryKinds = []string{"google", "microsoft", "okta", "oidc", "keycloak", "authentik", "saml"}

// The fixed values the OpenID Connect flows sign people in with: the
// Google login's domain, the Entra login's tenant id, the path of the
// Keycloak realm's issuer and of the authentik application's, and the group
// the Keycloak login requires.
const (
	flowDomain = "example.test"
	flowTenant = "6f1c2a3b-4d5e-4f60-8a9b-0c1d2e3f4a5b"
	flowRealm  = "/realms/acme"
	flowApp    = "/application/o/hyperdrop/"
	flowGroup  = "/hyperdrop-users"
)

// claimKinds is how each kind with a required claim takes one: optional, or
// required. A kind absent from it takes none.
var claimKinds = map[string]claimRule{"oidc": claimOptional, "authentik": claimOptional, "keycloak": claimRequired,
	"saml": claimOptional}

// kindFlow drives a browser, and an app's sign-in through the browser,
// through a company login of one kind on a server of its own. The login
// does not exist until live; every step after that runs against it.
type kindFlow interface {
	// kind is the login's stored kind.
	kind() string
	// live makes the login live, verified and on, labelled providerLabel
	// with a default quota of 1 GiB, auto-creating accounts when
	// autoCreate; called again, it only sets autoCreate.
	live(t *testing.T, autoCreate bool)
	// loginID is the login's id, "" before live.
	loginID() string
	// routes is the server and the login as the route helpers drive them
	// (slackFlow's start, callback, post, deviceStart, deviceInfo, confirm,
	// yes, connectStart, boundTo, and the helpers taking a slackFlow, such
	// as adminBound or newBrowserSignIn): those touch only the server and
	// the login's id. Only a Slack flow's routes reach a Slack fake.
	routes() slackFlow
	// person names who the provider signs in from now on: the person
	// subject, with email ("" for none) and name.
	person(subject, email, name string)
	// atProvider takes the browser to the provider's page at authURL as
	// the person, and answers where the provider sends it back to.
	atProvider(t *testing.T, authURL string) *url.URL
	// signIn runs a whole browser sign-in, from the start to the
	// callback's landing; edit changes every request on the way.
	signIn(t *testing.T, keep bool, edit ...func(*http.Request)) landing
	// deviceSignIn runs the browser from the app's request req through
	// the provider to the callback, and answers the callback's answer and
	// the sign-in cookie.
	deviceSignIn(t *testing.T, req browserSignInWire, edit ...func(*http.Request)) (*httptest.ResponseRecorder, string)
	// atConfirm runs deviceSignIn to the confirm page, failing unless the
	// callback lands there, and answers the sign-in cookie.
	atConfirm(t *testing.T, req browserSignInWire) string
	// connect runs a whole connect from Account from the web session
	// session with body, and answers the callback's answer.
	connect(t *testing.T, session, body string) *httptest.ResponseRecorder
	// deny makes the provider refuse the next sign-in at its page (the
	// person cancels).
	deny()
	// tamper makes the provider's proof of every sign-in from now on fail
	// to verify, while on.
	tamper(on bool)
}

// landing is where a browser sign-in lands.
type landing struct {
	// rec is the callback's answer.
	rec *httptest.ResponseRecorder
	// cookie is the sign-in cookie the start set.
	cookie string
	// session is the web session cookie the callback set, "" for none.
	session string
}

// detailsFlow is a kindFlow whose login's details an administrator types or
// someone pastes through a paste link: they wait in the login's pending
// slot until a test sign-in proves them. Every kind of noDirectoryKinds is
// one.
type detailsFlow interface {
	kindFlow
	// fields are well-shaped details reaching the provider, as a save or a
	// paste sends them.
	fields() map[string]any
	// back takes the browser from the provider's page at authURL, as the
	// person, to the callback of the login id, and answers that address.
	back(t *testing.T, id, authURL string) *url.URL
	// client is a login client reaching the provider; served counts what
	// every such client has sent it.
	client() *http.Client
	// served is how many requests the provider has been sent.
	served() int
	// signInsAsked is how many sign-in requests reached the provider's
	// page.
	signInsAsked() int
	// down makes the provider answer nothing while down.
	down(down bool)
	// wantStartsAt fails unless authURL is the provider's page for a
	// sign-in with fields.
	wantStartsAt(t *testing.T, authURL string)
	// oldPending puts details other than fields, of a provider of their
	// own, in the pending slot of the login id.
	oldPending(t *testing.T, id string)
	// isOld reports whether p is using oldPending's details.
	isOld(p metadb.LoginProvider) bool
	// isNew reports whether p is using fields' details.
	isNew(p metadb.LoginProvider) bool
	// pendingIsNew reports whether pc are fields' details.
	pendingIsNew(pc metadb.PendingCredentials) bool
	// breakStart makes every test start from now on fail once its save
	// holds, until mend, and answers the refusal's code ("" for none) with
	// its status 503.
	breakStart(t *testing.T) (code string, mend func())
	// publishes makes the provider's published details name rawURL as the
	// address field (a discovery document's endpoint), from now on.
	publishes(field, rawURL string)
}

// eachKind runs run once per kind of flowKinds, as a subtest named by the
// kind, each on a new server.
func eachKind(t *testing.T, run func(t *testing.T, k kindFlow)) {
	t.Helper()
	eachKindIn(t, flowKinds, run)
}

// eachKindIn is eachKind over kinds.
func eachKindIn(t *testing.T, kinds []string, run func(t *testing.T, k kindFlow)) {
	t.Helper()
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			f := newWebFixture(t, true)
			switch kind {
			case "slack":
				run(t, newSlackKindFlow(f))
			case "saml":
				run(t, newSAMLKindFlow(t, f))
			default:
				run(t, newOIDCKindFlow(t, f, kind))
			}
		})
	}
}

// flowSteps is what both flows share: the route helpers over the login
// (r), and the steps built from them and the provider's page (at). When
// land is set it takes the browser from the provider's page at authURL to
// where it lands, the callback carrying cookie or a refusal on the way, in
// place of at and the callback.
type flowSteps struct {
	r    slackFlow
	at   func(t *testing.T, authURL string) *url.URL
	land func(t *testing.T, authURL, cookie string, edit ...func(*http.Request)) *httptest.ResponseRecorder
}

// landAt is the browser from the provider's page at authURL to where it
// lands: land's answer, or the callback at's address names, carrying
// cookie.
func (s *flowSteps) landAt(t *testing.T, authURL, cookie string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	if s.land != nil {
		return s.land(t, authURL, cookie, edit...)
	}
	return s.r.callback(t, s.at(t, authURL), cookie, edit...)
}

func (s *flowSteps) loginID() string   { return s.r.id }
func (s *flowSteps) routes() slackFlow { return s.r }

func (s *flowSteps) signIn(t *testing.T, keep bool, edit ...func(*http.Request)) landing {
	t.Helper()
	rec, cookie := s.r.start(t, keep, edit...)
	if rec.Code != http.StatusFound {
		t.Fatalf("start = %d %s, want 302 to the provider", rec.Code, rec.Header().Get("Location"))
	}
	back := s.landAt(t, rec.Header().Get("Location"), cookie, edit...)
	l := landing{rec: back, cookie: cookie}
	for _, c := range back.Result().Cookies() {
		if c.Name == webCookie && c.MaxAge >= 0 {
			l.session = c.Value
		}
	}
	return l
}

func (s *flowSteps) deviceSignIn(t *testing.T, req browserSignInWire, edit ...func(*http.Request)) (*httptest.ResponseRecorder, string) {
	t.Helper()
	rec, cookie := s.r.deviceStart(t, s.r.id, req.ID, edit...)
	if rec.Code != http.StatusFound || cookie == "" {
		t.Fatalf("the device start = %d to %q, want 302 to the provider with a sign-in cookie", rec.Code, rec.Header().Get("Location"))
	}
	edit = append([]func(*http.Request){onTheAppsDevice}, edit...)
	return s.landAt(t, rec.Header().Get("Location"), cookie, edit...), cookie
}

func (s *flowSteps) atConfirm(t *testing.T, req browserSignInWire) string {
	t.Helper()
	rec, cookie := s.deviceSignIn(t, req)
	landsOn(t, rec, "/app/sign-in?step=device")
	return cookie
}

func (s *flowSteps) connect(t *testing.T, session, body string) *httptest.ResponseRecorder {
	t.Helper()
	authURL, cookie := s.r.connectStart(t, session, body)
	return s.landAt(t, authURL, cookie)
}

// slackKindFlow is a kindFlow over setUpSlack's login and the Slack fake.
type slackKindFlow struct {
	flowSteps
	f      webFixture
	next   string
	denied bool
}

func newSlackKindFlow(f webFixture) *slackKindFlow {
	k := &slackKindFlow{f: f}
	k.r = slackFlow{f: f}
	k.at = k.atProvider
	return k
}

func (k *slackKindFlow) kind() string { return "slack" }

func (k *slackKindFlow) live(t *testing.T, autoCreate bool) {
	t.Helper()
	if k.r.id != "" {
		if err := k.f.db.SetProviderAdmission(k.r.id, autoCreate, 1<<30); err != nil {
			t.Fatal(err)
		}
		return
	}
	fake, id := setUpSlack(t, k.f, autoCreate)
	k.r = slackFlow{f: k.f, fake: fake, id: id}
}

// person adds the person to the fake's workspace, a full member, replacing
// whoever it knew by that id.
func (k *slackKindFlow) person(subject, email, name string) {
	handle, _, _ := strings.Cut(email, "@")
	if handle == "" {
		handle = strings.ToLower(subject)
	}
	k.r.fake.AddUser(slacktest.User{ID: subject, TeamID: slacktest.Team, Name: handle, RealName: name, Email: email})
	k.next = subject
}

// atProvider is the fake's authorize page as the person; after deny, the
// person cancels at Slack, which sends the browser back with
// error=access_denied and the start's state.
func (k *slackKindFlow) atProvider(t *testing.T, authURL string) *url.URL {
	t.Helper()
	if k.denied {
		k.denied = false
		u, err := url.Parse(authURL)
		if err != nil {
			t.Fatal(err)
		}
		return &url.URL{Path: "/login/" + k.r.id + "/callback",
			RawQuery: url.Values{"error": {"access_denied"}, "state": {u.Query().Get("state")}}.Encode()}
	}
	return k.r.authorizeAt(t, authURL, k.next)
}

func (k *slackKindFlow) deny() { k.denied = true }

func (k *slackKindFlow) tamper(on bool) {
	if on {
		k.r.fake.Tamper("sig")
	} else {
		k.r.fake.Tamper("")
	}
}

// oidcKindFlow is a kindFlow over a login of one of the OpenID Connect kinds
// and a fake issuer: Google's issuer at the fake's base, admitting
// flowDomain; Entra's at <base>/<flowTenant>/v2.0, admitting flowTenant;
// Okta's and "oidc"'s at the fake's base, Keycloak's at <base><flowRealm>
// and authentik's at <base><flowApp>, each admitting its issuer.
type oidcKindFlow struct {
	flowSteps
	f    webFixture
	op   *oidctest.Fake
	name string
}

func newOIDCKindFlow(t *testing.T, f webFixture, kind string) *oidcKindFlow {
	t.Helper()
	op := oidctest.New(t)
	switch kind {
	case "microsoft":
		op.IssuerPath("/" + flowTenant + "/v2.0")
	case "keycloak":
		op.IssuerPath(flowRealm)
	case "authentik":
		op.IssuerPath(flowApp)
	}
	f.hd.logins = newLoginRegistry(f.db, slackEndpoints{})
	f.hd.logins.outbound = op.HTTP()
	f.hd.logins.oidcBases = OIDCBases{Google: op.Base(), Microsoft: op.Base()}
	f.hd.recheckGap = 0
	k := &oidcKindFlow{f: f, op: op, name: kind}
	k.r = slackFlow{f: f}
	k.at = k.atProvider
	return k
}

func (k *oidcKindFlow) kind() string { return k.name }

// live adopts the fake issuer's credentials as a test sign-in would, for
// the login's kind; a Keycloak login requires flowGroup in groups.
func (k *oidcKindFlow) live(t *testing.T, autoCreate bool) {
	t.Helper()
	if k.r.id != "" {
		if err := k.f.db.SetProviderAdmission(k.r.id, autoCreate, 1<<30); err != nil {
			t.Fatal(err)
		}
		return
	}
	now := time.Now()
	if err := k.f.db.SetWhoSeesWhom(metadb.WhoGroup, now); err != nil {
		t.Fatal(err)
	}
	p, err := k.f.db.CreateLoginProvider(k.name, 1<<30, now)
	if err != nil {
		t.Fatal(err)
	}
	var settings metadb.ProviderSettings
	if k.name == "keycloak" {
		settings = metadb.ProviderSettings{RequiredClaim: "groups", RequiredValue: flowGroup}
	}
	if err := k.f.db.SavePendingCredentials(p.ID, metadb.PendingCredentials{ClientID: oidctest.ClientID,
		ClientSecret: oidctest.ClientSecret, Issuer: k.op.Issuer(), Label: providerLabel,
		Tenants: []metadb.LoginTenant{{ID: k.tenant(), Label: providerLabel}}, Settings: settings}); err != nil {
		t.Fatal(err)
	}
	pc, err := k.f.db.PendingCredentials(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := k.f.hd.redirectURL(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.f.db.AdoptPendingCredentials(p.ID, metadb.Adoption{Proven: pc, RedirectURL: redirect}, now); err != nil {
		t.Fatal(err)
	}
	if err := k.f.db.SetProviderAdmission(p.ID, autoCreate, 1<<30); err != nil {
		t.Fatal(err)
	}
	if _, err := k.f.db.SetProviderEnabled(p.ID, true, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	k.r = slackFlow{f: k.f, id: p.ID}
}

// person sets the claims the fake's next ID tokens carry: the subject in
// the kind's own claim (Entra's oid, with a pairwise sub beside it), and
// what admits the person (Google's hd, Entra's tid and acct 0, Keycloak's
// and authentik's groups holding flowGroup).
func (k *oidcKindFlow) person(subject, email, name string) {
	k.personWith(subject, email, name, nil)
}

// personWith is person with extra set over the claims it gives.
func (k *oidcKindFlow) personWith(subject, email, name string, extra map[string]any) {
	claims := map[string]any{"sub": subject, "email": email, "name": name}
	if email == "" {
		claims["email"] = nil
	}
	switch k.name {
	case "google":
		claims["hd"] = flowDomain
	case "microsoft":
		claims["oid"], claims["sub"], claims["tid"], claims["acct"] = subject, "pairwise-"+subject, flowTenant, 0
	case "keycloak", "authentik":
		claims["groups"] = []string{flowGroup}
	}
	for claim, v := range extra {
		claims[claim] = v
	}
	k.op.NextSignIn(claims)
}

// tenant is the tenant a login of the flow's kind admits at the fake
// issuer: Google's domain, Entra's tenant id, else the issuer.
func (k *oidcKindFlow) tenant() string {
	switch k.name {
	case "google":
		return flowDomain
	case "microsoft":
		return flowTenant
	}
	return k.op.Issuer()
}

// atProvider is the person at the fake issuer's page, which sends the
// browser back to the login's callback.
func (k *oidcKindFlow) atProvider(t *testing.T, authURL string) *url.URL {
	t.Helper()
	return k.back(t, k.r.id, authURL)
}

func (k *oidcKindFlow) back(t *testing.T, id, authURL string) *url.URL {
	t.Helper()
	return &url.URL{Path: "/login/" + id + "/callback", RawQuery: k.op.Authorize(t, authURL).Encode()}
}

func (k *oidcKindFlow) deny() { k.op.Deny() }

func (k *oidcKindFlow) tamper(on bool) {
	if on {
		k.op.Tamper("signature")
	} else {
		k.op.Tamper("")
	}
}

func (k *oidcKindFlow) fields() map[string]any { return pasteFields(k.name, k.op) }
func (k *oidcKindFlow) client() *http.Client   { return k.op.HTTP() }
func (k *oidcKindFlow) served() int            { return k.op.Served() }
func (k *oidcKindFlow) signInsAsked() int      { return len(k.op.AuthRequests()) }
func (k *oidcKindFlow) down(down bool)         { k.op.Down(down) }

// wantStartsAt fails unless authURL is the fake issuer's page with the
// fields' client id, a challenge and a state.
func (k *oidcKindFlow) wantStartsAt(t *testing.T, authURL string) {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	base, err := url.Parse(k.op.Base())
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Host != base.Host || q.Get("client_id") != oidctest.ClientID || q.Get("code_challenge") == "" || q.Get("state") == "" {
		t.Fatalf("the provider's address = %s, want the fake issuer's with the new client id, a challenge and a state", authURL)
	}
}

// oldPending puts the client id "old-client" at the fake issuer in the
// pending slot.
func (k *oidcKindFlow) oldPending(t *testing.T, id string) {
	t.Helper()
	if err := k.f.db.SavePendingCredentials(id, metadb.PendingCredentials{ClientID: "old-client",
		ClientSecret: "old-secret", Issuer: k.op.Issuer(), Label: providerLabel,
		Tenants: []metadb.LoginTenant{{ID: k.tenant(), Label: providerLabel}}}); err != nil {
		t.Fatal(err)
	}
}

func (k *oidcKindFlow) isOld(p metadb.LoginProvider) bool { return p.ClientID == "old-client" }

func (k *oidcKindFlow) isNew(p metadb.LoginProvider) bool {
	return p.ClientID == oidctest.ClientID && p.Issuer == k.op.Issuer() && len(p.Tenants) == 1 && p.Tenants[0].ID == k.tenant()
}

func (k *oidcKindFlow) pendingIsNew(pc metadb.PendingCredentials) bool {
	return pc.ClientID == oidctest.ClientID && pc.ClientSecret == oidctest.ClientSecret && pc.Issuer == k.op.Issuer()
}

// breakStart takes the fake issuer down once it has answered the discovery
// document a save reads, so the start that follows cannot build the login.
func (k *oidcKindFlow) breakStart(t *testing.T) (string, func()) {
	t.Helper()
	client := k.op.HTTP()
	client.Transport = downAfterDiscovery{inner: client.Transport, op: k.op}
	k.f.hd.logins.outbound = client
	return "provider-unavailable", func() {
		k.op.Down(false)
		k.f.hd.logins.outbound = k.op.HTTP()
	}
}

func (k *oidcKindFlow) publishes(field, rawURL string) { k.op.EndpointAt(field, rawURL) }

// samlKindFlow is a kindFlow over a SAML login and the fake identity
// provider idp, whose details are its metadata address. The browser's way
// back from idp's page is the form it posts to the login's ACS, whose
// answer sends the browser to the callback.
type samlKindFlow struct {
	flowSteps
	f   webFixture
	idp *samltest.Fake
	// old is the identity provider of oldPending's details.
	old *samltest.Fake
	// hc is the login client reaching idp, counting into sent.
	hc   *http.Client
	sent *atomic.Int64
	// doc, when set, is the metadata document fields carry in place of
	// idp's address.
	doc string
	// denied and tampered are what the next answer, and every answer,
	// carry: the provider's refusal, and a proof that does not verify.
	denied, tampered bool
}

func newSAMLKindFlow(t *testing.T, f webFixture) *samlKindFlow {
	t.Helper()
	idp := samltest.New(t)
	k := &samlKindFlow{f: f, idp: idp, sent: new(atomic.Int64)}
	k.hc = idp.HTTP()
	k.hc.Transport = countingTransport{inner: k.hc.Transport, n: k.sent}
	f.hd.logins = newLoginRegistry(f.db, slackEndpoints{})
	f.hd.logins.outbound = k.hc
	f.hd.recheckGap = 0
	k.r = slackFlow{f: f}
	k.at = k.atProvider
	k.land = k.landFrom
	return k
}

// countingTransport counts the requests it sends through inner into n.
type countingTransport struct {
	inner http.RoundTripper
	n     *atomic.Int64
}

// Unwrap names the transport it wraps, whose scheme rule it keeps.
func (c countingTransport) Unwrap() http.RoundTripper { return c.inner }

func (c countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return c.inner.RoundTrip(r)
}

func (k *samlKindFlow) kind() string { return "saml" }

// live saves the fields through the credentials route, as an administrator
// does, and adopts them as a test sign-in would.
func (k *samlKindFlow) live(t *testing.T, autoCreate bool) {
	t.Helper()
	if k.r.id != "" {
		if err := k.f.db.SetProviderAdmission(k.r.id, autoCreate, 1<<30); err != nil {
			t.Fatal(err)
		}
		return
	}
	now := time.Now()
	if err := k.f.db.SetWhoSeesWhom(metadb.WhoGroup, now); err != nil {
		t.Fatal(err)
	}
	p, err := k.f.db.CreateLoginProvider("saml", 1<<30, now)
	if err != nil {
		t.Fatal(err)
	}
	k.save(t, p.ID, k.fields())
	pc, err := k.f.db.PendingCredentials(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := k.f.hd.redirectURL(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.f.db.AdoptPendingCredentials(p.ID, metadb.Adoption{Proven: pc, RedirectURL: redirect}, now); err != nil {
		t.Fatal(err)
	}
	if err := k.f.db.SetProviderAdmission(p.ID, autoCreate, 1<<30); err != nil {
		t.Fatal(err)
	}
	if _, err := k.f.db.SetProviderEnabled(p.ID, true, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	k.r = slackFlow{f: k.f, id: p.ID}
}

// save posts fields as the administrator's details of the login id.
func (k *samlKindFlow) save(t *testing.T, id string, fields map[string]any) {
	t.Helper()
	if rec := doReq(t, k.f.h, "POST", providerPath(id, "/credentials"), testToken, jsonBody(t, fields, true)); rec.Code != http.StatusOK {
		t.Fatalf("the SAML details = %d %s", rec.Code, rec.Body)
	}
}

// person sets who the fake's next answers sign in: the subject as the
// persistent NameID, with the email and displayName attributes (no email
// attribute for "").
func (k *samlKindFlow) person(subject, email, name string) {
	attrs := map[string][]string{"email": {email}, "displayName": {name}}
	if email == "" {
		attrs["email"] = nil
	}
	k.idp.NextSignIn(samltest.Person{NameID: subject, Attributes: attrs})
}

func (k *samlKindFlow) atProvider(t *testing.T, authURL string) *url.URL {
	t.Helper()
	return k.back(t, k.r.id, authURL)
}

// back is the person at the fake's page for authURL, the form the page
// posts to the ACS of the login id, and the callback address the ACS's 303
// names, failing unless the ACS sends the browser there.
func (k *samlKindFlow) back(t *testing.T, id, authURL string) *url.URL {
	t.Helper()
	rec := k.post(t, id, authURL)
	loc := rec.Header().Get("Location")
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(loc, "/login/"+id+"/callback?") {
		t.Fatalf("the ACS = %d to %q, want 303 to the callback (%s)", rec.Code, loc, rec.Body)
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// post is the person at the fake's page for authURL and the form the page
// posts to the ACS of the login id, answering the ACS's answer. After deny
// the answer is the provider's refusal; while tampered, its NameID no longer
// matches its signature.
func (k *samlKindFlow) post(t *testing.T, id, authURL string) *httptest.ResponseRecorder {
	t.Helper()
	switch {
	case k.denied:
		k.denied = false
		k.idp.Tamper("status-denied")
	case k.tampered:
		k.idp.Tamper("signature")
	}
	return postToACS(t, k.f, id, k.idp.Answer(t, authURL).Encode())
}

// landFrom is the browser from the fake's page at authURL to where it
// lands: the callback the ACS sends it to, carrying cookie, or the ACS's own
// refusal of the answer.
func (k *samlKindFlow) landFrom(t *testing.T, authURL, cookie string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	return k.landAtLogin(t, k.r.id, authURL, cookie, edit...)
}

// landAtLogin is landFrom for the login id.
func (k *samlKindFlow) landAtLogin(t *testing.T, id, authURL, cookie string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	rec := k.post(t, id, authURL)
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "/login/"+id+"/callback?") {
		return rec
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	return k.r.callback(t, u, cookie, edit...)
}

func (k *samlKindFlow) deny()          { k.denied = true }
func (k *samlKindFlow) tamper(on bool) { k.tampered = on }

// fields are the label providerLabel and idp's metadata address, or the
// metadata document publishes wrote.
func (k *samlKindFlow) fields() map[string]any {
	if k.doc != "" {
		return map[string]any{"label": providerLabel, "metadataXml": k.doc}
	}
	return map[string]any{"label": providerLabel, "metadataUrl": k.idp.MetadataURL()}
}

func (k *samlKindFlow) client() *http.Client { return k.hc }
func (k *samlKindFlow) served() int          { return int(k.sent.Load()) }
func (k *samlKindFlow) signInsAsked() int    { return len(k.idp.Requests()) }
func (k *samlKindFlow) down(down bool)       { k.idp.Down(down) }

// sso is idp's sign-in address.
func (k *samlKindFlow) sso() string {
	return strings.TrimSuffix(k.idp.MetadataURL(), "/metadata") + "/sso"
}

// wantStartsAt fails unless authURL is idp's sign-in address with a
// request and a state.
func (k *samlKindFlow) wantStartsAt(t *testing.T, authURL string) {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if !strings.HasPrefix(authURL, k.sso()+"?") || q.Get("SAMLRequest") == "" || q.Get("RelayState") == "" {
		t.Fatalf("the provider's address = %s, want the fake's sign-in address with a request and a state", authURL)
	}
}

// oldPending saves the metadata document of another fake identity provider
// as the details of the login id.
func (k *samlKindFlow) oldPending(t *testing.T, id string) {
	t.Helper()
	if k.old == nil {
		k.old = samltest.New(t)
	}
	k.save(t, id, map[string]any{"label": "Old SSO", "metadataXml": string(k.old.Metadata())})
}

func (k *samlKindFlow) isOld(p metadb.LoginProvider) bool {
	return k.old != nil && p.Issuer == k.old.EntityID()
}

func (k *samlKindFlow) isNew(p metadb.LoginProvider) bool {
	return p.Issuer == k.idp.EntityID() && p.ClientID == "" && p.Label == providerLabel && len(p.Tenants) == 1 &&
		p.Tenants[0].ID == k.idp.EntityID() && p.Settings.SAML != nil && p.Settings.SAML.SSOURL == k.sso()
}

func (k *samlKindFlow) pendingIsNew(pc metadb.PendingCredentials) bool {
	return pc.Issuer == k.idp.EntityID() && pc.ClientID == "" && pc.ClientSecret == "" && pc.Label == providerLabel &&
		pc.Settings.SAML != nil && pc.Settings.SAML.MetadataURL == k.idp.MetadataURL() && pc.Settings.SAML.SSOURL == k.sso()
}

// breakStart fills the stored starts: a SAML start fetches nothing, so the
// one way it fails once its save holds is the server's own cap. The cap
// comes back at mend, or at the test's end when it fails before mend.
func (k *samlKindFlow) breakStart(t *testing.T) (string, func()) {
	t.Helper()
	prev := metadb.LoginStartsMax
	metadb.LoginStartsMax = 0
	mend := func() { metadb.LoginStartsMax = prev }
	t.Cleanup(mend)
	return "", mend
}

// publishes makes fields carry idp's metadata with its one address, the
// sign-in address, as rawURL, whichever field a discovery document would
// name it in.
func (k *samlKindFlow) publishes(_, rawURL string) {
	k.doc = strings.Replace(string(k.idp.Metadata()), `Location="`+k.sso()+`"`, `Location="`+html.EscapeString(rawURL)+`"`, 1)
}

// asAnna names anna as the person the provider signs in.
func asAnna(k kindFlow) { k.person(anna.ID, anna.Email, anna.RealName) }

// asBoss names boss, the admin's own account at the provider.
func asBoss(k kindFlow) { k.person(boss.ID, "", boss.RealName) }

func TestEachKindABoundPersonSignsIn(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		k.live(t, false)
		bindTo(t, k.routes().f, k.loginID(), "alice", anna.ID)
		asAnna(k)
		l := k.signIn(t, true)
		landsOn(t, l.rec, "/app/")
		if l.session == "" || !clearsCookie(l.rec, loginCookie) || !setsNamedCookie(l.rec, knownCookie) {
			t.Fatalf("the sign-in set %v", l.rec.Header().Values("Set-Cookie"))
		}
		if rec := k.routes().f.req(t, "GET", "/api/web/session", l.session, ""); rec.Code != http.StatusOK ||
			!strings.Contains(rec.Body.String(), `"username":"alice"`) || !strings.Contains(rec.Body.String(), `"keep":true`) {
			t.Fatalf("the session = %d %s", rec.Code, rec.Body)
		}
	})
}

func TestEachKindAutoCreateAsksFirst(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		k.live(t, true)
		s := k.routes()
		asAnna(k)
		l := k.signIn(t, true)
		rec, cookie := l.rec, l.cookie
		landsOn(t, rec, "/app/sign-in?step=choose")
		if setsNamedCookie(rec, webCookie) || clearsCookie(rec, loginCookie) {
			t.Fatalf("the choice set %v", rec.Header().Values("Set-Cookie"))
		}
		if _, err := s.f.db.User("anna-smith"); err == nil {
			t.Fatal("an account exists before the person chose to create it")
		}

		rec = s.post(t, "/api/web/login/choose", cookie, `{"create":true}`)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"username":"anna-smith"`) {
			t.Fatalf("choose create = %d %s", rec.Code, rec.Body)
		}
		session := webCookieOf(t, rec)
		if !clearsCookie(rec, loginCookie) || !setsNamedCookie(rec, knownCookie) {
			t.Fatalf("choose create set %v, want the sign-in cookie cleared and a known-browser cookie", rec.Header().Values("Set-Cookie"))
		}
		u, err := s.f.db.User("anna-smith")
		if err != nil {
			t.Fatal(err)
		}
		if u.Role != metadb.RoleUser || u.QuotaBytes != 1<<30 || !u.SlackOnly() {
			t.Fatalf("the created account = role %q quota %d slack-only %v", u.Role, u.QuotaBytes, u.SlackOnly())
		}
		if rec := s.f.req(t, "GET", "/api/web/session", session, ""); rec.Code != http.StatusOK ||
			!strings.Contains(rec.Body.String(), `"username":"anna-smith"`) || !strings.Contains(rec.Body.String(), `"keep":true`) {
			t.Fatalf("the new session = %d %s", rec.Code, rec.Body)
		}
		if rec := s.post(t, "/api/web/login/choose", cookie, `{"create":true}`); rec.Code != http.StatusGone ||
			errCode(t, rec.Body.String()) != "login-expired" {
			t.Fatalf("a second choice = %d %s, want 410 login-expired", rec.Code, rec.Body)
		}
	})
}

func TestEachKindNoPickNoAutoCreateIsNoAccess(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		k.live(t, false)
		asAnna(k)
		rec := k.signIn(t, false).rec
		landsOn(t, rec, "/app/sign-in?login=no-access&reason=not-picked")
		if setsNamedCookie(rec, webCookie) || !clearsCookie(rec, loginCookie) {
			t.Fatalf("the refusal set %v", rec.Header().Values("Set-Cookie"))
		}
		if _, err := k.routes().f.db.User("anna-smith"); err == nil {
			t.Fatal("a refused sign-in created an account")
		}
	})
}

func TestEachKindBoundAdminGetsNoSessionFromTheProviderAlone(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		k.live(t, true)
		adminBound(t, k.routes())
		asBoss(k)
		rec := k.signIn(t, false).rec
		landsOn(t, rec, "/app/sign-in?step=code")
		if setsNamedCookie(rec, webCookie) || clearsCookie(rec, loginCookie) {
			t.Fatalf("the provider alone set %v", rec.Header().Values("Set-Cookie"))
		}
	})
}

func TestEachKindTheCodeStepSignsTheAdminIn(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		k.live(t, true)
		s := k.routes()
		secret, recovery := adminBound(t, s)
		asBoss(k)

		l := k.signIn(t, true)
		rec, cookie := l.rec, l.cookie
		landsOn(t, rec, "/app/sign-in?step=code")
		if rec := s.post(t, "/api/web/login/code", cookie, `{"totp":""}`); rec.Code != http.StatusUnauthorized ||
			errCode(t, rec.Body.String()) != "totp-required" {
			t.Fatalf("no code = %d %s, want 401 totp-required", rec.Code, rec.Body)
		}
		rec = s.post(t, "/api/web/login/code", cookie, `{"totp":"`+nextCode(t, secret)+`"}`)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"username":"admin"`) {
			t.Fatalf("the right code = %d %s", rec.Code, rec.Body)
		}
		session := webCookieOf(t, rec)
		if !clearsCookie(rec, loginCookie) || !setsNamedCookie(rec, knownCookie) {
			t.Fatalf("the code step set %v", rec.Header().Values("Set-Cookie"))
		}
		if rec := s.f.req(t, "GET", "/api/web/session", session, ""); rec.Code != http.StatusOK {
			t.Fatalf("the session = %d %s", rec.Code, rec.Body)
		}
		if rec := s.post(t, "/api/web/login/code", cookie, `{"totp":"`+recovery[0]+`"}`); rec.Code != http.StatusGone ||
			errCode(t, rec.Body.String()) != "login-expired" {
			t.Fatalf("a code after the sign-in = %d %s, want 410 login-expired", rec.Code, rec.Body)
		}

		l = k.signIn(t, false)
		landsOn(t, l.rec, "/app/sign-in?step=code")
		rec = s.post(t, "/api/web/login/code", l.cookie, `{"totp":"`+recovery[0]+`"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("a recovery code = %d %s", rec.Code, rec.Body)
		}
		webCookieOf(t, rec)
	})
}

func TestEachKindACancelAtTheProviderSaysCancelled(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		k.live(t, true)
		asAnna(k)
		k.deny()
		rec := k.signIn(t, false).rec
		landsOn(t, rec, "/app/sign-in?login=cancelled")
		// A SAML provider's refusal lands from the ACS, which sets no
		// cookie; every other kind's from the callback, which drops the
		// sign-in cookie.
		if setsNamedCookie(rec, webCookie) || (k.kind() == "saml") == clearsCookie(rec, loginCookie) {
			t.Fatalf("the cancel set %v", rec.Header().Values("Set-Cookie"))
		}
	})
}

// A proof that does not verify at the callback is a guess at a sign-in: it
// counts on the callback lockout of its address, which then answers even a
// right proof as expired, and leaves another address alone. A SAML answer
// is judged at the ACS, which counts the same guess on the posting address
// and keeps the refused start's place, so its address's starts run out
// first (TestTheChecksAnAddressForcesAreBounded).
func TestEachKindATamperedProofCountsOnTheLockout(t *testing.T) {
	eachKindIn(t, callbackKinds, func(t *testing.T, k kindFlow) {
		k.live(t, true)
		asAnna(k)
		addr := from("198.51.100.80:5000")
		k.tamper(true)
		for i := 0; i < pwFailLimit; i++ {
			rec := k.signIn(t, false, addr).rec
			landsOn(t, rec, "/app/sign-in?login=login-mismatch")
			if setsNamedCookie(rec, webCookie) {
				t.Fatal("a tampered proof got a session")
			}
		}
		k.tamper(false)
		landsOn(t, k.signIn(t, false, addr).rec, "/app/sign-in?login=login-expired")
		landsOn(t, k.signIn(t, false, from("198.51.100.81:5000")).rec, "/app/sign-in?step=choose")
	})
}

func TestEachKindAReplayedCallbackIsExpired(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		k.live(t, false)
		s := k.routes()
		bindTo(t, s.f, k.loginID(), "alice", anna.ID)
		asAnna(k)
		rec, cookie := s.start(t, false)
		back := k.atProvider(t, rec.Header().Get("Location"))
		landsOn(t, s.callback(t, back, cookie), "/app/")
		rec = s.callback(t, back, cookie)
		landsOn(t, rec, "/app/sign-in?login=login-expired")
		if setsNamedCookie(rec, webCookie) {
			t.Fatal("a replayed callback got a session")
		}
	})
}

func TestEachKindAMissingCookieIsExpired(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		k.live(t, true)
		s := k.routes()
		asAnna(k)
		rec, _ := s.start(t, false)
		rec = s.callback(t, k.atProvider(t, rec.Header().Get("Location")), "")
		landsOn(t, rec, "/app/sign-in?login=login-expired")
		if setsNamedCookie(rec, webCookie) {
			t.Fatal("a callback without the cookie got a session")
		}
	})
}

func TestEachKindABoundMemberReachesTheConfirm(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		k.live(t, false)
		s := k.routes()
		bindTo(t, s.f, k.loginID(), "alice", anna.ID)
		asAnna(k)
		codeSignInOn(t, s)
		for _, c := range []struct {
			ret, kind, platform, platformName string
			edit                              []func(*http.Request)
		}{
			{loopbackReturn, "loopback", "macos", "macOS", nil},
			{appReturn, "app", "ios", "iOS", []func(*http.Request){fromAPhone}},
			{codeReturn, "code", "macos", "macOS", nil},
		} {
			req := newBrowserSignIn(t, s, c.ret, c.edit...)
			rec, cookie := k.deviceSignIn(t, req)
			landsOn(t, rec, "/app/sign-in?step=device")
			wantNoSession(t, "the callback of a "+c.kind+" request", rec)
			if clearsCookie(rec, loginCookie) {
				t.Fatalf("the callback dropped the sign-in cookie")
			}
			rec = s.deviceInfo(t, cookie)
			if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s: device = %d %s (Cache-Control %q)", c.kind, rec.Code, rec.Body, rec.Header().Get("Cache-Control"))
			}
			var out deviceInfoWire
			unmarshal(t, rec, &out)
			if out.Label != "Work Mac" || out.Platform != c.platform || out.PlatformName != c.platformName || out.Kind != c.kind ||
				out.Username != "alice" || out.DisplayName != anna.RealName || out.OtherAddress != nil ||
				!out.ExpiresAt.Equal(req.ExpiresAt) {
				t.Fatalf("%s: device = %s", c.kind, rec.Body)
			}
			var fields map[string]any
			unmarshal(t, rec, &fields)
			if _, has := fields["code"]; has {
				t.Fatalf("%s: the confirm page reads a code: %s", c.kind, rec.Body)
			}
			if req.Code != nil && strings.Contains(rec.Body.String(), *req.Code) {
				t.Fatalf("the confirm page reads the code the terminal shows: %s", rec.Body)
			}
			if n := webSessions(t, s.f, "alice"); n != 0 {
				t.Fatalf("alice holds %d web sessions", n)
			}
		}
	})
}

func TestEachKindYesSignsTheAppIn(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		k.live(t, false)
		s := k.routes()
		bindTo(t, s.f, k.loginID(), "alice", anna.ID)
		asAnna(k)
		req := newBrowserSignIn(t, s, loopbackReturn)
		cookie := k.atConfirm(t, req)
		rec := s.confirm(t, cookie, `{"approve":true}`)
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("the confirm's Cache-Control = %q", rec.Header().Get("Cache-Control"))
		}
		var out confirmWire
		unmarshal(t, rec, &out)
		if rec.Code != http.StatusOK || !out.Approved || out.ReturnTo == nil {
			t.Fatalf("yes = %d %s", rec.Code, rec.Body)
		}
		wantNoSession(t, "yes", rec)
		tok := collect(t, s.f, req, proofIn(t, *out.ReturnTo, req.ID), "alice")
		if code := meCode(t, s.f, tok); code != http.StatusOK {
			t.Fatalf("the app's token = %d", code)
		}
		if n := webSessions(t, s.f, "alice"); n != 0 {
			t.Fatalf("alice holds %d web sessions", n)
		}
		wantRefusal(t, "a second confirm", s.confirm(t, cookie, `{"approve":true}`), http.StatusGone, "login-expired")
	})
}

func TestEachKindConnectBindsAndDropsTheNonAdminPassword(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		k.live(t, false)
		s := k.routes()
		asAnna(k)
		session := s.f.signIn(t, false)
		rec := k.connect(t, session, aliceConnect)
		landsOn(t, rec, "/app/account?connected="+s.id)
		if !clearsCookie(rec, loginCookie) || setsNamedCookie(rec, webCookie) {
			t.Fatalf("the connect's callback set %v", rec.Header().Values("Set-Cookie"))
		}
		s.boundTo(t, "alice", anna.ID)
		id, _ := s.f.db.IdentityOf("alice")
		if id.Email != anna.Email || id.DisplayName != anna.RealName {
			t.Fatalf("the identity = %+v, want the person's email and name", id)
		}
		if u, err := s.f.db.User("alice"); err != nil || !u.SlackOnly() {
			t.Fatalf("alice after the connect: slack-only %v, %v", u.SlackOnly(), err)
		}
		if s.passwordSignsIn(t) {
			t.Fatal("the old password still signs alice in")
		}
		if rec := doReq(t, s.f.h, "GET", "/api/me", s.f.aliceDevice, ""); rec.Code != http.StatusOK {
			t.Fatalf("alice's device token after the connect = %d %s, want 200", rec.Code, rec.Body)
		}
		if rec := s.f.req(t, "GET", "/api/me", session, ""); rec.Code != http.StatusOK {
			t.Fatalf("the connecting session after the connect = %d %s, want 200", rec.Code, rec.Body)
		}
		// The login now signs alice in.
		landsOn(t, k.signIn(t, false).rec, "/app/")
	})
}

func TestEachKindConnectRefusesAPersonBoundElsewhere(t *testing.T) {
	eachKind(t, func(t *testing.T, k kindFlow) {
		k.live(t, false)
		s := k.routes()
		if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: anna.ID, Username: metadb.DefaultAdminName},
			false, nil,
			time.Now()); err != nil {
			t.Fatal(err)
		}
		asAnna(k)
		session := s.f.signIn(t, false)
		rec := k.connect(t, session, aliceConnect)
		landsOn(t, rec, "/app/account?login=identity-taken")
		if !clearsCookie(rec, loginCookie) {
			t.Fatalf("the refusal set %v, want the sign-in cookie cleared", rec.Header().Values("Set-Cookie"))
		}
		s.boundTo(t, metadb.DefaultAdminName, anna.ID)
		s.unbound(t, "alice")
		if !s.passwordSignsIn(t) {
			t.Fatal("a refused connect took alice's password")
		}
	})
}

// usersCount is how many accounts the server holds.
func usersCount(t *testing.T, f webFixture) int {
	t.Helper()
	users, err := f.db.Users()
	if err != nil {
		t.Fatal(err)
	}
	return len(users)
}

// A person is the provider's subject, never their email: a subject whose
// email and name change at the provider signs in to the account it made,
// and another subject carrying the old email is someone new, who never
// reaches that account.
func TestEachKindASubjectKeepsItsAccount(t *testing.T) {
	eachKindIn(t, noDirectoryKinds, func(t *testing.T, k kindFlow) {
		k.live(t, true)
		s := k.routes()
		k.person("s-1", "ana@acme.test", "Ana")
		l := k.signIn(t, false)
		landsOn(t, l.rec, "/app/sign-in?step=choose")
		rec := s.post(t, "/api/web/login/choose", l.cookie, `{"create":true}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("choose create = %d %s", rec.Code, rec.Body)
		}
		var out struct {
			User struct {
				Username string `json:"username"`
			} `json:"user"`
		}
		unmarshal(t, rec, &out)
		made := out.User
		if made.Username == "" {
			t.Fatalf("choose create named no account: %s", rec.Body)
		}
		s.boundTo(t, made.Username, "s-1")
		accounts := usersCount(t, s.f)

		k.person("s-1", "ana.new@acme.test", "Ana New")
		l = k.signIn(t, false)
		landsOn(t, l.rec, "/app/")
		if rec := s.f.req(t, "GET", "/api/web/session", l.session, ""); rec.Code != http.StatusOK ||
			!strings.Contains(rec.Body.String(), `"username":"`+made.Username+`"`) {
			t.Fatalf("the session after the email changed = %d %s, want %s", rec.Code, rec.Body, made.Username)
		}

		k.person("s-2", "ana@acme.test", "Ana")
		l = k.signIn(t, false)
		landsOn(t, l.rec, "/app/sign-in?step=choose")
		if l.session != "" {
			t.Fatalf("a new subject with the old email got a session: %v", l.rec.Header().Values("Set-Cookie"))
		}
		s.boundTo(t, made.Username, "s-1")
		if id, err := s.f.db.IdentityBySubject(k.loginID(), "s-2"); err == nil {
			t.Fatalf("the new subject is bound: %+v", id)
		}
		if n := usersCount(t, s.f); n != accounts {
			t.Fatalf("the server holds %d accounts, %d before the new subject", n, accounts)
		}
	})
}

// A Keycloak login admits only the people its required group holds: a
// person the realm signs in outside it is refused for who they are, and no
// account is made.
func TestAKeycloakMemberOutsideTheGroupIsRefused(t *testing.T) {
	eachKindIn(t, []string{"keycloak"}, func(t *testing.T, k kindFlow) {
		k.live(t, true)
		f := k.routes().f
		accounts := usersCount(t, f)
		k.(*oidcKindFlow).personWith(anna.ID, anna.Email, anna.RealName, map[string]any{"groups": []string{"/other"}})
		rec := k.signIn(t, false).rec
		landsOn(t, rec, "/app/sign-in?login=no-access&reason=not-a-member")
		if setsNamedCookie(rec, webCookie) || !clearsCookie(rec, loginCookie) {
			t.Fatalf("the refusal set %v", rec.Header().Values("Set-Cookie"))
		}
		if n := usersCount(t, f); n != accounts {
			t.Fatalf("the server holds %d accounts, %d before the refusal", n, accounts)
		}
		if id, err := f.db.IdentityBySubject(k.loginID(), anna.ID); err == nil {
			t.Fatalf("the refused person is bound: %+v", id)
		}
	})
}

// wantAnsweredMemberAt fails unless the person subject at the login id is
// recorded a member, answered between from and to.
func wantAnsweredMemberAt(t *testing.T, f webFixture, id, subject string, from, to time.Time) {
	t.Helper()
	got := identityOf(t, f, id, subject)
	if got.LastCheck != "member" || got.LastCheckAt == nil || got.LastCheckAt.Before(from) || got.LastCheckAt.After(to) {
		t.Fatalf("%s's last answer = %q at %v, want member between %v and %v", subject, got.LastCheck, got.LastCheckAt, from, to)
	}
}

// With no directory, the provider's answer at a sign-in is the membership:
// it is recorded at the sign-in, for a person bound already and for one
// bound by the sign-in, and the confirm of an app's sign-in goes on from
// it however old it is.
func TestNoDirectoryRecordsTheProvidersAnswer(t *testing.T) {
	eachKindIn(t, noDirectoryKinds, func(t *testing.T, k kindFlow) {
		k.live(t, true)
		s := k.routes()
		bindTo(t, s.f, k.loginID(), "alice", anna.ID)
		asAnna(k)
		before := time.Now()
		landsOn(t, k.signIn(t, false).rec, "/app/")
		wantAnsweredMemberAt(t, s.f, k.loginID(), anna.ID, before, time.Now())

		k.person(bob.ID, bob.Email, bob.RealName)
		before = time.Now()
		l := k.signIn(t, false)
		landsOn(t, l.rec, "/app/sign-in?step=choose")
		if rec := s.post(t, "/api/web/login/choose", l.cookie, `{"create":true}`); rec.Code != http.StatusOK {
			t.Fatalf("choose create = %d %s", rec.Code, rec.Body)
		}
		wantAnsweredMemberAt(t, s.f, k.loginID(), bob.ID, before, time.Now())

		asAnna(k)
		req := newBrowserSignIn(t, s, loopbackReturn)
		cookie := k.atConfirm(t, req)
		if err := s.f.db.RecordCheck(k.loginID(), anna.ID, "member", false, time.Now().Add(-48*time.Hour)); err != nil {
			t.Fatal(err)
		}
		returnTo := s.yes(t, cookie, `{"approve":true}`)
		collect(t, s.f, req, proofIn(t, returnTo, req.ID), "alice")
	})
}

// A login with no directory is never asked about anyone in the background:
// the recheck and the daily sync build nothing, sign nobody out, record no
// answer, no run and no silent directory.
func TestNoDirectoryIsNeverRechecked(t *testing.T) {
	eachKindIn(t, noDirectoryKinds, func(t *testing.T, k kindFlow) {
		k.live(t, false)
		s := k.routes()
		bindTo(t, s.f, k.loginID(), "alice", anna.ID)
		asAnna(k)
		l := k.signIn(t, false)
		landsOn(t, l.rec, "/app/")
		answered := identityOf(t, s.f, k.loginID(), anna.ID)
		// A new registry holds no built login, so whatever building one
		// fetches would reach the provider.
		d := k.(detailsFlow)
		bases := s.f.hd.logins.oidcBases
		s.f.hd.logins = newLoginRegistry(s.f.db, slackEndpoints{})
		s.f.hd.logins.outbound, s.f.hd.logins.oidcBases = d.client(), bases
		served := d.served()

		later := time.Now().Add(30 * 24 * time.Hour)
		if checked, revoked := s.f.hd.recheckDue(context.Background(), later); checked != 0 || revoked != 0 {
			t.Fatalf("the recheck = %d checked, %d signed out", checked, revoked)
		}
		s.f.hd.syncDuePass(context.Background(), later)

		if n := d.served() - served; n != 0 {
			t.Fatalf("the background passes sent the provider %d requests", n)
		}
		if rec := s.f.req(t, "GET", "/api/web/session", l.session, ""); rec.Code != http.StatusOK {
			t.Fatalf("alice's session after the passes = %d %s", rec.Code, rec.Body)
		}
		if code := meCode(t, s.f, s.f.aliceDevice); code != http.StatusOK {
			t.Fatalf("alice's device token after the passes = %d", code)
		}
		after := identityOf(t, s.f, k.loginID(), anna.ID)
		if after.LastCheck != answered.LastCheck || !after.LastCheckAt.Equal(*answered.LastCheckAt) {
			t.Fatalf("alice's last answer = %q at %v, want %q at %v", after.LastCheck, after.LastCheckAt,
				answered.LastCheck, answered.LastCheckAt)
		}
		if runs, err := s.f.db.SyncRuns(k.loginID(), 10); err != nil || len(runs) != 0 {
			t.Fatalf("sync runs = %+v, %v; want none", runs, err)
		}
		if p, err := s.f.db.LoginProvider(k.loginID()); err != nil || p.UnknownSince != nil {
			t.Fatalf("the login = unknown since %v, %v; want never silent", p.UnknownSince, err)
		}
	})
}

// A login with no directory has no member list: nobody is listed, picked,
// linked by an administrator or sent a pick's message.
func TestNoDirectoryHasNoMemberList(t *testing.T) {
	eachKindIn(t, noDirectoryKinds, func(t *testing.T, k kindFlow) {
		k.live(t, true)
		s := setupFixture{f: k.routes().f}
		id := k.loginID()
		refused := func(when string) {
			t.Helper()
			for _, c := range []struct{ method, path, body string }{
				{"GET", providerPath(id, "/members"), ""},
				{"POST", providerPath(id, "/picks"), `{"subjects":["` + anna.ID + `"],"quotaBytes":0}`},
				{"POST", "/api/users/alice/identities", `{"provider":"` + id + `","subject":"` + anna.ID + `"` + adminStepUp(t) + `}`},
				{"POST", providerPath(id, "/picks/"+anna.ID+"/message"), ""},
			} {
				rec := s.admin(t, c.method, c.path, c.body)
				wantRefusal(t, when+": "+c.method+" "+c.path, rec, http.StatusConflict, "provider-not-ready")
				if strings.Contains(rec.Body.String(), `"reason"`) || !strings.Contains(rec.Body.String(), providerLabel) {
					t.Fatalf("%s: %s %s = %s, want the login's refusal naming %q", when, c.method, c.path, rec.Body, providerLabel)
				}
			}
		}
		refused("the provider up")
		// With the provider down and the login not built, the answer is
		// still that it has no directory: nothing is fetched to find that
		// out.
		k.(detailsFlow).down(true)
		s.f.hd.logins.forget(id)
		refused("the provider down")
		k.(detailsFlow).down(false)
		k.routes().unbound(t, "alice")
		if picks, err := s.f.db.Picks(id); err != nil || len(picks) != 0 {
			t.Fatalf("picks = %v, %v; want none", picks, err)
		}
	})
}

// pastedLogin creates a login of k's kind whose details come through a
// paste link reaching k's fake provider, and answers its id.
func pastedLogin(t *testing.T, k kindFlow) string {
	t.Helper()
	f := k.routes().f
	// A fake issuer is served over http, which a development server takes.
	f.hd.dep.AllowPrivate = true
	if err := f.db.SetWhoSeesWhom(metadb.WhoGroup, time.Now()); err != nil {
		t.Fatal(err)
	}
	p, err := f.db.CreateLoginProvider(k.kind(), 1<<30, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pasteInto(t, k, p.ID)
	return p.ID
}

// pasteInto pastes the details reaching k's fake provider into the login id
// through a new paste link.
func pasteInto(t *testing.T, k kindFlow, id string) {
	t.Helper()
	s := setupFixture{f: k.routes().f}
	raw := s.mintSetupLink(t, id)
	if rec := pasteBody(t, s.f, raw, jsonBody(t, k.(detailsFlow).fields(), false)); rec.Code != http.StatusOK {
		t.Fatalf("the paste = %d %s", rec.Code, rec.Body)
	}
}

// pendingOf is the pending object of the login id as the admin screens
// read it.
func pendingOf(t *testing.T, f webFixture, id string) map[string]any {
	t.Helper()
	rec := doReq(t, f.h, "GET", providerPath(id, ""), testToken, "")
	var out struct {
		Pending map[string]any `json:"pending"`
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("the login = %d %s", rec.Code, rec.Body)
	}
	unmarshal(t, rec, &out)
	if out.Pending == nil {
		t.Fatalf("the login answers no pending details: %s", rec.Body)
	}
	return out.Pending
}

// Details that came through a paste link say so while they wait; the
// administrator's own save of the details says nothing, whichever came
// last deciding.
func TestEachKindPastedDetailsAreMarked(t *testing.T) {
	eachKindIn(t, noDirectoryKinds, func(t *testing.T, k kindFlow) {
		f := k.routes().f
		id := pastedLogin(t, k)
		if got := pendingOf(t, f, id)["pasted"]; got != true {
			t.Fatalf("pasted details: pasted = %v, want true", got)
		}
		rec := doReq(t, f.h, "POST", providerPath(id, "/credentials"), testToken,
			jsonBody(t, k.(detailsFlow).fields(), true))
		if rec.Code != http.StatusOK {
			t.Fatalf("the administrator's save = %d %s", rec.Code, rec.Body)
		}
		if got, ok := pendingOf(t, f, id)["pasted"]; ok {
			t.Fatalf("the administrator's own details after a paste: pasted = %v, want it left out", got)
		}
		pasteInto(t, k, id)
		if got := pendingOf(t, f, id)["pasted"]; got != true {
			t.Fatalf("pasted details after the administrator's save: pasted = %v, want true", got)
		}
	})
}

// Details waiting for their test report the required claim and its value
// the kind lets people in by, as the details in use do, so an administrator
// sees before testing whether pasted details carry one. A kind whose claim
// is optional reports none for details with none; a kind whose claim is
// required reports it from its first paste and refuses a save without it;
// the kinds absent from claimKinds report neither.
func TestWaitingDetailsReportTheirRequiredClaim(t *testing.T) {
	eachKindIn(t, noDirectoryKinds, func(t *testing.T, k kindFlow) {
		f := k.routes().f
		id := pastedLogin(t, k)
		pend := pendingOf(t, f, id)
		rule, takes := claimKinds[k.kind()]
		if rule == claimRequired {
			if pend["requiredClaim"] != "groups" || pend["requiredValue"] != flowGroup {
				t.Fatalf("pasted details = %v, want requiredClaim groups and requiredValue %s", pend, flowGroup)
			}
			fields := k.(detailsFlow).fields()
			fields["requiredClaim"], fields["requiredValue"] = "", ""
			rec := doReq(t, f.h, "POST", providerPath(id, "/credentials"), testToken, jsonBody(t, fields, true))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("a save with the claim cleared = %d %s, want 400", rec.Code, rec.Body)
			}
			if pend := pendingOf(t, f, id); pend["requiredClaim"] != "groups" || pend["requiredValue"] != flowGroup {
				t.Fatalf("waiting details after a refused save = %v, want the pasted claim", pend)
			}
			return
		}
		if _, ok := pend["requiredClaim"]; ok {
			t.Fatalf("details pasted without a claim: pending = %v, want no requiredClaim", pend)
		}
		if _, ok := pend["requiredValue"]; ok {
			t.Fatalf("details pasted without a claim: pending = %v, want no requiredValue", pend)
		}
		fields := k.(detailsFlow).fields()
		fields["requiredClaim"], fields["requiredValue"] = "groups", "hyperdrop-users"
		rec := doReq(t, f.h, "POST", providerPath(id, "/credentials"), testToken, jsonBody(t, fields, true))
		if !takes {
			if rec.Code == http.StatusOK {
				if pend := pendingOf(t, f, id); pend["requiredClaim"] != nil || pend["requiredValue"] != nil {
					t.Fatalf("a %s login's waiting details = %v, want no claim", k.kind(), pend)
				}
			}
			return
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("the administrator's save = %d %s", rec.Code, rec.Body)
		}
		pend = pendingOf(t, f, id)
		if pend["requiredClaim"] != "groups" || pend["requiredValue"] != "hyperdrop-users" {
			t.Fatalf("waiting details = %v, want requiredClaim groups and requiredValue hyperdrop-users", pend)
		}
	})
}

// The test binds the person its provider proves to the administrator who
// runs it, so pasted details naming an issuer whoever pasted them controls
// would let that issuer assert the same person again once the login is on.
// What holds that off is the administrator's second factor: such a sign-in
// stops at the code step and mints nothing, and an administrator without
// one is refused the test.
func TestEachKindATestedPasteStopsAtTheSecondFactor(t *testing.T) {
	eachKindIn(t, noDirectoryKinds, func(t *testing.T, k kindFlow) {
		f := k.routes().f
		d := k.(detailsFlow)
		id := pastedLogin(t, k)
		if got := pendingOf(t, f, id)["pasted"]; got != true {
			t.Fatalf("pasted = %v, want true", got)
		}
		admin := metadb.DefaultAdminName
		if u, err := f.db.User(admin); err != nil || !u.TwoFactorEnabled() {
			t.Fatalf("the administrator has no confirmed second factor: %v", err)
		}
		session := f.signInAs(t, admin, testAdminPassword)
		if rec := f.req(t, "POST", "/api/web/session/elevate", session, `{"currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`); rec.Code != http.StatusOK {
			t.Fatalf("elevate = %d %s", rec.Code, rec.Body)
		}
		asBoss(k)
		rec := f.req(t, "POST", providerPath(id, "/test"), session, naming(t, f, id, testPassword))
		var out struct {
			URL string `json:"url"`
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("the test = %d %s", rec.Code, rec.Body)
		}
		unmarshal(t, rec, &out)
		s := slackFlow{f: f, id: id}
		landsOn(t, s.callback(t, d.back(t, id, out.URL), loginCookieOf(rec)), "/app/admin/teams/logins?tested="+id)
		if bound, err := f.db.IdentityBySubject(id, boss.ID); err != nil || bound.Username != admin {
			t.Fatalf("the proven person = %+v, %v; want bound to %s", bound, err, admin)
		}
		if _, err := f.db.SetProviderEnabled(id, true, nil, time.Time{}); err != nil {
			t.Fatal(err)
		}
		if p, err := f.db.LoginProvider(id); err != nil || !loginOn(p) {
			t.Fatalf("the tested login is not on: %+v, %v", p, err)
		}

		// The issuer asserts the same person to an anonymous browser.
		u, err := f.db.User(admin)
		if err != nil {
			t.Fatal(err)
		}
		tokens := len(u.Tokens)
		asBoss(k)
		start, cookie := s.start(t, false, from("198.51.100.99:5000"))
		if start.Code != http.StatusFound {
			t.Fatalf("the anonymous start = %d %s", start.Code, start.Header().Get("Location"))
		}
		cb := s.callback(t, d.back(t, id, start.Header().Get("Location")), cookie, from("198.51.100.99:5000"))
		landsOn(t, cb, "/app/sign-in?step=code")
		if setsNamedCookie(cb, webCookie) {
			t.Fatalf("the anonymous sign-in set a web session: %v", cb.Header().Values("Set-Cookie"))
		}
		if u, err := f.db.User(admin); err != nil || len(u.Tokens) != tokens {
			t.Fatalf("the administrator holds %d tokens after the anonymous sign-in, %d before (%v)", len(u.Tokens), tokens, err)
		}

		// An administrator who owes a second factor is refused the test.
		pasteInto(t, k, id)
		clearSeededAdminTOTP(t, f.db)
		wantRefusal(t, "a test by an administrator owing a second factor", f.req(t, "POST", providerPath(id, "/test"), session, naming(t, f, id, testPassword)),
			http.StatusForbidden, "two-factor-setup-required")
	})
}

// A discovery document naming an endpoint the login client's scheme rule
// refuses (the browser would be sent to a javascript: address, the server
// would fetch keys over ftp:) is refused as the details are read, as a
// document reporting another issuer is: 400 invalid, before anything is
// saved, by the administrator's save, the save that starts the test, and a
// paste, and no test starts.
func TestEachKindRefusesADiscoveryDocumentWithARefusedEndpoint(t *testing.T) {
	for _, bad := range []struct{ field, url string }{
		{"authorization_endpoint", "javascript:alert(document.cookie)"},
		{"token_endpoint", "ftp://idp.example/token"},
		{"jwks_uri", "file:///etc/keys"},
	} {
		t.Run(bad.field, func(t *testing.T) { refusesEndpoint(t, bad.field, bad.url) })
	}
}

// refusesEndpoint is TestEachKindRefusesADiscoveryDocumentWithARefusedEndpoint
// for a document naming url as its field.
func refusesEndpoint(t *testing.T, field, url string) {
	bad := struct{ field, url string }{field, url}
	eachKindIn(t, noDirectoryKinds, func(t *testing.T, k kindFlow) {
		f := k.routes().f
		d := k.(detailsFlow)
		f.hd.dep.AllowPrivate = true
		if err := f.db.SetWhoSeesWhom(metadb.WhoGroup, time.Now()); err != nil {
			t.Fatal(err)
		}
		p, err := f.db.CreateLoginProvider(k.kind(), 1<<30, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		d.publishes(bad.field, bad.url)
		session := elevatedAdmin(t, f)
		refused := func(what string, rec *httptest.ResponseRecorder) {
			t.Helper()
			var out struct {
				Code  string `json:"code"`
				Error string `json:"error"`
			}
			unmarshal(t, rec, &out)
			if rec.Code != http.StatusBadRequest || out.Code != "invalid" {
				t.Fatalf("%s with %s at %q = %d %s, want 400 invalid", what, bad.field, bad.url, rec.Code, rec.Body)
			}
			if strings.Contains(out.Error, bad.url) || strings.Contains(out.Error, bad.field) {
				t.Fatalf("%s: the refusal %q names the document's internals", what, out.Error)
			}
			if got := mustStored(t, f, p.ID); got.HasPending {
				t.Fatalf("%s: the login = %+v, want nothing saved", what, got)
			}
			noStart(t, what, f)
			if n := d.signInsAsked(); n != 0 {
				t.Fatalf("%s: %d sign-ins reached the provider, want none", what, n)
			}
		}
		refused("the save", f.req(t, "POST", providerPath(p.ID, "/credentials"), session, saveAndTestBody(t, k, false, testAdminPassword)))
		refused("the save that starts the test", saveAndTest(t, k, session, p.ID))
		s := setupFixture{f: f}
		raw := s.mintSetupLink(t, p.ID)
		refused("the paste", pasteBody(t, f, raw, jsonBody(t, d.fields(), false)))
	})
}
