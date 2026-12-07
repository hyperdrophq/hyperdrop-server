package oidc_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/oidc"
	"hyperdrop/server/internal/login/oidctest"
)

func quietLog(t *testing.T) {
	t.Helper()
	old := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(old) })
}

const redirect = "https://share.example.com/login/callback"

func newProvider(t *testing.T, f *oidctest.Fake, c oidc.Config) *oidc.Provider {
	t.Helper()
	if c.Kind == "" {
		c.Kind = "oidc"
	}
	c.Issuer = f.Issuer()
	c.ClientID = oidctest.ClientID
	c.ClientSecret = oidctest.ClientSecret
	c.HTTP = f.HTTP()
	p, err := oidc.New(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func start(tenants []string) login.Start {
	return login.Start{State: "state-1", Nonce: "nonce-1", PKCEVerifier: strings.Repeat("v", 43), RedirectURL: redirect, Tenants: tenants}
}

// signIn runs one whole sign-in: Begin, the person at the fake's page, Finish.
func signIn(t *testing.T, p *oidc.Provider, f *oidctest.Fake, s login.Start) (login.Identity, login.Result) {
	t.Helper()
	cb := f.Authorize(t, p.Begin(s))
	return p.Finish(context.Background(), s, cb)
}

func TestSignIn(t *testing.T) {
	f := oidctest.New(t)
	p := newProvider(t, f, oidc.Config{})
	f.NextSignIn(map[string]any{"email": "ada@example.com", "name": "Ada"})
	idn, res := signIn(t, p, f, start(nil))
	if res != login.ResultOK {
		t.Fatalf("result %v", res)
	}
	want := login.Identity{Subject: "u-1", Tenant: f.Issuer(), Email: "ada@example.com", DisplayName: "Ada"}
	if idn != want {
		t.Fatalf("identity %+v, want %+v", idn, want)
	}
	reqs := f.AuthRequests()
	if len(reqs) != 1 {
		t.Fatalf("%d auth requests", len(reqs))
	}
	q := reqs[0]
	if q.Get("scope") != "openid email profile" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" ||
		q.Get("state") != "state-1" || q.Get("nonce") != "nonce-1" || q.Get("client_id") != oidctest.ClientID ||
		q.Get("response_type") != "code" || q.Get("redirect_uri") != redirect {
		t.Fatalf("auth request %v", q)
	}
	if q.Has("hd") {
		t.Fatalf("hd sent for kind oidc: %v", q)
	}
}

func TestProofs(t *testing.T) {
	for _, what := range []string{"signature", "issuer", "audience", "nonce", "expired"} {
		t.Run(what, func(t *testing.T) {
			f := oidctest.New(t)
			p := newProvider(t, f, oidc.Config{})
			f.Tamper(what)
			if _, res := signIn(t, p, f, start(nil)); res != login.ResultBadProof {
				t.Fatalf("result %v", res)
			}
		})
	}
	t.Run("state", func(t *testing.T) {
		f := oidctest.New(t)
		p := newProvider(t, f, oidc.Config{})
		s := start(nil)
		cb := f.Authorize(t, p.Begin(s))
		s.State = "another"
		if _, res := p.Finish(context.Background(), s, cb); res != login.ResultBadProof {
			t.Fatalf("result %v", res)
		}
	})
	t.Run("verifier", func(t *testing.T) {
		f := oidctest.New(t)
		p := newProvider(t, f, oidc.Config{})
		s := start(nil)
		cb := f.Authorize(t, p.Begin(s))
		s.PKCEVerifier = strings.Repeat("w", 43)
		if _, res := p.Finish(context.Background(), s, cb); res != login.ResultBadProof {
			t.Fatalf("result %v", res)
		}
	})
	t.Run("denied", func(t *testing.T) {
		f := oidctest.New(t)
		p := newProvider(t, f, oidc.Config{})
		f.Deny()
		if _, res := signIn(t, p, f, start(nil)); res != login.ResultDenied {
			t.Fatalf("result %v", res)
		}
	})
	t.Run("down", func(t *testing.T) {
		f := oidctest.New(t)
		p := newProvider(t, f, oidc.Config{})
		s := start(nil)
		cb := f.Authorize(t, p.Begin(s))
		f.Down(true)
		if _, res := p.Finish(context.Background(), s, cb); res != login.ResultUnknown {
			t.Fatalf("result %v", res)
		}
	})
	t.Run("long subject", func(t *testing.T) {
		f := oidctest.New(t)
		p := newProvider(t, f, oidc.Config{})
		f.NextSignIn(map[string]any{"sub": strings.Repeat("s", 257)})
		if _, res := signIn(t, p, f, start(nil)); res != login.ResultBadProof {
			t.Fatalf("result %v", res)
		}
	})
	t.Run("code used twice", func(t *testing.T) {
		f := oidctest.New(t)
		p := newProvider(t, f, oidc.Config{})
		s := start(nil)
		cb := f.Authorize(t, p.Begin(s))
		if _, res := p.Finish(context.Background(), s, cb); res != login.ResultOK {
			t.Fatalf("first %v", res)
		}
		if _, res := p.Finish(context.Background(), s, cb); res != login.ResultBadProof {
			t.Fatalf("second %v", res)
		}
	})
	t.Run("wrong client secret", func(t *testing.T) {
		f := oidctest.New(t)
		c := oidc.Config{Kind: "oidc", Issuer: f.Issuer(), ClientID: oidctest.ClientID, ClientSecret: "wrong", HTTP: f.HTTP()}
		p, err := oidc.New(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		if _, res := signIn(t, p, f, start(nil)); res != login.ResultBadProof {
			t.Fatalf("result %v", res)
		}
	})
}

func TestDiscoveryMustNameTheIssuer(t *testing.T) {
	f := oidctest.New(t)
	c := oidc.Config{Kind: "oidc", Issuer: f.Issuer(), ClientID: oidctest.ClientID, ClientSecret: oidctest.ClientSecret, HTTP: f.HTTP()}
	f.DiscoveryIssuer("https://other")
	_, err := oidc.New(context.Background(), c)
	if err == nil || errors.Is(err, login.ErrUnreachable) {
		t.Fatalf("mismatch: %v", err)
	}
	reported, err := oidc.Discover(context.Background(), f.HTTP(), f.Issuer()+"/")
	if err != nil || reported != "https://other" {
		t.Fatalf("Discover: %q, %v", reported, err)
	}
	f.DiscoveryIssuer("")
	f.Down(true)
	if _, err := oidc.New(context.Background(), c); !errors.Is(err, login.ErrUnreachable) {
		t.Fatalf("down: %v", err)
	}
	if _, err := oidc.Discover(context.Background(), f.HTTP(), f.Issuer()); !errors.Is(err, login.ErrUnreachable) {
		t.Fatalf("Discover down: %v", err)
	}
}

// documentAt is a client that answers the discovery document of issuer
// with doc's endpoints, from memory: a client New did not make, so it takes
// https alone.
func documentAt(issuer string, doc map[string]string) *http.Client {
	return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != issuer+"/.well-known/openid-configuration" {
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
		}
		body, _ := json.Marshal(map[string]any{
			"issuer": issuer, "authorization_endpoint": doc["auth"], "token_endpoint": doc["token"], "jwks_uri": doc["keys"],
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(string(body))), Request: r}, nil
	})}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Every endpoint a discovery document names is held to the login client's
// scheme rule (https; http too on a development server, which every other
// test's fake issuer is): the browser is sent to the authorization endpoint
// and the server fetches the other two. A document naming another scheme is
// refused as a bad document is, not as an issuer that cannot be reached.
func TestDiscoveredEndpointsAreHTTPS(t *testing.T) {
	const issuer = "https://idp.example"
	good := map[string]string{"auth": issuer + "/authorize", "token": issuer + "/token", "keys": issuer + "/keys"}
	c := oidc.Config{Kind: "oidc", Issuer: issuer, ClientID: oidctest.ClientID, ClientSecret: oidctest.ClientSecret, HTTP: documentAt(issuer, good)}
	if _, err := oidc.New(context.Background(), c); err != nil {
		t.Fatalf("an https document: %v", err)
	}
	if reported, err := oidc.Discover(context.Background(), c.HTTP, issuer); err != nil || reported != issuer {
		t.Fatalf("discovering an https document = %q, %v", reported, err)
	}
	for _, bad := range []struct{ field, url string }{
		{"auth", "javascript:alert(document.cookie)"},
		{"auth", "http://idp.example/authorize"},
		{"auth", "data:text/html,<script>alert(1)</script>"},
		{"token", "http://idp.example/token"},
		{"keys", "http://idp.example/keys"},
	} {
		doc := map[string]string{}
		for k, v := range good {
			doc[k] = v
		}
		doc[bad.field] = bad.url
		c.HTTP = documentAt(issuer, doc)
		_, err := oidc.New(context.Background(), c)
		if !errors.Is(err, oidc.ErrEndpointRefused) || errors.Is(err, login.ErrUnreachable) {
			t.Errorf("%s at %q: %v, want refused as a bad document", bad.field, bad.url, err)
		}
		// The document is first read where details are saved or pasted, which refuses it the same way.
		if _, err := oidc.Discover(context.Background(), c.HTTP, issuer); !errors.Is(err, oidc.ErrEndpointRefused) || errors.Is(err, login.ErrUnreachable) {
			t.Errorf("discovering %s at %q: %v, want ErrEndpointRefused", bad.field, bad.url, err)
		}
	}
}

func TestKeyRotation(t *testing.T) {
	f := oidctest.New(t)
	p := newProvider(t, f, oidc.Config{})
	if _, res := signIn(t, p, f, start(nil)); res != login.ResultOK {
		t.Fatalf("before: %v", res)
	}
	f.RotateKeys()
	if _, res := signIn(t, p, f, start(nil)); res != login.ResultOK {
		t.Fatalf("after: %v", res)
	}
}

func TestGoogle(t *testing.T) {
	cases := []struct {
		name   string
		claims map[string]any
		want   login.Result
		tenant string
	}{
		{"member", map[string]any{"hd": "acme.com"}, login.ResultOK, "acme.com"},
		{"case", map[string]any{"hd": "ACME.com"}, login.ResultOK, "acme.com"},
		{"other domain", map[string]any{"hd": "evil.com"}, login.ResultOtherTenant, ""},
		{"no hd", map[string]any{"email": "x@acme.com"}, login.ResultOtherTenant, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := oidctest.New(t)
			p := newProvider(t, f, oidc.Config{Kind: "google", Tenants: []string{"acme.com"}})
			f.NextSignIn(c.claims)
			idn, res := signIn(t, p, f, start([]string{"acme.com"}))
			if res != c.want || idn.Tenant != c.tenant {
				t.Fatalf("got %v %+v", res, idn)
			}
		})
	}
	hd := func(tenants ...string) string {
		f := oidctest.New(t)
		p := newProvider(t, f, oidc.Config{Kind: "google", Tenants: tenants})
		f.Authorize(t, p.Begin(start(tenants)))
		return f.AuthRequests()[0].Get("hd")
	}
	if got := hd("acme.com"); got != "acme.com" {
		t.Fatalf("one domain: hd=%q", got)
	}
	if got := hd("acme.com", "acme.org"); got != "*" {
		t.Fatalf("two domains: hd=%q", got)
	}
}

func TestMicrosoft(t *testing.T) {
	const tid = "9f1b2c3d-0000-4000-8000-000000000001"
	cases := []struct {
		name   string
		claims map[string]any
		want   login.Result
	}{
		{"member", map[string]any{"oid": "o-1", "tid": tid, "acct": 0}, login.ResultOK},
		{"no oid", map[string]any{"tid": tid, "acct": 0}, login.ResultBadProof},
		{"other tenant", map[string]any{"oid": "o-1", "tid": "other", "acct": 0}, login.ResultOtherTenant},
		{"guest", map[string]any{"oid": "o-1", "tid": tid, "acct": 1}, login.ResultOtherTenant},
		{"no acct", map[string]any{"oid": "o-1", "tid": tid}, login.ResultBadProof},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			quietLog(t)
			f := oidctest.New(t)
			p := newProvider(t, f, oidc.Config{Kind: "microsoft", Tenants: []string{tid}})
			f.NextSignIn(c.claims)
			idn, res := signIn(t, p, f, start([]string{tid}))
			if res != c.want {
				t.Fatalf("got %v", res)
			}
			if res == login.ResultOK && (idn.Subject != "o-1" || idn.Tenant != tid) {
				t.Fatalf("identity %+v", idn)
			}
		})
	}
}

func TestRequiredClaim(t *testing.T) {
	cases := []struct {
		name   string
		claims map[string]any
		want   login.Result
	}{
		{"in list", map[string]any{"groups": []any{"a", "hyperdrop"}}, login.ResultOK},
		{"as string", map[string]any{"groups": "hyperdrop"}, login.ResultOK},
		{"not in list", map[string]any{"groups": []any{"a"}}, login.ResultOtherTenant},
		{"absent", map[string]any{}, login.ResultOtherTenant},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := oidctest.New(t)
			p := newProvider(t, f, oidc.Config{RequiredClaim: "groups", RequiredValue: "hyperdrop"})
			f.NextSignIn(c.claims)
			if _, res := signIn(t, p, f, start(nil)); res != c.want {
				t.Fatalf("got %v", res)
			}
		})
	}
}

func TestBeginKeepsTheStart(t *testing.T) {
	f := oidctest.New(t)
	p := newProvider(t, f, oidc.Config{})
	u, err := url.Parse(p.Begin(start(nil)))
	if err != nil || !strings.HasPrefix(u.String(), f.Issuer()+"/authorize?") {
		t.Fatalf("%v %v", u, err)
	}
}

// browse follows the provider's authorize address over HTTP without following the redirect, and
// answers the query of the redirect's Location.
func browse(t *testing.T, authURL string) url.Values {
	t.Helper()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize answered %s", resp.Status)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Scheme+"://"+loc.Host+loc.Path != redirect {
		t.Fatalf("Location %q, %v", resp.Header.Get("Location"), err)
	}
	return loc.Query()
}

func TestAuthorizeRoute(t *testing.T) {
	f := oidctest.New(t)
	p := newProvider(t, f, oidc.Config{})
	s := start(nil)
	cb := browse(t, p.Begin(s))
	if cb.Get("state") != s.State || cb.Get("code") == "" {
		t.Fatalf("callback %v", cb)
	}
	if _, res := p.Finish(context.Background(), s, cb); res != login.ResultOK {
		t.Fatalf("result %v", res)
	}
	f.Deny()
	cb = browse(t, p.Begin(s))
	if cb.Get("error") != "access_denied" || cb.Get("state") != s.State {
		t.Fatalf("denied callback %v", cb)
	}
	if _, res := p.Finish(context.Background(), s, cb); res != login.ResultDenied {
		t.Fatalf("denied result %v", res)
	}
}

func TestSigningAlgorithms(t *testing.T) {
	t.Run("ES256", func(t *testing.T) {
		f := oidctest.New(t)
		f.SigningAlg("ES256")
		p := newProvider(t, f, oidc.Config{})
		if _, res := signIn(t, p, f, start(nil)); res != login.ResultOK {
			t.Fatalf("result %v", res)
		}
		f.RotateKeys()
		if _, res := signIn(t, p, f, start(nil)); res != login.ResultOK {
			t.Fatalf("after rotation %v", res)
		}
	})
	for _, what := range []string{"alg:HS256", "alg:none"} {
		t.Run(what, func(t *testing.T) {
			f := oidctest.New(t)
			f.AdvertiseAlgs("RS256", "HS256", "none")
			p := newProvider(t, f, oidc.Config{})
			f.Tamper(what)
			if _, res := signIn(t, p, f, start(nil)); res != login.ResultBadProof {
				t.Fatalf("result %v", res)
			}
		})
	}
	t.Run("only symmetric advertised", func(t *testing.T) {
		f := oidctest.New(t)
		f.AdvertiseAlgs("HS256", "none")
		p := newProvider(t, f, oidc.Config{})
		if _, res := signIn(t, p, f, start(nil)); res != login.ResultOK {
			t.Fatalf("falls back to RS256: %v", res)
		}
	})
}

// A discovery document must name the three endpoints a sign-in needs: one
// that leaves out the authorization endpoint, the token endpoint or the
// signing keys address is refused where it is first read, as a bad document
// (ErrIncomplete), never as an issuer that cannot be reached.
func TestDiscoveryNamesEveryEndpoint(t *testing.T) {
	const issuer = "https://idp.example"
	good := map[string]string{"auth": issuer + "/authorize", "token": issuer + "/token", "keys": issuer + "/keys"}
	for _, left := range []string{"auth", "token", "keys"} {
		doc := map[string]string{}
		for k, v := range good {
			if k != left {
				doc[k] = v
			}
		}
		_, err := oidc.Discover(context.Background(), documentAt(issuer, doc), issuer)
		if !errors.Is(err, oidc.ErrIncomplete) || errors.Is(err, oidc.ErrEndpointRefused) || errors.Is(err, login.ErrUnreachable) {
			t.Errorf("a document without %s: %v, want ErrIncomplete", left, err)
		}
	}
	if _, err := oidc.Discover(context.Background(), documentAt(issuer, map[string]string{}), issuer); !errors.Is(err, oidc.ErrIncomplete) {
		t.Errorf("an issuer-only document: %v, want ErrIncomplete", err)
	}
}

// An issuer whose address ends in a slash, as an Authentik application's
// does, is discovered from the address without its slash and reported with
// it, and a login built on the reported issuer signs a person in. The issuer
// without its slash is another issuer: New refuses it as a mismatch, not as
// an issuer that cannot be reached.
func TestAnIssuerEndingInASlash(t *testing.T) {
	f := oidctest.New(t)
	f.IssuerPath("/application/o/hyperdrop/")
	reported, err := oidc.Discover(context.Background(), f.HTTP(), strings.TrimSuffix(f.Issuer(), "/"))
	if err != nil || reported != f.Issuer() {
		t.Fatalf("Discover = %q, %v, want %q", reported, err, f.Issuer())
	}
	p := newProvider(t, f, oidc.Config{Kind: "authentik"})
	f.NextSignIn(map[string]any{"sub": "ak-1"})
	idn, res := signIn(t, p, f, start(nil))
	if res != login.ResultOK || idn.Subject != "ak-1" || idn.Tenant != f.Issuer() {
		t.Fatalf("sign-in = %+v %v", idn, res)
	}
	_, err = oidc.New(context.Background(), oidc.Config{Kind: "authentik", Issuer: strings.TrimSuffix(f.Issuer(), "/"),
		ClientID: oidctest.ClientID, ClientSecret: oidctest.ClientSecret, HTTP: f.HTTP()})
	if err == nil || errors.Is(err, login.ErrUnreachable) {
		t.Fatalf("New with the issuer without its slash: %v, want a mismatch", err)
	}
}

// A discovery document that lists only symmetric signing algorithms names a
// provider signing ID tokens with the client secret, which a sign-in never
// verifies: Discover refuses it with the issuer it reports. A list naming an
// asymmetric algorithm, or the fake's own algorithm alone, is taken.
func TestDiscoverRefusesSymmetricOnly(t *testing.T) {
	for _, algs := range [][]string{{"HS256"}, {"HS256", "none"}} {
		f := oidctest.New(t)
		f.AdvertiseAlgs(algs...)
		reported, err := oidc.Discover(context.Background(), f.HTTP(), f.Issuer())
		if !errors.Is(err, oidc.ErrSymmetricOnly) || reported != f.Issuer() {
			t.Errorf("%v: %q, %v, want ErrSymmetricOnly with %q", algs, reported, err, f.Issuer())
		}
	}
	for _, algs := range [][]string{{"HS256", "RS256"}, {"ES256"}, nil} {
		f := oidctest.New(t)
		if algs != nil {
			f.AdvertiseAlgs(algs...)
		}
		if reported, err := oidc.Discover(context.Background(), f.HTTP(), f.Issuer()); err != nil || reported != f.Issuer() {
			t.Errorf("%v: %q, %v, want taken", algs, reported, err)
		}
	}
}

// The callback's state is compared before anything else it carries: an
// error with another start's state is a bad proof, not a cancel at the
// issuer.
func TestAnErrorCallbackIsHeldToTheState(t *testing.T) {
	f := oidctest.New(t)
	p := newProvider(t, f, oidc.Config{})
	s := start(nil)
	for _, e := range []string{"access_denied", "server_error"} {
		cb := url.Values{"error": {e}, "state": {"another"}}
		if _, res := p.Finish(context.Background(), s, cb); res != login.ResultBadProof {
			t.Errorf("error %s with another state: %v, want a bad proof", e, res)
		}
		if _, res := p.Finish(context.Background(), s, url.Values{"error": {e}}); res != login.ResultBadProof {
			t.Errorf("error %s with no state: %v, want a bad proof", e, res)
		}
	}
	if _, res := p.Finish(context.Background(), s, url.Values{"error": {"server_error"}, "state": {s.State}}); res != login.ResultUnknown {
		t.Errorf("server_error with the start's state: %v, want unknown", res)
	}
}

// answering is a client every request through which answers status with
// body as contentType.
func answering(status int, contentType, body string) *http.Client {
	return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {contentType}},
			Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}
}

// New tells a bad discovery document from an issuer it cannot reach by the
// library's errors: a mismatched issuer or a body that is not a discovery
// document is a bad address, an answer other than 200 is unreachable. A
// library upgrade that rewords its errors fails here.
func TestNewClassifiesTheLibrarysErrors(t *testing.T) {
	const issuer = "https://idp.example"
	c := oidc.Config{Kind: "oidc", Issuer: issuer, ClientID: oidctest.ClientID, ClientSecret: oidctest.ClientSecret}
	for _, bad := range []struct {
		what string
		hc   *http.Client
	}{
		{"an HTML page", answering(http.StatusOK, "text/html", "<html><body>sign in</body></html>")},
		{"JSON that is no object", answering(http.StatusOK, "application/json", `["a"]`)},
		{"another issuer", answering(http.StatusOK, "application/json", `{"issuer":"https://other.example"}`)},
	} {
		c.HTTP = bad.hc
		if _, err := oidc.New(context.Background(), c); err == nil || errors.Is(err, login.ErrUnreachable) {
			t.Errorf("%s: %v, want a bad address", bad.what, err)
		}
	}
	for _, status := range []int{http.StatusNotFound, http.StatusServiceUnavailable} {
		c.HTTP = answering(status, "text/html", "<html></html>")
		if _, err := oidc.New(context.Background(), c); !errors.Is(err, login.ErrUnreachable) {
			t.Errorf("an answer %d: %v, want unreachable", status, err)
		}
	}
}

// A sign-in whose signing keys cannot be fetched is unknown, as the
// library's key set words that failure; a token no key verifies is a bad
// proof.
func TestKeysThatCannotBeFetchedAreUnknown(t *testing.T) {
	f := oidctest.New(t)
	f.EndpointAt("jwks_uri", f.Issuer()+"/no-keys-here")
	p := newProvider(t, f, oidc.Config{})
	if _, res := signIn(t, p, f, start(nil)); res != login.ResultUnknown {
		t.Fatalf("keys answering 404: %v, want unknown", res)
	}
}

// A provider whose discovery document lists client_secret_post alone as its
// token endpoint's way of taking the secret is sent the secret in the form;
// any other gets it in the Authorization header.
func TestTheTokenEndpointsAuthMethod(t *testing.T) {
	for _, c := range []struct {
		methods []string
		want    string
	}{
		{nil, "header"},
		{[]string{"client_secret_basic"}, "header"},
		{[]string{"client_secret_basic", "client_secret_post"}, "header"},
		{[]string{"client_secret_post"}, "form"},
		{[]string{"private_key_jwt", "client_secret_post"}, "form"},
	} {
		f := oidctest.New(t)
		f.TokenAuthMethods(c.methods...)
		p := newProvider(t, f, oidc.Config{})
		if _, res := signIn(t, p, f, start(nil)); res != login.ResultOK {
			t.Errorf("%v: %v", c.methods, res)
		}
		if got := f.SecretSentIn(); got != c.want {
			t.Errorf("%v: the secret was sent in the %s, want the %s", c.methods, got, c.want)
		}
	}
}
