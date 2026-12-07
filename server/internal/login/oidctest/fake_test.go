package oidctest_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/oidc"
	"hyperdrop/server/internal/login/oidctest"
)

// A fake whose issuer sits at a path answers under that path alone, and a
// Microsoft login whose issuer is <base>/<tenant>/v2.0 signs a person in
// through it end to end.
func TestAnIssuerUnderAPath(t *testing.T) {
	const tenant = "6f1c2a3b-4d5e-4f60-8a9b-0c1d2e3f4a5b"
	f := oidctest.New(t)
	f.IssuerPath("/" + tenant + "/v2.0")
	if want := f.Base() + "/" + tenant + "/v2.0"; f.Issuer() != want {
		t.Fatalf("issuer = %s, want %s", f.Issuer(), want)
	}
	client := f.HTTP()
	resp, err := client.Get(f.Base() + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("discovery at the base = %d, want 404", resp.StatusCode)
	}
	resp, err = client.Get(f.Issuer() + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	err = json.NewDecoder(resp.Body).Decode(&doc)
	resp.Body.Close()
	if err != nil || doc["issuer"] != f.Issuer() || doc["token_endpoint"] != f.Issuer()+"/token" ||
		doc["authorization_endpoint"] != f.Issuer()+"/authorize" || doc["jwks_uri"] != f.Issuer()+"/keys" {
		t.Fatalf("discovery under the path = %v, %v", doc, err)
	}

	p, err := oidc.New(context.Background(), oidc.Config{Kind: "microsoft", Issuer: f.Issuer(), ClientID: oidctest.ClientID,
		ClientSecret: oidctest.ClientSecret, Tenants: []string{tenant}, HTTP: client})
	if err != nil {
		t.Fatal(err)
	}
	f.NextSignIn(map[string]any{"oid": "o-1", "tid": tenant, "acct": 0, "name": "Ada"})
	s := login.Start{State: "state-1", Nonce: "nonce-1", PKCEVerifier: strings.Repeat("v", 43),
		RedirectURL: "https://share.example.com/login/callback"}
	authURL := p.Begin(s)
	if !strings.HasPrefix(authURL, f.Issuer()+"/authorize?") {
		t.Fatalf("authorize address = %s, want one under the path", authURL)
	}
	idn, res := p.Finish(context.Background(), s, f.Authorize(t, authURL))
	if res != login.ResultOK || idn.Subject != "o-1" || idn.Tenant != tenant {
		t.Fatalf("sign-in = %+v %v", idn, res)
	}

	f.IssuerPath("")
	if f.Issuer() != f.Base() {
		t.Fatalf("issuer with no path = %s, want the base %s", f.Issuer(), f.Base())
	}
}

// A fake whose issuer path ends in a slash names the issuer with it and
// answers under the path without it, as an Authentik application does.
func TestAnIssuerUnderAPathEndingInASlash(t *testing.T) {
	f := oidctest.New(t)
	f.IssuerPath("/application/o/hyperdrop/")
	want := f.Base() + "/application/o/hyperdrop/"
	if f.Issuer() != want {
		t.Fatalf("issuer = %s, want %s", f.Issuer(), want)
	}
	client := f.HTTP()
	resp, err := client.Get(f.Base() + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("discovery at the base = %d, want 404", resp.StatusCode)
	}
	resp, err = client.Get(f.Base() + "/application/o/hyperdrop/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	err = json.NewDecoder(resp.Body).Decode(&doc)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || doc["issuer"] != want ||
		doc["token_endpoint"] != f.Base()+"/application/o/hyperdrop/token" {
		t.Fatalf("discovery under the path = %d %v, %v", resp.StatusCode, doc, err)
	}
	for _, bad := range []string{"/", "/application/o/hyperdrop//"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("IssuerPath(%q) did not panic", bad)
				}
			}()
			f.IssuerPath(bad)
		}()
	}
}

// Served counts every request the fake's server is sent.
func TestServedCountsEveryRequest(t *testing.T) {
	f := oidctest.New(t)
	if n := f.Served(); n != 0 {
		t.Fatalf("a new fake served %d", n)
	}
	for _, path := range []string{"/.well-known/openid-configuration", "/keys", "/nowhere"} {
		resp, err := f.HTTP().Get(f.Base() + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if n := f.Served(); n != 3 {
		t.Fatalf("served = %d, want 3", n)
	}
}

// A route Handle adds answers at the base, under an issuer path too and while the fake is down,
// and leaves the issuer's own routes as they are.
func TestHandleAddsAControlRoute(t *testing.T) {
	f := oidctest.New(t)
	f.Handle("GET /fake/ping", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("pong"))
	}))
	f.IssuerPath("/tenant/v2.0")
	f.Down(true)
	for _, path := range []string{"/fake/ping", "/.well-known/openid-configuration", "/tenant/v2.0/.well-known/openid-configuration"} {
		resp, err := f.HTTP().Get(f.Base() + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		want := http.StatusServiceUnavailable
		switch path {
		case "/fake/ping":
			want = http.StatusOK
		case "/.well-known/openid-configuration":
			want = http.StatusNotFound
		}
		if resp.StatusCode != want {
			t.Errorf("GET %s = %d, want %d", path, resp.StatusCode, want)
		}
	}
}

// ChooseAtAuthorize binds each code to the claims chosen when it was issued, whatever NextSignIn
// says by the exchange; a denied authorize asks nothing; nil goes back to NextSignIn's.
func TestChooseAtAuthorizeBindsTheClaimsToTheCode(t *testing.T) {
	f := oidctest.New(t)
	p, err := oidc.New(context.Background(), oidc.Config{Kind: "oidc", Issuer: f.Issuer(), ClientID: oidctest.ClientID,
		ClientSecret: oidctest.ClientSecret, HTTP: f.HTTP()})
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	f.ChooseAtAuthorize(func() map[string]any {
		asked++
		return map[string]any{"sub": "chosen", "name": "Chosen"}
	})
	s := login.Start{State: "state-1", Nonce: "nonce-1", PKCEVerifier: strings.Repeat("v", 43),
		RedirectURL: "https://share.example.com/login/callback"}
	back := f.Authorize(t, p.Begin(s))
	f.NextSignIn(map[string]any{"sub": "later"})
	if idn, res := p.Finish(context.Background(), s, back); res != login.ResultOK || idn.Subject != "chosen" || idn.DisplayName != "Chosen" {
		t.Fatalf("the chosen sign-in = %+v %v", idn, res)
	}
	f.Deny()
	if _, res := p.Finish(context.Background(), s, f.Authorize(t, p.Begin(s))); res != login.ResultDenied {
		t.Fatalf("a denied authorize = %v", res)
	}
	if asked != 1 {
		t.Fatalf("choose was asked %d times, want 1", asked)
	}
	f.ChooseAtAuthorize(nil)
	if idn, res := p.Finish(context.Background(), s, f.Authorize(t, p.Begin(s))); res != login.ResultOK || idn.Subject != "later" {
		t.Fatalf("back to NextSignIn = %+v %v", idn, res)
	}
}

// The fake's authorize step takes only a PKCE challenge made with S256, as
// every OpenID Connect kind sends one: a request with no challenge, or with
// another method, is refused.
func TestTheAuthorizeStepRequiresAnS256Challenge(t *testing.T) {
	f := oidctest.New(t)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := f.Issuer() + "/authorize?client_id=" + oidctest.ClientID + "&response_type=code&state=s&nonce=n" +
		"&redirect_uri=https%3A%2F%2Fshare.example.com%2Flogin%2Fcallback"
	for _, c := range []struct {
		query string
		want  int
	}{
		{"", http.StatusBadRequest},
		{"&code_challenge=abc", http.StatusBadRequest},
		{"&code_challenge=abc&code_challenge_method=plain", http.StatusBadRequest},
		{"&code_challenge_method=S256", http.StatusBadRequest},
		{"&code_challenge=abc&code_challenge_method=S256", http.StatusFound},
	} {
		resp, err := client.Get(base + c.query)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("authorize with %q = %d, want %d", c.query, resp.StatusCode, c.want)
		}
	}
}
