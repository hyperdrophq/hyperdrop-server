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
