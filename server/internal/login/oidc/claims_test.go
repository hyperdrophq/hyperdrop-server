package oidc

import (
	"io"
	"log"
	"testing"

	"hyperdrop/server/internal/login"
)

func quiet(t *testing.T) {
	t.Helper()
	old := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(old) })
}

func TestClaimTypes(t *testing.T) {
	quiet(t)
	ms := Config{Kind: "microsoft", Tenants: []string{"t1"}}
	msClaims := func(acct any) map[string]any {
		return map[string]any{"oid": "o", "tid": "t1", "acct": acct}
	}
	for _, acct := range []any{0, 0.0, "0", int64(0)} {
		if _, res := admit("microsoft", ms, msClaims(acct)); res != login.ResultOK {
			t.Errorf("acct %#v: %v", acct, res)
		}
	}
	for _, acct := range []any{1, "1", true, []any{0}, 1.5, nil, "", map[string]any{}} {
		if _, res := admit("microsoft", ms, msClaims(acct)); res != login.ResultOtherTenant {
			t.Errorf("acct %#v: %v", acct, res)
		}
	}

	req := Config{Kind: "oidc", Issuer: "https://idp", RequiredClaim: "groups", RequiredValue: "hyperdrop"}
	if _, res := admit("oidc", req, map[string]any{"sub": "u", "groups": []any{1, "hyperdrop"}}); res != login.ResultOK {
		t.Errorf("mixed list: %v", res)
	}
	if _, res := admit("oidc", req, map[string]any{"sub": "u", "groups": []any{1, 2}}); res != login.ResultOtherTenant {
		t.Errorf("numbers only: %v", res)
	}

	idn, res := admit("oidc", Config{Issuer: "https://idp"}, map[string]any{"sub": "u", "preferred_username": "ada@idp", "name": "Ada"})
	if res != login.ResultOK || idn.Email != "ada@idp" || idn.DisplayName != "Ada" || idn.Tenant != "https://idp" {
		t.Errorf("fallback: %v %+v", res, idn)
	}
	idn, _ = admit("oidc", Config{Issuer: "https://idp"}, map[string]any{"sub": "u", "email": "a@b", "preferred_username": "x"})
	if idn.Email != "a@b" {
		t.Errorf("email first: %+v", idn)
	}
	for _, sub := range []any{1, 1.0, nil, true, "", []any{"a"}} {
		if _, res := admit("oidc", Config{Issuer: "https://idp"}, map[string]any{"sub": sub}); res != login.ResultBadProof {
			t.Errorf("sub %#v: %v", sub, res)
		}
	}
	if _, res := admit("oidc", Config{Issuer: "https://idp"}, map[string]any{}); res != login.ResultBadProof {
		t.Errorf("no sub: %v", res)
	}
	if _, res := admit("nonsense", Config{}, map[string]any{"sub": "u"}); res != login.ResultBadProof {
		t.Errorf("unknown kind: %v", res)
	}
	if _, res := admit("okta", Config{Issuer: "https://acme.okta.com"}, map[string]any{"sub": "u"}); res != login.ResultOK {
		t.Errorf("okta: %v", res)
	}
}
