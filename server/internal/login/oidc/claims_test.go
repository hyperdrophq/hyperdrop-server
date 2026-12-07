package oidc

import (
	"io"
	"log"
	"strings"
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

func TestKeycloakAndAuthentik(t *testing.T) {
	quiet(t)
	const realm = "https://sso.acme.test/realms/acme"
	kc := Config{Kind: "keycloak", Issuer: realm, RequiredClaim: "groups", RequiredValue: "/hyperdrop-users"}
	idn, res := admit("keycloak", kc, map[string]any{"sub": "kc-1", "groups": []any{"/other", "/hyperdrop-users"}})
	if res != login.ResultOK || idn.Tenant != realm || idn.Subject != "kc-1" {
		t.Errorf("keycloak, the full path in groups: %v %+v", res, idn)
	}
	if _, res := admit("keycloak", kc, map[string]any{"sub": "kc-1", "groups": []any{"hyperdrop-users"}}); res != login.ResultOtherTenant {
		t.Errorf("keycloak, the name without its path: %v, want ResultOtherTenant", res)
	}
	if _, res := admit("keycloak", kc, map[string]any{"sub": "kc-1"}); res != login.ResultOtherTenant {
		t.Errorf("keycloak, no groups: %v, want ResultOtherTenant", res)
	}
	roles := Config{Kind: "keycloak", Issuer: realm, RequiredClaim: "roles", RequiredValue: "hyperdrop-users"}
	nested := map[string]any{"sub": "kc-1", "realm_access": map[string]any{"roles": []any{"hyperdrop-users"}}}
	if _, res := admit("keycloak", roles, nested); res != login.ResultOtherTenant {
		t.Errorf("keycloak, the role nested in realm_access: %v, want ResultOtherTenant", res)
	}

	const app = "https://auth.acme.test/application/o/hyperdrop/"
	ak := Config{Kind: "authentik", Issuer: app}
	for _, sub := range []string{"a", "hashed-0123456789abcdef", strings.Repeat("x", 256)} {
		idn, res := admit("authentik", ak, map[string]any{"sub": sub})
		if res != login.ResultOK || idn.Subject != sub || idn.Tenant != app {
			t.Errorf("authentik with no claim, sub %q: %v %+v", sub, res, idn)
		}
	}
	akg := Config{Kind: "authentik", Issuer: app, RequiredClaim: "groups", RequiredValue: "hyperdrop-users"}
	if _, res := admit("authentik", akg, map[string]any{"sub": "a", "groups": []any{"hyperdrop-users"}}); res != login.ResultOK {
		t.Errorf("authentik, the group present: %v", res)
	}
	if _, res := admit("authentik", akg, map[string]any{"sub": "a", "groups": []any{}}); res != login.ResultOtherTenant {
		t.Errorf("authentik, no groups: %v, want ResultOtherTenant", res)
	}

	for kind, c := range map[string]Config{"keycloak": kc, "authentik": ak} {
		claims := map[string]any{"sub": "s", "groups": []any{"/hyperdrop-users"}, "email": "ada@acme.test", "email_verified": false}
		idn, res := admit(kind, c, claims)
		if res != login.ResultOK || idn.Email != "ada@acme.test" {
			t.Errorf("%s, email_verified false: %v %+v, want admitted with its email", kind, res, idn)
		}
	}
}

func TestAKeycloakLoginWithoutAClaimAdmitsNobody(t *testing.T) {
	c := Config{Kind: "keycloak", Issuer: "https://sso.acme.test/realms/acme"}
	for _, claims := range []map[string]any{
		{"sub": "kc-1"},
		{"sub": "kc-1", "groups": []any{"/hyperdrop-users"}},
		{"sub": "kc-1", "": "x"},
	} {
		if _, res := admit("keycloak", c, claims); res != login.ResultOtherTenant {
			t.Errorf("%v: %v, want ResultOtherTenant", claims, res)
		}
	}
}

// A required claim stored with no value admits nobody, whatever the token
// carries under that claim: the empty string, a list holding it, or nothing.
func TestARequiredClaimWithNoValueAdmitsNobody(t *testing.T) {
	for _, kind := range []string{"oidc", "authentik", "keycloak"} {
		c := Config{Kind: kind, Issuer: "https://sso.acme.test/realms/acme", RequiredClaim: "groups"}
		for _, claims := range []map[string]any{
			{"sub": "s", "groups": ""},
			{"sub": "s", "groups": []any{""}},
			{"sub": "s", "groups": []any{"hyperdrop-users", ""}},
			{"sub": "s"},
		} {
			if _, res := admit(kind, c, claims); res != login.ResultOtherTenant {
				t.Errorf("%s, groups required with no value, token %v: %v, want ResultOtherTenant", kind, claims, res)
			}
		}
	}
	// Keycloak with neither a claim nor a value admits nobody either, a token
	// carrying the empty claim name with an empty value included.
	c := Config{Kind: "keycloak", Issuer: "https://sso.acme.test/realms/acme"}
	for _, claims := range []map[string]any{{"sub": "s", "": ""}, {"sub": "s", "": []any{""}}} {
		if _, res := admit("keycloak", c, claims); res != login.ResultOtherTenant {
			t.Errorf("keycloak, no claim and no value, token %v: %v, want ResultOtherTenant", claims, res)
		}
	}
}
