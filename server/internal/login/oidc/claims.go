package oidc

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"strings"

	"hyperdrop/server/internal/login"
)

// maxSubject is the longest subject a token may carry.
const maxSubject = 256

// admit answers who the verified ID token claims prove, for one kind of login: the person, the
// tenant they signed in through and whether this login admits them. A token that proves nothing
// usable is ResultBadProof; a proved person this login does not admit is ResultOtherTenant.
func admit(kind string, c Config, claims map[string]any) (login.Identity, login.Result) {
	subjectClaim := "sub"
	if kind == "microsoft" {
		subjectClaim = "oid"
	}
	subject, ok := claims[subjectClaim].(string)
	if !ok || subject == "" || len(subject) > maxSubject {
		if kind == "microsoft" && claims[subjectClaim] == nil {
			log.Printf("oidc: the Microsoft ID token carries no %q claim; the app registration must ask for the profile scope", subjectClaim)
		}
		return login.Identity{}, login.ResultBadProof
	}

	var tenant string
	switch kind {
	case "google":
		hd, _ := claims["hd"].(string)
		hd = strings.ToLower(hd)
		if hd == "" || !containsFold(c.Tenants, hd) {
			return login.Identity{}, login.ResultOtherTenant
		}
		tenant = hd
	case "microsoft":
		acct, present := claims["acct"]
		if !present {
			log.Printf("oidc: the Microsoft ID token carries no %q claim; the app registration must add it as an optional claim", "acct")
			return login.Identity{}, login.ResultBadProof
		}
		if !isZero(acct) {
			return login.Identity{}, login.ResultOtherTenant
		}
		tid, _ := claims["tid"].(string)
		if tid == "" || !containsFold(c.Tenants, tid) {
			return login.Identity{}, login.ResultOtherTenant
		}
		tenant = tid
	case "okta":
		tenant = c.Issuer
	case "oidc", "authentik":
		if c.RequiredClaim != "" && !hasValue(claims[c.RequiredClaim], c.RequiredValue) {
			return login.Identity{}, login.ResultOtherTenant
		}
		tenant = c.Issuer
	case "keycloak":
		// A Keycloak realm lets every one of its people into every client, so the required claim is
		// the only limit: a login without one admits nobody.
		if c.RequiredClaim == "" || !hasValue(claims[c.RequiredClaim], c.RequiredValue) {
			return login.Identity{}, login.ResultOtherTenant
		}
		tenant = c.Issuer
	default:
		return login.Identity{}, login.ResultBadProof
	}

	email, _ := claims["email"].(string)
	if email == "" {
		email, _ = claims["preferred_username"].(string)
	}
	name, _ := claims["name"].(string)
	return login.Identity{Subject: subject, Tenant: tenant, Email: email, DisplayName: name}, login.ResultOK
}

// isZero reports whether v is the number 0 or the string "0".
func isZero(v any) bool {
	switch n := v.(type) {
	case float64:
		return n == 0
	case int:
		return n == 0
	case int64:
		return n == 0
	case json.Number:
		f, err := n.Float64()
		return err == nil && f == 0
	case string:
		return n == "0"
	}
	return false
}

// hasValue reports whether claim is the string want or a list holding it; other list members are
// ignored. An empty want matches nothing, so a required claim stored without a value admits nobody.
func hasValue(claim any, want string) bool {
	if want == "" {
		return false
	}
	switch v := claim.(type) {
	case string:
		return same(v, want)
	case []any:
		for _, m := range v {
			if s, ok := m.(string); ok && same(s, want) {
				return true
			}
		}
	}
	return false
}

func containsFold(list []string, s string) bool {
	for _, e := range list {
		if strings.EqualFold(e, s) {
			return true
		}
	}
	return false
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
