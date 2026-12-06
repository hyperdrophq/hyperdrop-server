package oidc

import (
	"encoding/json"
	"io"
	"log"
	"testing"

	"hyperdrop/server/internal/login"
)

func FuzzClaims(f *testing.F) {
	f.Add([]byte(`{"sub":"u","email":"a@b","name":"A"}`))
	f.Add([]byte(`{"oid":"o","tid":"t","acct":0,"hd":"acme.com","groups":["g"]}`))
	f.Add([]byte(`{"sub":1,"acct":[0],"groups":[1,"g"],"hd":5}`))
	old := log.Writer()
	log.SetOutput(io.Discard)
	f.Cleanup(func() { log.SetOutput(old) })
	cfgs := map[string]Config{
		"google":    {Kind: "google", Tenants: []string{"acme.com"}},
		"microsoft": {Kind: "microsoft", Tenants: []string{"t"}},
		"okta":      {Kind: "okta", Issuer: "https://acme.okta.com"},
		"oidc":      {Kind: "oidc", Issuer: "https://idp", RequiredClaim: "groups", RequiredValue: "g"},
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		var claims map[string]any
		if json.Unmarshal(body, &claims) != nil {
			return
		}
		for kind, c := range cfgs {
			idn, res := admit(kind, c, claims)
			if res == login.ResultOK && (idn.Subject == "" || len(idn.Subject) > 256) {
				t.Fatalf("%s: ok with subject %q", kind, idn.Subject)
			}
		}
	})
}

func FuzzDiscover(f *testing.F) {
	f.Add([]byte(`{"issuer":"https://idp"}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{"issuer":5}`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, body []byte) {
		parseDiscovery(body)
	})
}
