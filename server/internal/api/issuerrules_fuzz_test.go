package api

import (
	"net/url"
	"strings"
	"testing"
)

// The issuer a Keycloak or Authentik login takes is what a paste link's
// holder chose. Whatever the rules accept is the address they were given,
// cut: the same scheme, host and user info, no query, fragment or second
// spelling of the path, the same answer when the rule is run on its own
// output, and never the master realm or a slug every application shares.
func FuzzIssuerRules(f *testing.F) {
	const b = "https://sso.acme.example"
	for _, seed := range []string{
		b + "/realms/acme", b + "/realms/acme/account/", b + "/realms/acme/protocol/openid-connect/auth?client_id=x",
		b + "/realms/acme/.well-known/openid-configuration", "  " + b + "/realms/acme  ", b + "/auth/realms/acme/",
		b + "/application/o/hyperdrop", b + "/application/o/hyperdrop/",
		b + "/application/o/hyperdrop/.well-known/openid-configuration", b + "/application/o/hyperdrop/jwks/",
		"https:////evil.example/realms/acme", "https:////evil.example/application/o/hyperdrop/",
		b + "/realms/acme%2Fevil", b + "/realms%2Fx/acme", b + "/realms/acme%252Fx", b + "/application/o/hyper%2Fdrop/",
		b + "/application%2Fo/hyperdrop/", b + "/application/o/%252F/",
		b + "/realms/%6Daster", b + "/realms/m%61ster/account", b + "/application/o/%61uthorize/",
		b + "/realms/..", b + "/realms/../realms/master", b + "/realms/%2e%2e/x", b + "/x/../realms/acme",
		b + "/application/o/../", b + "/application/o/%2e%2e/", b + "/application/o/./hyperdrop/",
		b + "/realms/acme;x=1/account", b + "/application/o/hyperdrop;v=2/",
		"https://[2001:db8::1]:8443/realms/acme", "https://[2001:db8::1]/application/o/hyperdrop/",
		"https://user:pass@sso.acme.example:8443/realms/acme", "https://a%40b:p@auth.acme.example:9443/application/o/hyperdrop/",
		b + "/admin/realms/acme/users", b + "/admin/master/console/#/acme", b + "/realms/acme#frag", b + "/realms/acme?",
		"sso.acme.example/realms/acme", "https:opaque/realms/acme", "",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		in, inErr := url.Parse(raw)
		for _, rule := range []struct {
			name string
			run  func(string) (string, error)
			bad  func(last string) bool
		}{
			{"keycloak", keycloakIssuer, func(last string) bool { return last == "master" || last == "" }},
			{"authentik", authentikIssuer, func(last string) bool { return last == "" || authentikShared[last] }},
		} {
			out, err := rule.run(raw)
			if err != nil {
				continue
			}
			if inErr != nil {
				t.Fatalf("%s: %q does not parse (%v) yet the rule answered %q", rule.name, raw, inErr, out)
			}
			u, err := url.Parse(out)
			if err != nil {
				t.Fatalf("%s: %q answered %q, which does not parse: %v", rule.name, raw, out, err)
			}
			if u.Scheme != in.Scheme || u.Host != in.Host || u.User.String() != in.User.String() || (u.User == nil) != (in.User == nil) {
				t.Fatalf("%s: %q answered %q, with another scheme, host or user", rule.name, raw, out)
			}
			if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || u.RawPath != "" {
				t.Fatalf("%s: %q answered %q, with a query, a fragment or a second spelling of its path", rule.name, raw, out)
			}
			if again, err := rule.run(out); err != nil || again != out {
				t.Fatalf("%s: %q answered %q, and that answers %q, %v", rule.name, raw, out, again, err)
			}
			segs := strings.Split(u.EscapedPath(), "/")
			last, err := url.PathUnescape(segs[len(segs)-1])
			if err != nil || rule.bad(last) {
				t.Fatalf("%s: %q answered %q, ending in %q", rule.name, raw, out, last)
			}
			for _, s := range segs {
				if d, _ := url.PathUnescape(s); d == "." || d == ".." {
					t.Fatalf("%s: %q answered %q, with a dot segment", rule.name, raw, out)
				}
			}
		}
	})
}
