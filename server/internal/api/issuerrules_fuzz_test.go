package api

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

// rawPathSegments are the segments of the path raw spells, split on the
// slashes raw itself holds and each percent-decoded: raw without its
// fragment and query, from the first slash after "://". ok is false when a
// segment does not decode.
func rawPathSegments(raw string) (segs []string, ok bool) {
	s, _, _ := strings.Cut(raw, "#")
	s, _, _ = strings.Cut(s, "?")
	_, rest, found := strings.Cut(s, "://")
	if !found {
		return nil, false
	}
	i := strings.IndexByte(rest, '/')
	if i < 0 {
		return []string{""}, true
	}
	for _, e := range strings.Split(rest[i:], "/") {
		d, err := url.PathUnescape(e)
		if err != nil {
			return nil, false
		}
		segs = append(segs, d)
	}
	return segs, true
}

// rawPathSpelled is rawPathSegments as raw spells each segment, undecoded.
func rawPathSpelled(raw string) []string {
	s, _, _ := strings.Cut(raw, "#")
	s, _, _ = strings.Cut(s, "?")
	_, rest, _ := strings.Cut(s, "://")
	i := strings.IndexByte(rest, '/')
	if i < 0 {
		return []string{""}
	}
	return strings.Split(rest[i:], "/")
}

// writtenAsTyped reports whether url.URL writes a path segment spelled
// typed as typed: a valid escaped spelling.
func writtenAsTyped(typed string) bool {
	u, err := url.Parse("https://h/" + typed)
	return err == nil && u.EscapedPath() == "/"+typed
}

// The issuer a Keycloak or Authentik login takes is what a paste link's
// holder chose. Whatever the rules accept is the address they were given,
// cut: the same scheme, host (never empty) and user info, no query,
// fragment, the same answer when the rule is run on its own output, each
// kept segment spelled as the input spells it when that is a valid escaped
// spelling, and never the master realm or a slug every
// application shares. The cut is exact: the answer's path segments, each
// decoded, are the input's first segments as the input string spells them
// (split on its own slashes, each decoded), up to and including the one
// after the first run of the rule's prefix (realms; application, o); no
// segment it keeps holds a ';', and no segment of the input is "." or "..".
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
		b + "/realms/acme%2F\"evil", b + "/realms%2F\"x/acme", b + "/realms/a|b%2Fc", b + "/application/o/authorize%2F\"x/",
		b + "/realms/acme%2F`x", b + "/realms/acme%2F{x}", b + "/realms/acme/../master", b + "/realms/master;x",
		b + "/realms/acme%5Cx", b + "/realms/%C3%A9quipe-A_b.c/account",
		"https://:443/realms/acme", "https://:443/application/o/hyperdrop/", b + "/realms/a(b)!*'c/account",
		b + "/realms/a%28b%29", b + "/a\"b/realms/a(b)", b + "/application/o/hyper(drop)!/",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		in, inErr := url.Parse(raw)
		for _, rule := range []struct {
			name   string
			run    func(string) (string, error)
			prefix []string
			bad    func(last string) bool
		}{
			{"keycloak", keycloakIssuer, []string{"realms"}, func(last string) bool { return last == "master" || last == "" }},
			{"authentik", authentikIssuer, []string{"application", "o"},
				func(last string) bool { return last == "" || authentikShared[last] }},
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
			if u.Hostname() == "" {
				t.Fatalf("%s: %q answered %q, with no host", rule.name, raw, out)
			}
			if u.Scheme != in.Scheme || u.Host != in.Host || u.User.String() != in.User.String() || (u.User == nil) != (in.User == nil) {
				t.Fatalf("%s: %q answered %q, with another scheme, host or user", rule.name, raw, out)
			}
			if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
				t.Fatalf("%s: %q answered %q, with a query or a fragment", rule.name, raw, out)
			}
			if again, err := rule.run(out); err != nil || again != out {
				t.Fatalf("%s: %q answered %q, and that answers %q, %v", rule.name, raw, out, again, err)
			}
			segs := strings.Split(u.EscapedPath(), "/")
			last, err := url.PathUnescape(segs[len(segs)-1])
			if err != nil || rule.bad(last) {
				t.Fatalf("%s: %q answered %q, ending in %q", rule.name, raw, out, last)
			}
			var got []string
			for _, s := range segs {
				d, err := url.PathUnescape(s)
				if err != nil || strings.ContainsAny(d, "/;") {
					t.Fatalf("%s: %q answered %q, keeping the segment %q", rule.name, raw, out, s)
				}
				got = append(got, d)
			}
			want, ok := rawPathSegments(raw)
			if !ok {
				t.Fatalf("%s: %q answered %q, though its path does not decode", rule.name, raw, out)
			}
			for _, d := range want {
				if d == "." || d == ".." {
					t.Fatalf("%s: %q answered %q, though its path holds a dot segment", rule.name, raw, out)
				}
			}
			end := -1
			for i := 0; i+len(rule.prefix) < len(want); i++ {
				if slices.Equal(want[i:i+len(rule.prefix)], rule.prefix) && want[i+len(rule.prefix)] != "" {
					end = i + len(rule.prefix) + 1
					break
				}
			}
			if end < 0 || !slices.Equal(got, want[:end]) {
				t.Fatalf("%s: %q answered %q, whose path %q is not the input's %q cut after its first %v",
					rule.name, raw, out, got, want, rule.prefix)
			}
			for i, typed := range rawPathSpelled(raw)[:end] {
				if writtenAsTyped(typed) && segs[i] != typed {
					t.Fatalf("%s: %q answered %q, spelling the segment %q as %q", rule.name, raw, out, typed, segs[i])
				}
			}
		}
	})
}
