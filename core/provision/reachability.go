package provision

import (
	"fmt"
	"net/netip"
	"strings"
)

// AddressVerdict is ClassifyAddress's answer. Code is machine-readable for the
// app; Message is what a person reads.
type AddressVerdict struct {
	OK bool
	// PublicAddress is what goes in share links and what the server asks ACME
	// for. Empty only under the escape hatch, where there is no public identity
	// and the server serves plain HTTP.
	PublicAddress string
	// Domain is the custom domain the server will serve on. Empty only under
	// the escape hatch.
	Domain string
	// AllowPrivate marks the escape-hatch verdict, so the caller passes it on
	// to the server (which otherwise refuses to start without a domain).
	AllowPrivate bool
	Code         string
	Message      string
}

// ClassifyAddress decides whether a setup may proceed, and on what address.
//
// sshHost is how this Mac reaches the box to install it; publicAddress is what
// the rest of the world uses. They are DIFFERENT things — a NAS is installed
// over 192.168.1.50 and serves links at share.example.com — and conflating them
// would reject exactly the case this exists for.
// RequireDomain is the domain half of ClassifyAddress on its own, for the
// paths that have no SSH host to judge yet: `--create` and `--adopt` learn the
// address from the provider AFTER a server exists. They must still refuse a
// missing domain FIRST — reaching the provider first left a server behind, and then (because an empty domain reads as
// the development escape hatch) the box was installed as a plain-HTTP,
// single-origin server with no certificate: exactly what requiring a domain
// exists to prevent.
func RequireDomain(domain string, allowPrivate bool) AddressVerdict {
	return classifyDomain(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), "."), allowPrivate)
}

func ClassifyAddress(sshHost, publicAddress, domain string, allowPrivate bool) AddressVerdict {
	sshHost = strings.TrimSpace(sshHost)
	publicAddress = strings.TrimSpace(strings.TrimSuffix(publicAddress, "/"))
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	// A domain is required on every path. The escape hatch (no domain,
	// allowPrivate) short-circuits: there is no public identity to judge, so
	// the address checks below do not apply to it.
	switch v := classifyDomain(domain, allowPrivate); {
	case !v.OK:
		return v
	case v.AllowPrivate:
		return v
	}

	// The public IPv4 is the reference point for "does your DNS point here",
	// and what the server reports as its address. It is NOT the domain.
	if publicAddress != "" {
		if isPrivateLiteral(publicAddress) {
			return AddressVerdict{Code: "public-address-private",
				Message: fmt.Sprintf("%q is a private address, so %s cannot resolve to it "+
					"for anyone outside your network. Give this server's public IP.",
					publicAddress, domain)}
		}
		return AddressVerdict{OK: true, PublicAddress: publicAddress, Domain: domain}
	}
	if !isPrivateLiteral(sshHost) {
		return AddressVerdict{OK: true, PublicAddress: sshHost, Domain: domain}
	}
	return AddressVerdict{Code: "no-public-address",
		Message: fmt.Sprintf("%s is a private address, so it cannot be what %s resolves to. "+
			"Give this server's public IP with --public-address (and forward ports 80 "+
			"and 443 to it).", sshHost, domain)}
}

// classifyDomain applies the domain requirement. A verdict with OK=true and an
// empty Domain is the escape hatch.
func classifyDomain(domain string, allowPrivate bool) AddressVerdict {
	if domain == "" {
		if allowPrivate {
			// Development. No public identity, no domain: plain HTTP, one
			// origin, exactly what a local container does.
			return AddressVerdict{OK: true, AllowPrivate: true}
		}
		return AddressVerdict{Code: "no-domain",
			Message: "HyperDrop needs a domain name — pass --domain share.example.com.\n\n" +
				"Two things depend on it. Uploaded files are served from " +
				"files.<domain>, a separate origin, so a file someone uploads " +
				"cannot run as a script on the page that holds your share " +
				"listings and password form; an IP address cannot be split that " +
				"way. And every link embeds the host, so with a domain your " +
				"server can move and the links you already sent keep working."}
	}
	if !isDomainName(domain) {
		return AddressVerdict{Code: "bad-domain",
			Message: fmt.Sprintf("%q is not a domain name. Pass the name people will use, "+
				"like share.example.com — an IP address cannot serve the separate "+
				"origin uploaded files need.", domain)}
	}
	return AddressVerdict{OK: true, Domain: domain}
}

// isDomainName reports whether s is a usable domain name: at least two
// labels, LDH characters only, and not an IP literal. The server applies the
// same rule (domain.Valid); this one exists so the CLI can refuse before
// dialling anything.
func isDomainName(s string) bool {
	if s == "" || len(s) > 253 || strings.Contains(s, " ") {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return false
		}
		for _, c := range l {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// isPrivateLiteral reports whether s is an IP literal that is NOT publicly
// routable. A hostname is not a literal, so it returns false — a name may
// resolve anywhere, and ACME is what settles it.
func isPrivateLiteral(s string) bool {
	if _, err := netip.ParseAddr(s); err != nil {
		return false // a hostname
	}
	return !IsPublicIPv4(s)
}
