package dnsprov

import (
	"fmt"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// SplitZone splits a fully-qualified domain into the DNS zone (returned
// WITH trailing dot, as libdns expects) and the record host relative to it
// ("@" for the apex). The zone defaults to the registrable domain (public
// suffix list, so example.co.uk works); zoneOverride replaces the guess for
// delegated subzones (e.g. dev.example.com hosted as its own zone).
func SplitZone(fqdn, zoneOverride string) (zone, host string, err error) {
	norm := func(s string) (string, error) {
		s = strings.TrimSuffix(strings.TrimSpace(s), ".")
		s, err := idna.Lookup.ToASCII(strings.ToLower(s))
		if err != nil {
			return "", fmt.Errorf("invalid domain %q: %w", s, err)
		}
		return s, nil
	}
	if fqdn, err = norm(fqdn); err != nil {
		return "", "", err
	}
	bare := ""
	if zoneOverride != "" {
		if bare, err = norm(zoneOverride); err != nil {
			return "", "", err
		}
		if fqdn != bare && !strings.HasSuffix(fqdn, "."+bare) {
			return "", "", fmt.Errorf("%s is not inside zone %s", fqdn, bare)
		}
	} else {
		bare, err = publicsuffix.EffectiveTLDPlusOne(fqdn)
		if err != nil {
			return "", "", fmt.Errorf("cannot determine the DNS zone of %q (use --zone): %w", fqdn, err)
		}
	}
	host = "@"
	if fqdn != bare {
		host = strings.TrimSuffix(fqdn, "."+bare)
	}
	return bare + ".", host, nil
}

// JoinZone is SplitZone's inverse: it rejoins a zone and a relative host into
// the fully-qualified name, WITHOUT a trailing dot. Both apex spellings are
// accepted ("@" as SplitZone produces it, "" as Vultr's API uses it) so the
// adapters that must translate the apex convention still get one definition of
// the join. Callers that need the trailing dot (Route 53) append it.
func JoinZone(zone, host string) string {
	bare := strings.TrimSuffix(zone, ".")
	if host == "" || host == "@" {
		return bare
	}
	return host + "." + bare
}
