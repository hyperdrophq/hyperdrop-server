package dnssetup

import (
	"fmt"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// SplitZone splits a fully-qualified domain into the DNS zone (returned WITH
// a trailing dot) and the record host relative to it ("@" for the apex). The
// zone is the registrable domain (public suffix list, so example.co.uk
// works).
func SplitZone(fqdn string) (zone, host string, err error) {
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
	bare, err := publicsuffix.EffectiveTLDPlusOne(fqdn)
	if err != nil {
		return "", "", fmt.Errorf("cannot determine the DNS zone of %q: %w", fqdn, err)
	}
	host = "@"
	if fqdn != bare {
		host = strings.TrimSuffix(fqdn, "."+bare)
	}
	return bare + ".", host, nil
}
