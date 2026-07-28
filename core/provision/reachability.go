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
	Code          string
	Message       string
}

// ClassifyAddress decides whether a setup may proceed, and on what address.
//
// sshHost is how this Mac reaches the box to install it; publicAddress is what
// the rest of the world uses. They are DIFFERENT things — a NAS is installed
// over 192.168.1.50 and serves links at drop.example.com — and conflating them
// would reject exactly the case this exists for.
func ClassifyAddress(sshHost, publicAddress string, allowPrivate bool) AddressVerdict {
	sshHost = strings.TrimSpace(sshHost)
	publicAddress = strings.TrimSpace(strings.TrimSuffix(publicAddress, "/"))

	if publicAddress != "" {
		if isPrivateLiteral(publicAddress) {
			return AddressVerdict{Code: "public-address-private",
				Message: fmt.Sprintf("%q is a private address, so it cannot be the one "+
					"people outside your network use. Give the address they would reach "+
					"this server on — a domain, or your public IP.", publicAddress)}
		}
		return AddressVerdict{OK: true, PublicAddress: publicAddress}
	}

	// No explicit public address: the SSH host has to be one.
	if !isPrivateLiteral(sshHost) {
		return AddressVerdict{OK: true, PublicAddress: sshHost}
	}
	if allowPrivate {
		// Development. No public identity, so no certificate is possible and the
		// server serves plain HTTP — exactly as it does today.
		return AddressVerdict{OK: true}
	}
	return AddressVerdict{Code: "no-public-address",
		Message: fmt.Sprintf("HyperDrop needs a server the internet can reach — that is "+
			"what makes your links work for the people you send them to. %s is a private "+
			"address, so links from it would only open on your own network.\n\n"+
			"If this machine is reachable from outside, give the address people would "+
			"use: --public-address drop.example.com (or your public IP, with ports 80 "+
			"and 443 forwarded to this machine).", sshHost)}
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
