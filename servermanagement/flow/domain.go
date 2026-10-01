package flow

import (
	"net"
	"regexp"
	"strings"
)

const zone = "hyperdrop.link"

var usernameRe = regexp.MustCompile(`^[a-z0-9._-]{3,32}$`)

// ValidUsername is the server's account-name rule, the same as the CLI's
// api.ValidUsername in core: 3 to 32 of lowercase a-z, 0-9, dot, dash and
// underscore. Server Management cannot import core, so the rule is mirrored
// here and its test lists the same cases.
func ValidUsername(name string) bool { return usernameRe.MatchString(name) }

// UsernameRule words the rule for the field's error.
const UsernameRule = "3 to 32 characters: a-z, 0-9, dot, dash or underscore."

// UsableDomain normalizes a typed domain (trimmed, lowercased, no trailing
// dot) and says whether it is a name: two or more labels, no IPv4 literal,
// letters, digits and hyphens only, no label starting or ending in a hyphen.
func UsableDomain(raw string) (string, bool) {
	d := strings.Trim(strings.ToLower(strings.TrimSpace(raw)), ".")
	if d == "" || len(d) > 253 || strings.Contains(d, " ") {
		return "", false
	}
	if net.ParseIP(d) != nil {
		return "", false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return "", false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", false
			}
		}
	}
	return d, true
}

// NormalizeName trims and lowercases a typed free name.
func NormalizeName(raw string) string { return strings.ToLower(strings.TrimSpace(raw)) }

// NameRule words the free-name rule for the field's error.
const NameRule = "5 to 32 letters, digits and hyphens."

// LooksLikeAName is the free-name shape: 5 to 32 lowercase letters, digits
// and single hyphens, not at either end.
func LooksLikeAName(name string) bool {
	if len(name) < 5 || len(name) > 32 || strings.Contains(name, "--") {
		return false
	}
	if strings.HasPrefix(name, "-") || strings.HasSuffix(name, "-") {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

func FQDN(name string) string { return name + "." + zone }

// IsManagedDomain reports whether a full domain is one free name under the
// zone: exactly one label before it.
func IsManagedDomain(domain string) bool {
	d := strings.TrimRight(strings.ToLower(strings.TrimSpace(domain)), ".")
	name, found := strings.CutSuffix(d, "."+zone)
	return found && name != "" && !strings.Contains(name, ".")
}
