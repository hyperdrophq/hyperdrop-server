package update

import (
	"net"
	"net/url"
	"os"

	"hyperdrop/servermanagement"
)

// ManifestEnv names the release manifest override for a release rehearsal.
const ManifestEnv = "HYPERDROP_SERVER_MANAGEMENT_MANIFEST"

// ManifestURL is the release manifest the window, the update command and
// the MCP server read: ManifestEnv when it holds an https URL or an http
// URL on a loopback host, else servermanagement.ManifestURL. Archives resolve
// against the manifest's directory, and an archive from an overriding
// manifest still needs the release signature, the canonical name and
// build, and on a Mac the Apple signature.
func ManifestURL() string {
	if v := os.Getenv(ManifestEnv); v != "" && overrideAllowed(v) {
		return v
	}
	return servermanagement.ManifestURL
}

// overrideAllowed reports whether v is an https URL with a host, or an
// http URL whose host is localhost or a loopback address.
func overrideAllowed(v string) bool {
	u, err := url.Parse(v)
	if err != nil || u.Host == "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return true
		}
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback()
	}
	return false
}
