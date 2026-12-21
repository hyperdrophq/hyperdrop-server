package apibase

import (
	"net"
	"net/url"
	"strings"
)

// overTLS reports whether a base URL is one a password and a token may be
// sent to: https, or plain http to this machine itself. A production server
// serves its API over https only; plain http is a development server's.
func overTLS(u *url.URL) bool {
	switch strings.ToLower(u.Scheme) {
	case "https":
		return true
	case "http":
		return IsLoopbackHost(u.Hostname())
	}
	return false
}

// IsLoopbackHost reports whether host names this machine: localhost or a
// loopback address.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
