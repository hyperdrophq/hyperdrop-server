package apibase

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// One HTTP client per server origin for the whole process. Every Client
// built for the same origin without an injected resolver or a supplied HTTP
// client uses it, so a phone, which runs every command in one process,
// carries the next command on the warm connection (HTTP/2) the last one
// opened instead of paying DNS, TCP and TLS again, and a connection that did
// close resumes its TLS session. Only the connection is shared: each Client
// still probes /api/health itself (health is cached per Client, never per
// origin) before its first request carrying the token. The key is the
// origin itself, so a different host, port or scheme never reuses another
// server's connection or TLS sessions, and the LAN shortcut (a supplied
// client dialling a LAN address while verifying the public name) never
// reaches this pool.
var (
	sharedMu      sync.Mutex
	sharedClients = map[string]*sharedHTTP{}
)

type sharedHTTP struct {
	client *http.Client
	dialer *DNSFallbackDialer
}

// sessionCacheSize bounds the resumable TLS sessions one transport keeps.
// A transport serves one origin, so it is small by design.
const sessionCacheSize = 32

// The HTTP/2 health check. A shared connection lives as long as the process,
// and one black-holed while in use (a Wi-Fi to cellular handoff, NAT expiry)
// would otherwise keep taking every new stream, each waiting out its own
// timeout: after h2PingAfter with no frame received the transport pings, and
// closes the connection when no answer comes within h2PingTimeout.
const (
	h2PingAfter   = 15 * time.Second
	h2PingTimeout = 5 * time.Second
)

// The receive windows for downloads on a shared connection, the same as
// the server's for uploads: Go's 1 MiB default caps a response at 1 MiB per
// round trip.
const (
	h2RecvConnWindow   = 16 << 20
	h2RecvStreamWindow = 8 << 20
)

// sharedHTTPFor is the process's client for u's origin, made on first use.
func sharedHTTPFor(u *url.URL) *sharedHTTP {
	key := OriginKey(u)
	sharedMu.Lock()
	defer sharedMu.Unlock()
	if s, ok := sharedClients[key]; ok {
		return s
	}
	s := &sharedHTTP{}
	s.client, s.dialer = newDefaultHTTP(PublicLookup)
	sharedClients[key] = s
	return s
}

// newDefaultHTTP is the client a Client uses when nobody supplied one: the
// DNS-stale fallback in its dial step (dnsfallback.go), a TLS session cache
// of its own, the HTTP/2 health check and wide receive windows. DefaultTransport's
// ForceAttemptHTTP2 survives the clone, so setting a TLS config keeps HTTP/2.
func newDefaultHTTP(lookup func(ctx context.Context, host string) ([]string, error)) (*http.Client, *DNSFallbackDialer) {
	var nd net.Dialer
	d := &DNSFallbackDialer{Dial: nd.DialContext, LookupPublic: lookup}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = d.DialContext
	tr.TLSClientConfig = &tls.Config{ClientSessionCache: tls.NewLRUClientSessionCache(sessionCacheSize)}
	tr.HTTP2 = &http.HTTP2Config{SendPingTimeout: h2PingAfter, PingTimeout: h2PingTimeout,
		MaxReceiveBufferPerConnection: h2RecvConnWindow, MaxReceiveBufferPerStream: h2RecvStreamWindow}
	return &http.Client{Transport: tr}, d
}

// OriginKey is scheme://host:port, lower-cased, with the scheme's default
// port spelled out, so one origin written two ways is one key.
func OriginKey(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		port = "80"
		if scheme == "https" {
			port = "443"
		}
	}
	return scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}
