// Package apibase is the connection to a hyperdrop-server and the calls the
// setup tools make over it: health, the version check, sign-in, the admin's
// server settings and the free name. core/api, the full client, is built on
// it.
package apibase

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"hyperdrop/core/accountrule"
)

// Client is the connection to one hyperdrop-server: where it is, the token
// that signs requests, and the transport every call runs on.
type Client struct {
	BaseURL *url.URL
	Token   string
	HTTP    *http.Client
	// CallTimeout bounds each call Do makes, so a black-holed connection
	// fails in seconds, not minutes (0 = the 20 s default). A call meant to
	// last longer passes its own deadline to DoTimeout.
	CallTimeout time.Duration
	// DNSPublicLookup overrides the public resolver the DNS-stale fallback
	// asks when the SYSTEM resolver says the server's hostname does not
	// exist (see dnsfallback.go). Nil means the built-in public resolvers;
	// tests inject it. Ignored when HTTP is set.
	DNSPublicLookup func(ctx context.Context, host string) ([]string, error)

	healthOnce sync.Once
	healthVal  HealthInfo
	healthErr  error

	dnsOnce   sync.Once
	dnsHTTP   *http.Client
	dnsDialer *DNSFallbackDialer
}

// HealthInfo is the parsed /api/health response: the server's version and its
// stable, non-secret server identity.
type HealthInfo struct {
	Version  string
	ServerID string
	// Arch is the server's GOARCH, so a client updating it over the API sends
	// the matching build. It replaces the `uname -m` probe the SSH path runs.
	Arch string
	// UpdateOverAPI is false for a server running without the root-owned
	// installer unit the provisioner writes (started by hand or in a
	// container): `server update` refuses it.
	UpdateOverAPI bool
	// Domain is the name this server serves, empty when it has none. Links are
	// composed CLIENT-side from the registry entry, so an entry holding a bare
	// IP hands out IP links until it learns this.
	Domain string
	// Channel names the install manager that owns the server binary
	// ("synology" = Package Center); empty on a normal VPS install. Updates
	// are routed at the manager instead of the API when it is set.
	Channel string
	// Platform is the install package family (dsm7 or dsm6). With
	// Arch it identifies the exact package a managed server needs.
	Platform string
	// Sources reports whether the server exposes linked roots (GET
	// /api/sources), so a client can hide the linked-share flow against a
	// server with no linked roots rather than let it fail per call.
	Sources bool
	// Web reports whether the server serves the web client at /app/ (the
	// administrator's switch is on and a bundle is installed).
	Web bool
	// AIApps reports whether an AI app may connect to the server's MCP
	// endpoint: false on a server that has none and while an administrator
	// has it off.
	AIApps bool
	// LoginProviders are the company logins an app can sign in with now
	// (contract 1.9); nil when the server lists none.
	LoginProviders []LoginProvider
}

// LoginProvider is a company login a server offers for signing in: its id,
// its kind ("slack", or a kind this client has never heard of, which it
// keeps as it is), the kind's own name for a button ("Slack"; "" for a kind
// the server has no name for) and the label its administrator gave it.
type LoginProvider struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Label string `json:"label"`
}

// DisplayName is how the login is named to a person: its label, else its
// name, else its kind, each as one clean line (accountrule.OneLine), so nothing a
// server sends steers a terminal or a window.
func (p LoginProvider) DisplayName() string {
	for _, word := range []string{p.Label, p.Name, p.Kind} {
		if clean := accountrule.OneLine(word); clean != "" {
			return clean
		}
	}
	return ""
}

// LoginProviderList names each login as "<id> (<display name>)", comma
// separated.
func LoginProviderList(listed []LoginProvider) string {
	names := make([]string, len(listed))
	for i, p := range listed {
		names[i] = fmt.Sprintf("%s (%s)", accountrule.OneLine(p.ID), p.DisplayName())
	}
	return strings.Join(names, ", ")
}

// CachedHealth returns the server's /api/health payload, probed once per Client (the
// error is cached too — a dead server fails fast everywhere).
func (c *Client) CachedHealth(ctx context.Context) (HealthInfo, error) {
	c.healthOnce.Do(func() {
		c.healthVal, c.healthErr = c.Health(ctx)
	})
	return c.healthVal, c.healthErr
}

// ProbedHealth returns the /api/health answer this Client probed once and
// caches (see health), the same one every version and identity verdict it
// gives is read from. A caller that reports those verdicts beside the rest of
// the health payload reads it here rather than through Health, which asks
// the server again and could answer as a different box.
func (c *Client) ProbedHealth(ctx context.Context) (HealthInfo, error) {
	return c.CachedHealth(ctx)
}

// ServerVersion returns the server's /api/health version.
func (c *Client) ServerVersion(ctx context.Context) (string, error) {
	h, err := c.CachedHealth(ctx)
	return h.Version, err
}

// ServerID returns the server's /api/health serverID, "" when it reports
// none. Cached with the rest of health, and never authenticated: it is what
// an identity check reads BEFORE the first request that carries the token.
func (c *Client) ServerID(ctx context.Context) (string, error) {
	h, err := c.CachedHealth(ctx)
	return h.ServerID, err
}

// New is a client for the server at baseURL: a URL that parses, and https
// unless the host is this machine.
func New(baseURL, token string) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%w %q", ErrInvalidBaseURL, baseURL)
	}
	if !overTLS(u) {
		return nil, fmt.Errorf("%w: %s", ErrNeedsHTTPS, baseURL)
	}
	return &Client{BaseURL: u, Token: token}, nil
}

// HTTPClient returns the client every request uses. The default one carries the
// DNS-stale fallback in its dial step (dnsfallback.go), so uploads, polls
// and every other call keep working while the system resolver holds a stale
// negative answer for the server's hostname. A caller-supplied HTTP (the LAN
// shortcut, tests) keeps its transport and settings. Redirects must stay on
// the request's original origin, including unauthenticated health and login.
// Clients for one origin without an injected resolver share one transport
// for the life of the process (sharedhttp.go).
func (c *Client) HTTPClient() *http.Client {
	if c.HTTP != nil {
		return guardRedirects(c.HTTP)
	}
	c.dnsOnce.Do(func() {
		if c.DNSPublicLookup == nil {
			s := sharedHTTPFor(c.BaseURL)
			c.dnsHTTP, c.dnsDialer = s.client, s.dialer
			return
		}
		c.dnsHTTP, c.dnsDialer = newDefaultHTTP(c.DNSPublicLookup)
	})
	return guardRedirects(c.dnsHTTP)
}

// Clone the client rather than changing a caller-owned redirect policy. The
// transport remains shared, including its connection pool and LAN dialer.
func guardRedirects(client *http.Client) *http.Client {
	guarded := *client
	guarded.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) == 0 || !sameOrigin(via[0].URL, req.URL) {
			return ErrRedirectRefused
		}
		if client.CheckRedirect != nil {
			if err := client.CheckRedirect(req, via); err != nil {
				return err
			}
			// A caller policy may edit the proposed request.
			if !sameOrigin(via[0].URL, req.URL) {
				return ErrRedirectRefused
			}
			return nil
		}
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		return nil
	}
	return &guarded
}

func sameOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if strings.EqualFold(u.Scheme, "https") {
			return "443"
		}
		if strings.EqualFold(u.Scheme, "http") {
			return "80"
		}
		return ""
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

// DNSStaleHost reports the hostname the DNS-stale fallback healed during
// this process's requests to this origin, "" when the system resolver worked (or a custom
// HTTP client is in use). A caller shows it so the user learns why the name
// briefly needed a public resolver.
func (c *Client) DNSStaleHost() string {
	if c.dnsDialer == nil {
		return ""
	}
	return c.dnsDialer.staleHost()
}

// URLFor is the address of an already escaped path on the server.
func (c *Client) URLFor(escapedPath string) string {
	return strings.TrimRight(c.BaseURL.String(), "/") + "/" + escapedPath
}

// fileOriginLabel is the subdomain the server serves uploaded bytes from.
// It must match the label the server composes that origin with
// (server/internal/api, fileLabel).
const fileOriginLabel = "files."

// MaxResponseBytes caps API response bodies (a large registry's ListShares
// fits comfortably; anything bigger is not a hyperdrop response).
const MaxResponseBytes = 16 << 20

// ErrResponseTooLarge is an answer past MaxResponseBytes: a caller that
// asked for several things at once can ask for fewer.
var ErrResponseTooLarge = errors.New("too large an answer")

// ReadAll reads an answer whole, refusing one past MaxResponseBytes.
func ReadAll(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxResponseBytes {
		return nil, fmt.Errorf("server response exceeds the %d MB cap (%w)", MaxResponseBytes>>20, ErrResponseTooLarge)
	}
	return data, nil
}

// Unmarshal decodes an answer and runs its CheckWire when it has one, so no
// caller reads a name the server's own rules refuse. An answer that is not
// JSON did not come from a HyperDrop server (NotHyperDrop).
func Unmarshal(data []byte, out any) error {
	if err := json.Unmarshal(data, out); err != nil {
		return notHyperDrop{fmt.Errorf("malformed server response: %w", err)}
	}
	if v, ok := out.(WireChecked); ok {
		return v.CheckWire()
	}
	return nil
}

// notHyperDrop marks an answer that arrived but is not a HyperDrop server's:
// a body that is not the JSON asked for, a health that is not ok, a version
// that is not one. Its text is the wrapped error's.
type notHyperDrop struct{ err error }

func (e notHyperDrop) Error() string { return e.err.Error() }

func (e notHyperDrop) Unwrap() error { return e.err }

// NotHyperDrop reports whether err is an answer that arrived but is not a
// HyperDrop server's.
func NotHyperDrop(err error) bool {
	var n notHyperDrop
	return errors.As(err, &n)
}

// answerCut marks a failure to read an answer's body to its end: the status
// arrived and the connection or its stream was lost under the rest. Its text
// is the wrapped error's.
type answerCut struct{ err error }

func (e answerCut) Error() string { return e.err.Error() }

func (e answerCut) Unwrap() error { return e.err }

// AnswerCut reports whether err is an answer whose body was lost on the way.
// net/http has no one type for it: over HTTP/2 a reset stream and a lost
// connection answer errors of unexported types, which only the place that
// read the body can tell apart.
func AnswerCut(err error) bool {
	var c answerCut
	return errors.As(err, &c)
}

// answerBody is an answer's body as it comes off the connection, marking a
// failed read as answerCut. A context's own error stays as it is: the caller
// or the call's deadline gave the read up.
type answerBody struct{ io.ReadCloser }

func (b answerBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == nil || err == io.EOF || err == context.Canceled || err == context.DeadlineExceeded {
		return n, err
	}
	return n, answerCut{err}
}

// defaultCallTimeout bounds one control-plane JSON call (see CallTimeout).
const defaultCallTimeout = 20 * time.Second

// CallTimeoutOrDefault is CallTimeout, or the 20 s default when it is unset.
func (c *Client) CallTimeoutOrDefault() time.Duration {
	if c.CallTimeout > 0 {
		return c.CallTimeout
	}
	return defaultCallTimeout
}

// Do runs one small JSON API call under a per-call deadline layered over the
// caller's ctx — Ctrl-C still wins, but a dead network can't hang a control
// call for minutes.
func (c *Client) Do(ctx context.Context, method, escapedPath string, authorized bool, jsonBody, out any) error {
	return c.DoTimeout(ctx, c.CallTimeoutOrDefault(), method, escapedPath, authorized, jsonBody, out)
}

// DoTimeout is Do with an explicit deadline, for a call meant to block for a
// long time (a long poll). Everything else (the bearer header, the body cap,
// status decoding) stays in one place.
func (c *Client) DoTimeout(ctx context.Context, timeout time.Duration, method, escapedPath string,
	authorized bool, jsonBody, out any) error {
	return c.DoTapped(ctx, timeout, method, escapedPath, authorized, jsonBody, out, nil)
}

// DoTapped is DoTimeout with tap, when not nil, wrapped around the decoded
// response body, so a caller can watch an answer arrive before it is
// decoded. The cap and the status check are DoTimeout's.
func (c *Client) DoTapped(ctx context.Context, timeout time.Duration, method, escapedPath string,
	authorized bool, jsonBody, out any, tap func(io.Reader) io.Reader) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var body io.Reader
	if jsonBody != nil {
		data, err := json.Marshal(jsonBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.URLFor(escapedPath), body)
	if err != nil {
		return err
	}
	if authorized {
		c.Authorize(req)
	} else if ctx.Value(identifiedKey{}) != nil {
		identify(req)
	}
	if jsonBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept-Encoding", AcceptedCodings)
	resp, err := c.HTTPClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	resp.Body = answerBody{resp.Body}
	body, done, err := decodedBody(resp)
	if err != nil {
		return err
	}
	if tap != nil {
		body = tap(body)
	}
	data, err := ReadAll(body)
	done()
	if err != nil {
		return err
	}
	if err := CheckStatus(resp.StatusCode, data); err != nil {
		return err
	}
	if out != nil {
		return Unmarshal(data, out)
	}
	return nil
}

// CheckStatus turns an answer outside 2xx into its error: the server's code
// and words as an HTTPError, a bodyless 401 as ErrUnauthorized and an
// uncoded 413 as ErrQuotaExceeded.
func CheckStatus(status int, body []byte) error {
	if status >= 200 && status < 300 {
		return nil
	}
	var e struct {
		Error      string `json:"error"`
		Code       string `json:"code"`
		Reason     string `json:"reason"`
		RetryAfter int64  `json:"retryAfter"`
	}
	_ = json.Unmarshal(body, &e)
	switch {
	case status == 401 && (e.Code != "" || e.Error != ""):
		// A 401 that carries the server's words keeps them and its code (a
		// refused step-up password is one, sent uncoded) and unwraps to
		// ErrUnauthorized. Only a bodyless 401 (a proxy, a captive portal)
		// becomes the bare sentinel below.
		return companyLoginErr(&HTTPError{Status: status, Message: e.Error, Code: e.Code, RetryAfter: e.RetryAfter,
			Body: body, Genuine: e.Error != "", sentinel: ErrUnauthorized}, e.Reason)
	case status == 401:
		return ErrUnauthorized
	case status == 413 && e.Code == "":
		return ErrQuotaExceeded
	}
	return companyLoginErr(&HTTPError{Status: status, Message: e.Error, Code: e.Code, RetryAfter: e.RetryAfter, Body: body, Genuine: e.Error != ""}, e.Reason)
}

// healthAnswer is the answer of the health route.
type healthAnswer struct {
	Status         string          `json:"status"`
	Version        string          `json:"version"`
	ServerID       string          `json:"serverID"`
	Arch           string          `json:"arch"`
	UpdateOverAPI  bool            `json:"updateOverAPI"`
	Domain         string          `json:"domain"`
	Channel        string          `json:"channel"`
	Platform       string          `json:"platform"`
	Sources        bool            `json:"sources"`
	Web            bool            `json:"web"`
	AIApps         bool            `json:"aiApps"`
	LoginProviders []LoginProvider `json:"loginProviders"`
}

// Health asks /api/health, unauthenticated: the server's version, identity
// and what it offers. It asks every time; CachedHealth asks once per Client.
// The version is one clean line (accountrule.OneLine), since a terminal
// prints it and the registry stores it.
func (c *Client) Health(ctx context.Context) (HealthInfo, error) {
	var out healthAnswer
	if err := c.Do(ctx, "GET", "api/health", false, nil, &out); err != nil {
		return HealthInfo{}, err
	}
	if out.Status != "ok" {
		return HealthInfo{}, notHyperDrop{fmt.Errorf("unexpected health status %q", out.Status)}
	}
	return HealthInfo{Version: accountrule.OneLine(out.Version), ServerID: out.ServerID,
		Arch: out.Arch, UpdateOverAPI: out.UpdateOverAPI, Domain: out.Domain,
		Channel: out.Channel, Platform: out.Platform, Sources: out.Sources, Web: out.Web, AIApps: out.AIApps,
		LoginProviders: out.LoginProviders}, nil
}
