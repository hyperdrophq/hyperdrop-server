// Package oidctest is a fake OpenID Connect issuer for tests and local runs: discovery, the
// signing keys, the authorize step and the token endpoint, over an httptest.Server. Its paths sit
// under one URL, its base URL or a path under it (IssuerPath), which is also the issuer its ID
// tokens name, with the trailing slash an issuer path may end in. New starts one on a loopback
// port of its own; Serve starts one on a real listener, for a program that is not a test.
package oidctest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"hyperdrop/server/internal/login/outbound"
)

// The client the fake issues codes and tokens to.
const (
	ClientID     = "hd-client"
	ClientSecret = "hd-secret"
)

// grant is a code the authorize step issued, waiting for the token exchange. claims, when set,
// are the claims its ID token carries in place of NextSignIn's (ChooseAtAuthorize).
type grant struct {
	nonce, redirectURI, challenge string
	claims                        map[string]any
}

// Fake is a fake issuer.
type Fake struct {
	srv  *httptest.Server
	base string
	// control holds the routes Handle adds, served at the base beside the issuer's.
	control *http.ServeMux

	mu              sync.Mutex
	choose          func() map[string]any
	alg             string
	key, forged     crypto.Signer
	advertise       []string
	kid             string
	generation      int
	next            map[string]any
	tamper          string
	deny            bool
	down            bool
	discoveryIssuer string
	authMethods     []string
	secretIn        string
	endpoints       map[string]string
	path            string
	codes           map[string]grant
	requests        []url.Values
	served          int
}

// New starts a fake issuer that closes when the test ends.
func New(t testing.TB) *Fake {
	t.Helper()
	f, err := build()
	if err != nil {
		t.Fatal(err)
	}
	f.srv = httptest.NewServer(f.handler())
	f.base = f.srv.URL
	t.Cleanup(f.Close)
	return f
}

// Serve starts a fake issuer on addr (host:port) and serves until Close. base is the URL the
// fake is reached at, which its discovery document and ID tokens name: "" for http:// and the
// address it listens on (127.0.0.1 for an empty or unspecified host); a base names it where that
// address is not the one its clients reach, as for a fake in a container of its own.
func Serve(addr, base string) (*Fake, error) {
	f, err := build()
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	f.srv = &httptest.Server{Listener: l, Config: &http.Server{Handler: f.handler()}}
	f.srv.Start()
	host, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		f.srv.Close()
		return nil, err
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	f.base = strings.TrimSuffix(base, "/")
	if f.base == "" {
		f.base = "http://" + net.JoinHostPort(host, port)
	}
	return f, nil
}

func build() (*Fake, error) {
	key, err := newKey("RS256")
	if err != nil {
		return nil, err
	}
	forged, err := newKey("RS256")
	if err != nil {
		return nil, err
	}
	return &Fake{alg: "RS256", key: key, forged: forged, kid: "fake-key-0", codes: map[string]grant{},
		control: http.NewServeMux()}, nil
}

// Handle adds a route to the fake's server, a control route for the test or program driving it:
// it answers at the base URL whatever the IssuerPath, ahead of the issuer's own routes, and also
// while the fake is Down.
func (f *Fake) Handle(pattern string, h http.Handler) { f.control.Handle(pattern, h) }

// ChooseAtAuthorize makes each authorize step that issues a code ask choose for the claims of the
// ID token that code exchanges for, merged over sub "u-1", an email and a name as NextSignIn's
// are, in place of NextSignIn's; nil goes back to NextSignIn's. An authorize Deny refused asks
// nothing. choose runs while the fake holds its lock, so it must not call the fake.
func (f *Fake) ChooseAtAuthorize(choose func() map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.choose = choose
}

// newKey makes a signing key for alg: an RSA key for RS256, a P-256 key for ES256.
func newKey(alg string) (crypto.Signer, error) {
	switch alg {
	case "RS256":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "ES256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	return nil, errors.New("oidctest: no signing algorithm " + alg)
}

// SigningAlg makes the fake sign its ID tokens with alg ("RS256", the default, or "ES256") under
// a new key, which its discovery document advertises.
func (f *Fake) SigningAlg(alg string) {
	key, err := newKey(alg)
	if err != nil {
		panic(err)
	}
	forged, err := newKey(alg)
	if err != nil {
		panic(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.alg, f.key, f.forged = alg, key, forged
	f.generation++
	f.kid = fmt.Sprintf("fake-key-%d", f.generation)
}

// AdvertiseAlgs sets the id_token_signing_alg_values_supported the discovery document lists,
// whatever the fake signs with; none restores the signing algorithm alone.
func (f *Fake) AdvertiseAlgs(algs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.advertise = algs
}

// Close stops the fake.
func (f *Fake) Close() { f.srv.Close() }

// Issuer is the URL the fake answers under, which its ID tokens name as their issuer: its base
// URL followed by the IssuerPath.
func (f *Fake) Issuer() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.base + f.path
}

// Base is the fake's base URL, without the IssuerPath.
func (f *Fake) Base() string { return f.base }

// root is the path every endpoint answers under: the IssuerPath without its trailing slash. The
// caller holds f.mu.
func (f *Fake) root() string { return strings.TrimSuffix(f.path, "/") }

// IssuerPath puts the fake's issuer at path under its base URL, as a provider that runs one
// issuer per tenant does (Microsoft's <base>/<tenant id>/v2.0): every endpoint answers under the
// path alone, the discovery document names addresses under it, and the ID tokens name it as their
// issuer. path starts with a slash and may end in one, as an authentik application's issuer
// (<base>/application/o/<slug>/) does: Issuer, the discovery document's issuer and the ID tokens
// then keep that slash, and every endpoint answers under the path without it. "" puts the issuer
// back at the base; "/" and a path ending in two slashes panic.
func (f *Fake) IssuerPath(path string) {
	if path != "" && (!strings.HasPrefix(path, "/") || path == "/" || strings.HasSuffix(path, "//")) {
		panic("oidctest: an issuer path starts with a slash, is more than a slash and ends in at most one: " + path)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.path = path
}

// HTTP answers the client a provider reaches the fake with.
func (f *Fake) HTTP() *http.Client { return outbound.New(outbound.Policy{AllowPrivate: true}) }

// NextSignIn sets the claims of the ID tokens the fake issues from now on, merged over sub "u-1",
// an email and a name. A claim set to nil is left out.
func (f *Fake) NextSignIn(claims map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next = claims
}

// Deny makes the next Authorize answer error=access_denied.
func (f *Fake) Deny() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deny = true
}

// Tamper makes every ID token the fake issues from now on wrong in one way: "signature" (signed
// by another key under the real key's id), "issuer", "audience", "nonce" or "expired"; "alg:HS256" and "alg:none" issue a token whose header names that
// algorithm, signed with a key the issuer's key set does not hold, or not at all. "" issues
// them right again.
func (f *Fake) Tamper(what string) {
	switch what {
	case "", "signature", "issuer", "audience", "nonce", "expired", "alg:HS256", "alg:none":
	default:
		panic("oidctest: no tamper kind " + what)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tamper = what
}

// RotateKeys replaces the signing key with a new one under a new key id; the old key is gone from
// the key set.
func (f *Fake) RotateKeys() {
	f.mu.Lock()
	defer f.mu.Unlock()
	key, err := newKey(f.alg)
	if err != nil {
		panic(err)
	}
	f.key = key
	f.generation++
	f.kid = fmt.Sprintf("fake-key-%d", f.generation)
}

// Down makes every endpoint answer 503 with an HTML page while down is true.
func (f *Fake) Down(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
}

// DiscoveryIssuer sets the issuer the discovery document reports; "" reports the fake's own.
func (f *Fake) DiscoveryIssuer(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.discoveryIssuer = s
}

// EndpointAt makes the discovery document name url as its field
// ("authorization_endpoint", "token_endpoint" or "jwks_uri"); "" names the
// fake's own again.
func (f *Fake) EndpointAt(field, url string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.endpoints == nil {
		f.endpoints = map[string]string{}
	}
	f.endpoints[field] = url
}

// TokenAuthMethods sets the token_endpoint_auth_methods_supported the discovery document lists;
// none lists nothing, and the token endpoint then takes the secret either way. A list without
// client_secret_basic makes the token endpoint refuse a secret in the Authorization header.
func (f *Fake) TokenAuthMethods(methods ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.authMethods = methods
}

// SecretSentIn answers where the last exchange at the token endpoint carried the client secret:
// "header", "form", or "" before any.
func (f *Fake) SecretSentIn() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.secretIn
}

// AuthRequests answers the authorize requests Authorize has seen, in order.
func (f *Fake) AuthRequests() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]url.Values, len(f.requests))
	copy(out, f.requests)
	return out
}

// Served answers how many requests the fake's server has been sent, to any address.
func (f *Fake) Served() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.served
}

// Authorize plays the person at the issuer's page for authURL, the address a provider's Begin
// answered, and returns the query the browser would bring back to the redirect address: a code and
// the state, or error=access_denied and the state after Deny.
func (f *Fake) Authorize(t testing.TB, authURL string) url.Values {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	at := f.base + f.root()
	f.mu.Unlock()
	if !strings.HasPrefix(authURL, at+"/authorize?") {
		t.Fatalf("oidctest: not this fake's authorize address: %s", authURL)
	}
	out, err := f.approve(u.Query())
	if err != nil {
		t.Fatalf("oidctest: %v: %s", err, authURL)
	}
	return out
}

// approve records the authorize request q and answers the query the browser comes back with. A
// request without a PKCE challenge made with S256 is refused, as every OpenID Connect kind sends
// one.
func (f *Fake) approve(q url.Values) (url.Values, error) {
	if q.Get("client_id") != ClientID || q.Get("response_type") != "code" || q.Get("redirect_uri") == "" {
		return nil, errors.New("not an authorize request of this fake's client")
	}
	if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		return nil, errors.New("no PKCE challenge made with S256")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, q)
	out := url.Values{"state": {q.Get("state")}}
	if f.deny {
		f.deny = false
		out.Set("error", "access_denied")
		return out, nil
	}
	code := random()
	g := grant{nonce: q.Get("nonce"), redirectURI: q.Get("redirect_uri"), challenge: q.Get("code_challenge")}
	if f.choose != nil {
		g.claims = f.choose()
	}
	f.codes[code] = g
	out.Set("code", code)
	return out, nil
}

// authorize is the issuer's page for a browser: it approves at once and redirects to the
// request's redirect_uri with what approve answers.
func (f *Fake) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	back, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || !back.IsAbs() {
		http.Error(w, "bad authorize request", http.StatusBadRequest)
		return
	}
	out, err := f.approve(q)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	values := back.Query()
	for k, v := range out {
		values[k] = v
	}
	back.RawQuery = values.Encode()
	http.Redirect(w, r, back.String(), http.StatusFound)
}

func (f *Fake) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", f.discovery)
	mux.HandleFunc("GET /authorize", f.authorize)
	mux.HandleFunc("GET /keys", f.keys)
	mux.HandleFunc("POST /token", f.token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.served++
		down, path := f.down, f.root()
		f.mu.Unlock()
		if _, pattern := f.control.Handler(r); pattern != "" {
			f.control.ServeHTTP(w, r)
			return
		}
		if path != "" {
			rest, ok := strings.CutPrefix(r.URL.Path, path)
			if !ok || !strings.HasPrefix(rest, "/") {
				http.NotFound(w, r)
				return
			}
			r = r.Clone(r.Context())
			r.URL.Path, r.URL.RawPath = rest, ""
		}
		if down {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte("<html><body>the issuer is down</body></html>"))
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func random() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (f *Fake) discovery(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	issuer := f.discoveryIssuer
	at := f.base + f.root()
	own := f.base + f.path
	algs := f.advertise
	if len(algs) == 0 {
		algs = []string{f.alg}
	}
	methods := f.authMethods
	doc := map[string]any{
		"authorization_endpoint": at + "/authorize",
		"token_endpoint":         at + "/token",
		"jwks_uri":               at + "/keys",
	}
	for field, url := range f.endpoints {
		if url != "" {
			doc[field] = url
		}
	}
	f.mu.Unlock()
	if issuer == "" {
		issuer = own
	}
	doc["issuer"] = issuer
	doc["response_types_supported"] = []string{"code"}
	doc["subject_types_supported"] = []string{"public"}
	doc["id_token_signing_alg_values_supported"] = algs
	if len(methods) > 0 {
		doc["token_endpoint_auth_methods_supported"] = methods
	}
	answer(w, http.StatusOK, doc)
}

func (f *Fake) keys(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	pub, kid, alg := f.key.Public(), f.kid, f.alg
	f.mu.Unlock()
	answer(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: pub, KeyID: kid, Algorithm: alg, Use: "sig"}}})
}

func oauthError(w http.ResponseWriter, status int, code string) {
	answer(w, status, map[string]any{"error": code})
}

// token exchanges a code once, for the client's id and secret and the redirect address and PKCE
// verifier the code was issued for (every code was issued for a challenge), and answers an ID
// token signed with the current key.
func (f *Fake) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	in := "form"
	u, p, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(u)
		secret, _ = url.QueryUnescape(p)
		in = "header"
	}
	f.mu.Lock()
	f.secretIn = in
	headerRefused := len(f.authMethods) > 0 && !slices.Contains(f.authMethods, "client_secret_basic")
	f.mu.Unlock()
	if basic && headerRefused {
		oauthError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	if id != ClientID || subtle.ConstantTimeCompare([]byte(secret), []byte(ClientSecret)) != 1 {
		oauthError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	if r.PostForm.Get("grant_type") != "authorization_code" {
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	code := r.PostForm.Get("code")
	f.mu.Lock()
	g, ok := f.codes[code]
	delete(f.codes, code)
	next, tamper := f.next, f.tamper
	if g.claims != nil {
		next = g.claims
	}
	key, forged, kid, alg := f.key, f.forged, f.kid, f.alg
	issuer := f.base + f.path
	f.mu.Unlock()
	if !ok || r.PostForm.Get("redirect_uri") != g.redirectURI {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}

	now := time.Now()
	claims := map[string]any{
		"iss": issuer, "sub": "u-1", "aud": ClientID,
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
		"nonce": g.nonce, "email": "u-1@example.com", "name": "User One",
	}
	for k, v := range next {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	switch tamper {
	case "signature":
		key = forged
	case "issuer":
		claims["iss"] = "https://issuer.invalid"
	case "audience":
		claims["aud"] = "another-client"
	case "nonce":
		claims["nonce"] = "another-nonce"
	case "expired":
		claims["exp"] = now.Add(-time.Minute).Unix()
	}
	var signed string
	var err error
	switch tamper {
	case "alg:HS256", "alg:none":
		signed, err = unsound(strings.TrimPrefix(tamper, "alg:"), kid, claims)
	default:
		signed, err = sign(alg, key, kid, claims)
	}
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	answer(w, http.StatusOK, map[string]any{"access_token": "at-" + random(), "token_type": "Bearer", "expires_in": 300, "id_token": signed})
}

// unsound builds a compact token whose header names alg, HS256 (an HMAC under a key of the
// attacker's) or none (no signature at all).
func unsound(alg, kid string, claims map[string]any) (string, error) {
	header, err := json.Marshal(map[string]any{"alg": alg, "typ": "JWT", "kid": kid})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(header) + "." + enc.EncodeToString(payload)
	if alg == "none" {
		return signing + ".", nil
	}
	mac := hmac.New(sha256.New, []byte("attacker-key"))
	mac.Write([]byte(signing))
	return signing + "." + enc.EncodeToString(mac.Sum(nil)), nil
}

func sign(alg string, key crypto.Signer, kid string, claims map[string]any) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(alg), Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), kid))
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return jws.CompactSerialize()
}
