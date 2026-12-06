// Package oidctest is a fake OpenID Connect issuer for tests and local runs: discovery, the
// signing keys, the authorize step and the token endpoint, over an httptest.Server. Its paths sit
// under one base URL, which is also the issuer its ID tokens name. New starts one on a loopback
// port of its own; Serve starts one on a real listener, for a program that is not a test.
package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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

// grant is a code the authorize step issued, waiting for the token exchange.
type grant struct {
	nonce, redirectURI, challenge string
}

// Fake is a fake issuer.
type Fake struct {
	srv  *httptest.Server
	base string

	mu              sync.Mutex
	key, forged     *rsa.PrivateKey
	kid             string
	generation      int
	next            map[string]any
	tamper          string
	deny            bool
	down            bool
	discoveryIssuer string
	codes           map[string]grant
	requests        []url.Values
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

// Serve starts a fake issuer on addr (host:port; an empty or unspecified host is reached at
// 127.0.0.1). It serves until Close.
func Serve(addr string) (*Fake, error) {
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
	f.base = "http://" + net.JoinHostPort(host, port)
	return f, nil
}

func build() (*Fake, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	forged, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &Fake{key: key, forged: forged, kid: "fake-key-0", codes: map[string]grant{}}, nil
}

// Close stops the fake.
func (f *Fake) Close() { f.srv.Close() }

// Issuer is the fake's base URL, which its ID tokens name as their issuer.
func (f *Fake) Issuer() string { return f.base }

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
// by another key under the real key's id), "issuer", "audience", "nonce" or "expired". "" issues
// them right again.
func (f *Fake) Tamper(what string) {
	switch what {
	case "", "signature", "issuer", "audience", "nonce", "expired":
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
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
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

// AuthRequests answers the authorize requests Authorize has seen, in order.
func (f *Fake) AuthRequests() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]url.Values, len(f.requests))
	copy(out, f.requests)
	return out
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
	q := u.Query()
	if !strings.HasPrefix(authURL, f.base+"/authorize?") || q.Get("client_id") != ClientID || q.Get("response_type") != "code" || q.Get("redirect_uri") == "" {
		t.Fatalf("oidctest: not this fake's authorize request: %s", authURL)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, q)
	out := url.Values{"state": {q.Get("state")}}
	if f.deny {
		f.deny = false
		out.Set("error", "access_denied")
		return out
	}
	code := random()
	f.codes[code] = grant{nonce: q.Get("nonce"), redirectURI: q.Get("redirect_uri"), challenge: q.Get("code_challenge")}
	out.Set("code", code)
	return out
}

func (f *Fake) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", f.discovery)
	mux.HandleFunc("GET /keys", f.keys)
	mux.HandleFunc("POST /token", f.token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		down := f.down
		f.mu.Unlock()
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
	f.mu.Unlock()
	if issuer == "" {
		issuer = f.base
	}
	answer(w, http.StatusOK, map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                f.base + "/authorize",
		"token_endpoint":                        f.base + "/token",
		"jwks_uri":                              f.base + "/keys",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (f *Fake) keys(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	pub, kid := f.key.PublicKey, f.kid
	f.mu.Unlock()
	answer(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &pub, KeyID: kid, Algorithm: string(jose.RS256), Use: "sig"}}})
}

func oauthError(w http.ResponseWriter, status int, code string) {
	answer(w, status, map[string]any{"error": code})
}

// token exchanges a code once, for the client's id and secret and the redirect address and PKCE
// verifier the code was issued for, and answers an ID token signed with the current key.
func (f *Fake) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if u, p, ok := r.BasicAuth(); ok {
		id, _ = url.QueryUnescape(u)
		secret, _ = url.QueryUnescape(p)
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
	key, forged, kid := f.key, f.forged, f.kid
	f.mu.Unlock()
	if !ok || r.PostForm.Get("redirect_uri") != g.redirectURI {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if g.challenge != "" {
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
			oauthError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
	}

	now := time.Now()
	claims := map[string]any{
		"iss": f.base, "sub": "u-1", "aud": ClientID,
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
	signed, err := sign(key, kid, claims)
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	answer(w, http.StatusOK, map[string]any{"access_token": "at-" + random(), "token_type": "Bearer", "expires_in": 300, "id_token": signed})
}

func sign(key *rsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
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
