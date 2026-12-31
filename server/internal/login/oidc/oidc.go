// Package oidc is the company login over OpenID Connect: one implementation of login.Provider for
// the kinds of login that speak it ("google", "microsoft", "okta", "oidc", "keycloak" and
// "authentik"), which differ only in how an ID token names a person and admits them (admit).
package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"hyperdrop/server/internal/login"
)

// Config is one OpenID Connect login.
type Config struct {
	// Kind is "google", "microsoft", "okta", "oidc", "keycloak" or "authentik".
	Kind                           string
	Issuer, ClientID, ClientSecret string
	// Tenants is what a sign-in without tenants of its own is held to: google, the domains;
	// microsoft, the tenant id. Okta, oidc, keycloak and authentik admit by their issuer.
	Tenants []string
	// RequiredClaim and RequiredValue, for kinds "oidc", "keycloak" and "authentik", name one
	// top-level claim value a token must carry. "" is none for oidc and authentik; a keycloak
	// login with none admits nobody.
	RequiredClaim, RequiredValue string
	// HTTP is the client every request to the provider goes through.
	HTTP *http.Client
	// Now is the clock a token's expiry is read against; nil is time.Now.
	Now func() time.Time
}

// Provider is a login.Provider for one OpenID Connect issuer.
type Provider struct {
	cfg      Config
	endpoint oauth2.Endpoint
	keys     *gooidc.RemoteKeySet
	algs     []string
}

var _ login.Provider = (*Provider)(nil)

// New reads the issuer's discovery document through c.HTTP. The provider cannot be built when the
// issuer cannot be reached (login.ErrUnreachable) or reports an issuer other than c.Issuer.
func New(ctx context.Context, c Config) (*Provider, error) {
	if c.HTTP == nil {
		return nil, errors.New("oidc: no HTTP client")
	}
	// The library keeps this context for the key fetches of the provider's whole life, so it is
	// not the caller's.
	lib := gooidc.ClientContext(context.Background(), c.HTTP)
	type result struct {
		p   *gooidc.Provider
		err error
	}
	done := make(chan result, 1)
	go func() {
		p, err := gooidc.NewProvider(lib, c.Issuer)
		done <- result{p, err}
	}()
	var r result
	select {
	case r = <-done:
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %v", login.ErrUnreachable, ctx.Err())
	}
	if r.err != nil {
		var mismatch *gooidc.IssuerMismatchError
		if errors.As(r.err, &mismatch) || strings.HasPrefix(r.err.Error(), "oidc: failed to decode provider discovery") {
			return nil, r.err
		}
		return nil, fmt.Errorf("%w: %v", login.ErrUnreachable, r.err)
	}
	var doc struct {
		JWKSURI     string   `json:"jwks_uri"`
		Algs        []string `json:"id_token_signing_alg_values_supported"`
		AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := r.p.Claims(&doc); err != nil {
		return nil, fmt.Errorf("oidc: the discovery document is unreadable: %v", err)
	}
	ep := r.p.Endpoint()
	if ep.AuthURL == "" || ep.TokenURL == "" || doc.JWKSURI == "" {
		return nil, ErrIncomplete
	}
	if err := endpointsAllowed(c.HTTP, ep.AuthURL, ep.TokenURL, doc.JWKSURI); err != nil {
		return nil, err
	}
	ep.AuthStyle = authStyle(doc.AuthMethods)
	return &Provider{cfg: c, endpoint: ep, keys: gooidc.NewRemoteKeySet(lib, doc.JWKSURI), algs: signingAlgs(doc.Algs)}, nil
}

// authStyle is how the token endpoint is sent the client secret: in the form when the discovery
// document lists client_secret_post and not client_secret_basic, else in the Authorization header,
// the method OpenID Connect defaults to.
func authStyle(methods []string) oauth2.AuthStyle {
	if slices.Contains(methods, "client_secret_post") && !slices.Contains(methods, "client_secret_basic") {
		return oauth2.AuthStyleInParams
	}
	return oauth2.AuthStyleInHeader
}

func (p *Provider) oauth(redirectURL string) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     p.cfg.ClientID,
		ClientSecret: p.cfg.ClientSecret,
		Endpoint:     p.endpoint,
		RedirectURL:  redirectURL,
		Scopes:       []string{gooidc.ScopeOpenID, "email", "profile"},
	}
}

// tenants is the tenants a sign-in is held to: the start's, else the configuration's.
func (p *Provider) tenants(s login.Start) []string {
	if len(s.Tenants) > 0 {
		return s.Tenants
	}
	return p.cfg.Tenants
}

// Begin answers the issuer's authorize address for s: the code flow with s's state and nonce and a
// PKCE S256 challenge of s's verifier. Google also gets hd, the domain when there is one and "*"
// for several.
func (p *Provider) Begin(s login.Start) string {
	opts := []oauth2.AuthCodeOption{gooidc.Nonce(s.Nonce), oauth2.S256ChallengeOption(s.PKCEVerifier)}
	if p.cfg.Kind == "google" {
		hd := "*"
		if t := p.tenants(s); len(t) == 1 {
			hd = t[0]
		}
		opts = append(opts, oauth2.SetAuthURLParam("hd", hd))
	}
	return p.oauth(s.RedirectURL).AuthCodeURL(s.State, opts...)
}

// Finish exchanges the code the issuer sent back for an ID token and answers the person it proves.
// The callback's state must be s's, the code must exchange with s's PKCE verifier, and the token
// must verify against the issuer's keys, issuer and client id and carry s's nonce, else
// ResultBadProof (as does the token endpoint answering 400 or 401). The state is compared before
// anything else the callback carries. A cancel at the issuer is ResultDenied; any other failure
// to reach or read the issuer is ResultUnknown. What the verified claims admit is admit's.
func (p *Provider) Finish(ctx context.Context, s login.Start, callback url.Values) (login.Identity, login.Result) {
	if s.State == "" || s.Nonce == "" || s.PKCEVerifier == "" || !same(callback.Get("state"), s.State) {
		return login.Identity{}, login.ResultBadProof
	}
	if e := callback.Get("error"); e != "" {
		if e == "access_denied" {
			return login.Identity{}, login.ResultDenied
		}
		return login.Identity{}, login.ResultUnknown
	}
	if callback.Get("code") == "" {
		return login.Identity{}, login.ResultBadProof
	}

	xctx := context.WithValue(ctx, oauth2.HTTPClient, p.cfg.HTTP)
	tok, err := p.oauth(s.RedirectURL).Exchange(xctx, callback.Get("code"), oauth2.VerifierOption(s.PKCEVerifier))
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && re.Response != nil && (re.Response.StatusCode == http.StatusBadRequest || re.Response.StatusCode == http.StatusUnauthorized) {
			return login.Identity{}, login.ResultBadProof
		}
		return login.Identity{}, login.ResultUnknown
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return login.Identity{}, login.ResultUnknown
	}

	keys := &watchedKeys{remote: p.keys}
	idt, err := gooidc.NewVerifier(p.cfg.Issuer, keys, &gooidc.Config{ClientID: p.cfg.ClientID, Now: p.cfg.Now, SupportedSigningAlgs: p.algs}).Verify(xctx, raw)
	if err != nil {
		if keys.unreachable {
			return login.Identity{}, login.ResultUnknown
		}
		return login.Identity{}, login.ResultBadProof
	}
	if !same(idt.Nonce, s.Nonce) {
		return login.Identity{}, login.ResultBadProof
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return login.Identity{}, login.ResultBadProof
	}
	c := p.cfg
	c.Tenants = p.tenants(s)
	return admit(p.cfg.Kind, c, claims)
}

// watchedKeys is the provider's key set, noting whether a verification failed because the keys
// could not be fetched rather than because the signature is wrong.
type watchedKeys struct {
	remote      *gooidc.RemoteKeySet
	unreachable bool
}

func (k *watchedKeys) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	payload, err := k.remote.VerifySignature(ctx, jwt)
	if err != nil && fetchFailed(err) {
		k.unreachable = true
	}
	return payload, err
}

// fetchFailed reports whether a key set error is a failure to fetch the keys rather than a
// signature no key verifies; the key set prefixes every fetch failure with "fetching keys".
func fetchFailed(err error) bool {
	var ue *url.Error
	return strings.HasPrefix(err.Error(), "fetching keys") || errors.As(err, &ue) || errors.Is(err, context.DeadlineExceeded)
}

// asymmetric is the signature algorithms an ID token may use: the asymmetric ones go-oidc
// verifies. "none" and the HMAC algorithms are never among them.
var asymmetric = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"ES256": true, "ES384": true, "ES512": true,
	"EdDSA": true,
}

// signingAlgs keeps the asymmetric algorithms the discovery document advertises; none left is
// RS256, the algorithm OpenID Connect defaults to.
func signingAlgs(advertised []string) []string {
	var out []string
	for _, a := range advertised {
		if asymmetric[a] && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return []string{"RS256"}
	}
	return out
}
