package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/outbound"
)

// ErrEndpointRefused is a discovery document naming an endpoint at an address the login client's
// scheme rule refuses (outbound.SchemeAllowed): a bad document, never an issuer that cannot be
// reached.
var ErrEndpointRefused = errors.New("oidc: the discovery document names an endpoint at an address the login client refuses")

// ErrIncomplete is a discovery document that leaves out the authorization endpoint, the token
// endpoint or the signing keys address: a bad document, never an issuer that cannot be reached.
var ErrIncomplete = errors.New("oidc: the discovery document lacks an endpoint or the signing keys address")

// ErrSymmetricOnly: the discovery document's id_token_signing_alg_values_supported is a non-empty
// list naming no asymmetric algorithm; Discover answers it with the reported issuer.
var ErrSymmetricOnly = errors.New("oidc: the issuer signs ID tokens only with the client secret")

// endpointsAllowed is the scheme rule every endpoint a discovery document names is held to: the
// browser is sent to the authorization endpoint and the server fetches the token endpoint and the
// signing keys, each through hc's rule. An address hc refuses is ErrEndpointRefused.
func endpointsAllowed(hc *http.Client, at ...string) error {
	for _, a := range at {
		if !outbound.SchemeAllowed(hc, a) {
			return ErrEndpointRefused
		}
	}
	return nil
}

// Discover reads the issuer's discovery document through hc and answers the issuer it reports,
// which a caller compares with the address it asked. A network failure or an answer other than
// 200 wraps login.ErrUnreachable; a body that is not a JSON object with a string issuer is another
// error, a document naming an endpoint hc's scheme rule refuses is ErrEndpointRefused, and one
// that leaves out the authorization endpoint, the token endpoint or the signing keys address is
// ErrIncomplete, and one whose signing algorithms are all symmetric is ErrSymmetricOnly with the
// issuer it reports, so the details are refused where the document is first read.
func Discover(ctx context.Context, hc *http.Client, issuer string) (reported string, err error) {
	if hc == nil {
		return "", errors.New("oidc: no HTTP client")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %v", login.ErrUnreachable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: the discovery document answered %s", login.ErrUnreachable, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, outbound.MaxBody))
	if err != nil {
		return "", fmt.Errorf("%w: %v", login.ErrUnreachable, err)
	}
	doc, err := parseDiscovery(body)
	if err != nil {
		return "", err
	}
	var named []string
	for _, at := range []string{doc.Auth, doc.Token, doc.Keys} {
		if at != "" {
			named = append(named, at)
		}
	}
	if err := endpointsAllowed(hc, named...); err != nil {
		return "", err
	}
	if len(named) < 3 {
		return "", ErrIncomplete
	}
	if symmetricOnly(doc.Algs) {
		return doc.Issuer, ErrSymmetricOnly
	}
	return doc.Issuer, nil
}

// symmetricOnly reports whether advertised lists signing algorithms and none of them is
// asymmetric. A document listing none is not: a sign-in then expects RS256 (signingAlgs).
func symmetricOnly(advertised []string) bool {
	for _, a := range advertised {
		if asymmetric[a] {
			return false
		}
	}
	return len(advertised) > 0
}

// discovered is what a discovery document names: the issuer, the endpoints and the ID token
// signing algorithms.
type discovered struct {
	Issuer, Auth, Token, Keys string
	Algs                      []string
}

// parseDiscovery answers what a discovery document body names.
func parseDiscovery(body []byte) (discovered, error) {
	var doc struct {
		Issuer *string         `json:"issuer"`
		Auth   string          `json:"authorization_endpoint"`
		Token  string          `json:"token_endpoint"`
		Keys   string          `json:"jwks_uri"`
		Algs   json.RawMessage `json:"id_token_signing_alg_values_supported"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return discovered{}, fmt.Errorf("oidc: the discovery document is not a JSON object: %v", err)
	}
	if doc.Issuer == nil {
		return discovered{}, errors.New("oidc: the discovery document names no issuer")
	}
	// A signing algorithms value that is not a list of strings is read as no list.
	var algs []string
	if json.Unmarshal(doc.Algs, &algs) != nil {
		algs = nil
	}
	return discovered{Issuer: *doc.Issuer, Auth: doc.Auth, Token: doc.Token, Keys: doc.Keys, Algs: algs}, nil
}
