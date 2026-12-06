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

// Discover reads the issuer's discovery document through hc and answers the issuer it reports,
// which a caller compares with the address it asked. A network failure or an answer other than
// 200 wraps login.ErrUnreachable; a body that is not a JSON object with a string issuer is another
// error.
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
	return parseDiscovery(body)
}

// parseDiscovery answers the issuer a discovery document body reports.
func parseDiscovery(body []byte) (string, error) {
	var doc struct {
		Issuer *string `json:"issuer"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", fmt.Errorf("oidc: the discovery document is not a JSON object: %v", err)
	}
	if doc.Issuer == nil {
		return "", errors.New("oidc: the discovery document names no issuer")
	}
	return *doc.Issuer, nil
}
