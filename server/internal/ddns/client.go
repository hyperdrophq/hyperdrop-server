package ddns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// DefaultBaseURL is the deployed names service. It is not part of the
// version contract and sits outside CheckCompat entirely.
const DefaultBaseURL = "https://api.gethyperdrop.com"

var (
	// ErrUnknownToken means this token names no row: the name was released
	// and taken by somebody else, or the token was rotated elsewhere.
	ErrUnknownToken = errors.New("ddns: the names service does not know this token")
	// ErrReleased means the name is mid-release and no longer ours. Retrying
	// cannot bring it back.
	ErrReleased = errors.New("ddns: the name has been released")
	// ErrNameTaken means somebody else holds it, or this install already
	// holds one. Either way the user must choose again.
	ErrNameTaken = errors.New("ddns: that name is taken")
	// ErrNameRefused means the service will not issue this name at all:
	// wrong shape, reserved, or on its refusal list.
	ErrNameRefused = errors.New("ddns: that name is not one this service issues")
	// ErrClaimRateLimited means this address has claimed too recently.
	ErrClaimRateLimited = errors.New("ddns: this address has claimed a name too recently")
)

type Client struct {
	BaseURL string
	HTTP    *http.Client
}

type UpdateResult struct {
	IP        string `json:"ip"`
	Changed   bool   `json:"changed"`
	State     string `json:"state"`
	ExpiresAt int64  `json:"expiresAt"`
}

// Update tells the service where this server is. It sends no address: what
// gets written is the source address of this very connection, which is why
// a server cannot report a false one.
func (c *Client) Update(ctx context.Context, token string) (UpdateResult, error) {
	base := c.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	req, err := http.NewRequestWithContext(ctx, "POST", base+"/v1/update", nil)
	if err != nil {
		return UpdateResult{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return UpdateResult{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return UpdateResult{}, ErrUnknownToken
	case http.StatusGone:
		return UpdateResult{}, ErrReleased
	default:
		return UpdateResult{}, fmt.Errorf("ddns: the names service answered %d: %s",
			resp.StatusCode, string(body))
	}
	var out UpdateResult
	if err := json.Unmarshal(body, &out); err != nil {
		return UpdateResult{}, fmt.Errorf("ddns: unreadable answer: %w", err)
	}
	return out, nil
}

type ClaimResult struct {
	Name      string `json:"name"`
	FQDN      string `json:"fqdn"`
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expiresAt"`
}

// Claim asks the service for a name on this install's behalf. serverID is
// what caps one active name per install, so it is always sent.
func (c *Client) Claim(ctx context.Context, name, serverID string) (ClaimResult, error) {
	base := c.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	reqBody, err := json.Marshal(struct {
		Name     string `json:"name"`
		ServerID string `json:"serverId"`
	}{Name: name, ServerID: serverID})
	if err != nil {
		return ClaimResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", base+"/v1/claim", bytes.NewReader(reqBody))
	if err != nil {
		return ClaimResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")

	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return ClaimResult{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))

	switch resp.StatusCode {
	case http.StatusCreated:
	case http.StatusConflict:
		return ClaimResult{}, fmt.Errorf("%w: %s", ErrNameTaken, serviceReason(body))
	case http.StatusUnprocessableEntity:
		return ClaimResult{}, fmt.Errorf("%w: %s", ErrNameRefused, serviceReason(body))
	case http.StatusTooManyRequests:
		return ClaimResult{}, fmt.Errorf("%w: %s", ErrClaimRateLimited, serviceReason(body))
	default:
		return ClaimResult{}, fmt.Errorf("ddns: the names service answered %d: %s",
			resp.StatusCode, string(body))
	}
	var out ClaimResult
	if err := json.Unmarshal(body, &out); err != nil {
		return ClaimResult{}, fmt.Errorf("ddns: unreadable answer: %w", err)
	}
	return out, nil
}

// serviceReason pulls the service's own words out of an error body, falling
// back to the raw bytes so a shape we did not expect is still reported.
func serviceReason(body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return e.Error
	}
	return string(body)
}
