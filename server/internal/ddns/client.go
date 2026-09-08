package ddns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// DefaultBaseURL is the deployed names service. It is not part of the
// version contract and sits outside CheckCompat entirely.
const DefaultBaseURL = "https://api.gethyperdrop.com"

var (
	ErrNamePermanent = errors.New("this server's free name is permanent; use the same recovery token to move it or switch to a custom domain")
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

type ServiceError struct {
	Code       string `json:"code"`
	Message    string `json:"error"`
	RetryAfter int64  `json:"retryAfter,omitempty"`
}

func (e *ServiceError) Error() string { return e.Message }
func registryError(res *http.Response, body []byte) error {
	e := &ServiceError{Code: "names-unavailable", Message: "The free-name service is temporarily unavailable"}
	_ = json.Unmarshal(body, e)
	if at := retryAt(res.Header.Get("Retry-After"), time.Now()); at > e.RetryAfter {
		e.RetryAfter = at
	}
	return e
}

type UpdateResult struct {
	Name      string `json:"name"`
	IP        string `json:"ip"`
	Changed   bool   `json:"changed"`
	State     string `json:"state"`
	ExpiresAt int64  `json:"expiresAt"`
}

func (u *Updater) Available(ctx context.Context, name string) ([]byte, error) {
	base := u.names.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	req, err := http.NewRequestWithContext(ctx, "GET", base+"/v1/available?"+url.Values{"name": {name}}.Encode(), nil)
	if err != nil {
		return nil, err
	}
	hc := u.names.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	res, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, errors.New("availability unavailable")
	}
	return io.ReadAll(io.LimitReader(res.Body, 64<<10))
}

// PublicIPv4 asks the HyperDrop-operated names service what address reached
// it. The value is observation only: update still sends no address and the
// service independently observes the authenticated heartbeat's connection.
func (c *Client) PublicIPv4(ctx context.Context) (string, error) {
	base := c.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/ip", nil)
	if err != nil {
		return "", err
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ddns: the names service answered %d: %s", resp.StatusCode, string(body))
	}
	var out struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("ddns: unreadable public address: %w", err)
	}
	ip, err := netip.ParseAddr(out.IP)
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	if err != nil || !ip.Is4() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() || cgnat.Contains(ip) || ip.As4()[0] == 0 || ip.As4()[0] >= 240 {
		return "", fmt.Errorf("ddns: names service returned an invalid public IPv4")
	}
	return ip.String(), nil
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
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return UpdateResult{}, registryError(resp, body)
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
	Token     string `json:"-"`
	ExpiresAt int64  `json:"expiresAt"`
}

type ReplaceResult struct {
	Name      string `json:"name"`
	FQDN      string `json:"fqdn"`
	ExpiresAt int64  `json:"expiresAt"`
}

// Claim asks the service for a name on this install's behalf. serverID is
// what caps one active name per install, so it is always sent.
func (c *Client) Claim(ctx context.Context, name, serverID, token string) (ClaimResult, error) {
	base := c.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	reqBody, err := json.Marshal(struct {
		Name     string `json:"name"`
		ServerID string `json:"serverId"`
		Token    string `json:"token"`
	}{Name: name, ServerID: serverID, Token: token})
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
		return ClaimResult{}, errors.Join(ErrClaimRateLimited, registryError(resp, body))
	case http.StatusServiceUnavailable:
		return ClaimResult{}, registryError(resp, body)
	default:
		return ClaimResult{}, fmt.Errorf("ddns: the names service answered %d: %s",
			resp.StatusCode, string(body))
	}
	var out ClaimResult
	if err := json.Unmarshal(body, &out); err != nil {
		return ClaimResult{}, fmt.Errorf("ddns: unreadable answer: %w", err)
	}
	out.Token = token
	return out, nil
}

// Replace atomically moves token from its active name to name. The token is
// deliberately kept, so every recovery copy continues to work.
func (c *Client) Replace(ctx context.Context, token, name string) (ReplaceResult, error) {
	base := c.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	body, err := json.Marshal(map[string]string{"name": name})
	if err != nil {
		return ReplaceResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/replace", bytes.NewReader(body))
	if err != nil {
		return ReplaceResult{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return ReplaceResult{}, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return ReplaceResult{}, ErrUnknownToken
	case http.StatusGone:
		return ReplaceResult{}, ErrReleased
	case http.StatusConflict:
		return ReplaceResult{}, fmt.Errorf("%w: %s", ErrNameTaken, serviceReason(data))
	case http.StatusUnprocessableEntity:
		return ReplaceResult{}, fmt.Errorf("%w: %s", ErrNameRefused, serviceReason(data))
	case http.StatusTooManyRequests:
		return ReplaceResult{}, fmt.Errorf("%w: %s", ErrClaimRateLimited, serviceReason(data))
	default:
		return ReplaceResult{}, fmt.Errorf("ddns: the names service answered %d: %s", resp.StatusCode, data)
	}
	var out ReplaceResult
	if err := json.Unmarshal(data, &out); err != nil {
		return ReplaceResult{}, fmt.Errorf("ddns: unreadable answer: %w", err)
	}
	return out, nil
}

// Release permanently returns the token's name to the public pool. DNS is
// removed before the registry row disappears, so a server never clears its
// local token until this succeeds.
func (c *Client) Release(ctx context.Context, token string) error {
	base := c.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, base+"/v1/name", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusUnauthorized:
		return ErrUnknownToken
	case http.StatusGone:
		return ErrReleased
	default:
		return fmt.Errorf("ddns: the names service answered %d: %s", resp.StatusCode, data)
	}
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
