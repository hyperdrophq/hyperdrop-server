package ddns

import (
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
