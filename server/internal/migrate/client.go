package migrate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
)

// Client is the source server acting as an HTTP client of the destination.
type Client struct {
	BaseURL string
	// Token starts as the destination's ADMIN token (the only credential the
	// session handshake accepts) and is replaced by the session token the
	// handshake returns. Everything after that uses the session token, which
	// survives the users import that would destroy a device token.
	Token string
	HTTP  *http.Client
}

func NewClient(baseURL, adminToken string) *Client {
	return &Client{BaseURL: baseURL, Token: adminToken,
		// No overall timeout: a single blob can be tens of gigabytes. The
		// context governs cancellation, and the response-header timeout below
		// is what actually catches a dead destination.
		HTTP: &http.Client{Transport: &http.Transport{
			ResponseHeaderTimeout: 60 * time.Second,
			IdleConnTimeout:       90 * time.Second,
		}},
	}
}

// APIError is a destination response the source could not treat as success.
type APIError struct {
	Status  int      `json:"-"`
	Code    string   `json:"code"`
	Message string   `json:"error"`
	Missing []string `json:"missing"`
	Offset  int64    `json:"offset"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("destination returned %d (%s): %s", e.Status, e.Code, e.Message)
}

func (c *Client) do(ctx context.Context, method, path string, body io.Reader, hdr map[string]string) (*APIError, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode >= 400 {
		ae := &APIError{Status: resp.StatusCode}
		json.Unmarshal(data, ae) // a non-JSON body just leaves the fields empty
		return ae, data, nil
	}
	return nil, data, nil
}

func (c *Client) sendJSON(ctx context.Context, method, path string, in any) (*APIError, []byte, error) {
	buf, err := json.Marshal(in)
	if err != nil {
		return nil, nil, err
	}
	return c.do(ctx, method, path, bytes.NewReader(buf),
		map[string]string{"Content-Type": "application/json"})
}

// OpenSession performs the handshake and swaps Token for the session token.
func (c *Client) OpenSession(ctx context.Context, sourceServerID, version string, schema int, bytesExpected, sharesExpected int64) error {
	ae, data, err := c.sendJSON(ctx, "POST", "/api/migrate/session", map[string]any{
		"sourceServerID": sourceServerID, "version": version, "schema": schema,
		"bytesExpected": bytesExpected, "sharesExpected": sharesExpected,
	})
	if err != nil {
		return err
	}
	if ae != nil {
		return ae
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	if out.Token == "" {
		return fmt.Errorf("destination returned no session token")
	}
	c.Token = out.Token
	return nil
}

func (c *Client) MissingBlobs(ctx context.Context, hashes []string) ([]string, error) {
	ae, data, err := c.sendJSON(ctx, "POST", "/api/migrate/blobs/missing",
		map[string]any{"hashes": hashes})
	if err != nil {
		return nil, err
	}
	if ae != nil {
		return nil, ae
	}
	var out struct {
		Missing []string `json:"missing"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out.Missing, nil
}

// PutBlob streams one blob. total is the blob's full length; the destination
// verifies and commits only once the staged bytes reach it, which is what makes
// a partial chunk distinguishable from a finished one.
func (c *Client) PutBlob(ctx context.Context, hash string, r io.Reader, offset, total int64) error {
	ae, _, err := c.do(ctx, "PUT", "/api/migrate/blobs/"+hash, r, map[string]string{
		"Content-Type":  "application/octet-stream",
		"Upload-Offset": strconv.FormatInt(offset, 10),
		"Upload-Total":  strconv.FormatInt(total, 10),
	})
	if err != nil {
		return err
	}
	if ae != nil {
		return ae
	}
	return nil
}

// PutShare imports one share. A 409 naming absent blobs is NOT an error: it is
// the destination telling the source exactly what to upload, so the caller
// uploads those and calls again.
func (c *Client) PutShare(ctx context.Context, sh store.Share) ([]string, error) {
	ae, _, err := c.sendJSON(ctx, "PUT", "/api/migrate/shares/"+sh.ID, sh)
	if err != nil {
		return nil, err
	}
	if ae != nil {
		if ae.Code == "missing-blobs" {
			return ae.Missing, nil
		}
		return nil, ae
	}
	return nil, nil
}

func (c *Client) DeleteShare(ctx context.Context, id string) error {
	ae, _, err := c.do(ctx, "DELETE", "/api/migrate/shares/"+id, nil, nil)
	if err != nil {
		return err
	}
	if ae != nil {
		return ae
	}
	return nil
}

func (c *Client) PutUsers(ctx context.Context, list []users.User) error {
	ae, _, err := c.sendJSON(ctx, "PUT", "/api/migrate/users", map[string]any{"users": list})
	if err != nil {
		return err
	}
	if ae != nil {
		return ae
	}
	return nil
}

func (c *Client) PutIdentity(ctx context.Context, secret []byte) error {
	ae, _, err := c.sendJSON(ctx, "PUT", "/api/migrate/identity",
		map[string]any{"secret": base64.StdEncoding.EncodeToString(secret)})
	if err != nil {
		return err
	}
	if ae != nil {
		return ae
	}
	return nil
}

func (c *Client) Finalize(ctx context.Context, domain string, certs map[string][]byte) error {
	enc := make(map[string]string, len(certs))
	for k, v := range certs {
		enc[k] = base64.StdEncoding.EncodeToString(v)
	}
	ae, _, err := c.sendJSON(ctx, "POST", "/api/migrate/finalize",
		map[string]any{"domain": domain, "certs": enc})
	if err != nil {
		return err
	}
	if ae != nil {
		return ae
	}
	return nil
}

func (c *Client) State(ctx context.Context) (map[string]store.Fingerprint, error) {
	ae, data, err := c.do(ctx, "GET", "/api/migrate/state", nil, nil)
	if err != nil {
		return nil, err
	}
	if ae != nil {
		return nil, ae
	}
	var out struct {
		Fingerprints map[string]store.Fingerprint `json:"fingerprints"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	if out.Fingerprints == nil {
		out.Fingerprints = map[string]store.Fingerprint{}
	}
	return out.Fingerprints, nil
}
