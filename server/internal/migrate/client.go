package migrate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"hyperdrop/server/internal/ddns"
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

// do returns the response body, or an error. A >= 400 status IS the error:
// *APIError implements error, so it rides the ordinary channel and the one
// caller that inspects it (PutShare, for "missing-blobs") reaches it with
// errors.As, exactly as Controller already does. Returning it separately made
// every one of the nine callers write the same two-if collapse by hand.
func (c *Client) do(ctx context.Context, method, path string, body io.Reader, hdr map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		ae := &APIError{Status: resp.StatusCode}
		json.Unmarshal(data, ae) // a non-JSON body just leaves the fields empty
		return data, ae
	}
	return data, nil
}

func (c *Client) sendJSON(ctx context.Context, method, path string, in any) ([]byte, error) {
	buf, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, method, path, bytes.NewReader(buf),
		map[string]string{"Content-Type": "application/json"})
}

// OpenSession performs the handshake and swaps Token for the session token.
func (c *Client) OpenSession(ctx context.Context, sourceServerID, version string, schema int, bytesExpected, sharesExpected int64) error {
	data, err := c.sendJSON(ctx, "POST", "/api/migrate/session", map[string]any{
		"sourceServerID": sourceServerID, "version": version, "schema": schema,
		"bytesExpected": bytesExpected, "sharesExpected": sharesExpected,
	})
	if err != nil {
		return err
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
	data, err := c.sendJSON(ctx, "POST", "/api/migrate/blobs/missing",
		map[string]any{"hashes": hashes})
	if err != nil {
		return nil, err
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
	_, err := c.do(ctx, "PUT", "/api/migrate/blobs/"+hash, r, map[string]string{
		"Content-Type":  "application/octet-stream",
		"Upload-Offset": strconv.FormatInt(offset, 10),
		"Upload-Total":  strconv.FormatInt(total, 10),
	})
	return err
}

// PutShare imports one share. A 409 naming absent blobs is NOT an error: it is
// the destination telling the source exactly what to upload, so the caller
// uploads those and calls again.
func (c *Client) PutShare(ctx context.Context, sh store.Share) ([]string, error) {
	if _, err := c.sendJSON(ctx, "PUT", "/api/migrate/shares/"+sh.ID, sh); err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Code == "missing-blobs" {
			return ae.Missing, nil
		}
		return nil, err
	}
	return nil, nil
}

// PutSidecars sends one share's derived files as a tar: its poster, and a
// gallery's tiles and dates. None of them is a file entry, so none rides the
// blob stream, and without this a migrated gallery arrives with an empty grid.
//
// Called after PutShare: the destination writes into a share that must
// already exist.
func (c *Client) PutSidecars(ctx context.Context, id string, tarBody io.Reader) error {
	_, err := c.do(ctx, "PUT", "/api/migrate/shares/"+id+"/sidecars", tarBody, map[string]string{
		"Content-Type": "application/x-tar",
	})
	return err
}

func (c *Client) DeleteShare(ctx context.Context, id string) error {
	_, err := c.do(ctx, "DELETE", "/api/migrate/shares/"+id, nil, nil)
	return err
}

func (c *Client) PutUsers(ctx context.Context, list []users.User) error {
	_, err := c.sendJSON(ctx, "PUT", "/api/migrate/users", map[string]any{"users": list})
	return err
}

func (c *Client) PutIdentity(ctx context.Context, secret []byte) error {
	_, err := c.sendJSON(ctx, "PUT", "/api/migrate/identity",
		map[string]any{"secret": base64.StdEncoding.EncodeToString(secret)})
	return err
}

// Finalize hands the destination the domain, its certificates and, when the
// source holds one, its free name. free is the zero value when the source
// holds no name, in which case the "ddns" key is omitted rather than sent
// empty: a half-filled handover would leave the destination holding a name
// with no token to keep it alive.
func (c *Client) Finalize(ctx context.Context, domain string, certs map[string][]byte, free ddns.State) error {
	enc := make(map[string]string, len(certs))
	for k, v := range certs {
		enc[k] = base64.StdEncoding.EncodeToString(v)
	}
	body := map[string]any{"domain": domain, "certs": enc}
	if free.Custom != nil {
		body["customDNS"] = free.Custom
	}
	if free.AssignedName != "" {
		body["assignedName"] = free.AssignedName
	}
	if free.Name != "" && free.Token != "" {
		body["ddns"] = map[string]string{"name": free.Name, "token": free.Token}
	}
	_, err := c.sendJSON(ctx, "POST", "/api/migrate/finalize", body)
	return err
}

func (c *Client) State(ctx context.Context) (map[string]store.Fingerprint, error) {
	data, err := c.do(ctx, "GET", "/api/migrate/state", nil, nil)
	if err != nil {
		return nil, err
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
