package target

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"time"

	"hyperdrop/server/internal/loadrig/report"
)

const (
	// requestTimeout bounds one request including its body.
	requestTimeout = 5 * time.Minute
	// bodyKeepLimit is how much of an answer's body is kept in memory for
	// the check; a longer body is drained and counted, and the check sees
	// the kept part with ContentLength set to the true length. It holds a
	// whole listing page at the page cap of 2000 rows, each carrying up to
	// 100 file entries within the page's 50,000-entry budget.
	bodyKeepLimit = 64 << 20
	// idleConnsPerHost is how many keep-alive connections one client holds.
	idleConnsPerHost = 256
)

// Client drives a Target from one source address and records every answer.
type Client struct {
	t    Target
	rec  *report.Recorder
	tr   *http.Transport
	http *http.Client
}

// NewClient makes a client whose connections leave from source (the default
// address when nil), with keep-alives, no redirect following and no cookies.
func NewClient(t Target, rec *report.Recorder, source net.IP) *Client {
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	if source != nil {
		d.LocalAddr = &net.TCPAddr{IP: source}
	}
	tr := &http.Transport{
		DialContext:         d.DialContext,
		MaxIdleConnsPerHost: idleConnsPerHost,
		IdleConnTimeout:     90 * time.Second,
	}
	return &Client{t: t, rec: rec, tr: tr, http: newHTTP(tr, nil)}
}

func newHTTP(tr *http.Transport, jar http.CookieJar) *http.Client {
	return &http.Client{
		Transport: tr,
		Timeout:   requestTimeout,
		Jar:       jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// WithJar returns a copy that shares the connections and keeps its own
// cookies, for a scenario that plays a visitor.
func (c *Client) WithJar() *Client {
	jar, _ := cookiejar.New(nil)
	cp := *c
	cp.http = newHTTP(c.tr, jar)
	return &cp
}

// Close drops the client's idle connections.
func (c *Client) Close() { c.tr.CloseIdleConnections() }

// Do sends one request and records exactly one observation under op: the
// time from just before the request to the end of reading the body, the
// status and the "code" of a JSON error body. A transport error is recorded
// with Fail. A non-nil check runs after the body has been read, with a
// readable body; its error is recorded with Wrong (unless the answer was
// already counted wrong as a server error) and returned.
func (c *Client) Do(ctx context.Context, op, method, path, token string, body io.Reader, check func(*http.Response) error) error {
	req, err := http.NewRequestWithContext(ctx, method, c.t.BaseURL()+path, body)
	if err != nil {
		c.rec.Fail(op, err)
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	start := time.Now()
	resp, err := c.http.Do(req)
	if err != nil {
		c.rec.Fail(op, err)
		return err
	}
	defer resp.Body.Close()
	kept, err := io.ReadAll(io.LimitReader(resp.Body, bodyKeepLimit))
	var total int64 = int64(len(kept))
	if err == nil {
		var rest int64
		rest, err = io.Copy(io.Discard, resp.Body)
		total += rest
	}
	took := time.Since(start)
	if err != nil {
		c.rec.Fail(op, err)
		return err
	}
	var code string
	if resp.StatusCode >= 400 {
		code = errorCode(kept)
	}
	c.rec.Observe(op, took, resp.StatusCode, code)
	if check == nil {
		return nil
	}
	resp.Body = io.NopCloser(bytes.NewReader(kept))
	resp.ContentLength = total
	checkErr := check(resp)
	if checkErr != nil {
		// Observe already scored an unexpected server error as wrong.
		if resp.StatusCode < 500 || (resp.StatusCode == http.StatusServiceUnavailable && code == "busy") {
			c.rec.Wrong(op, checkErr.Error())
		}
	}
	return checkErr
}

// errorCode is the "code" field of a JSON error body, empty otherwise.
func errorCode(b []byte) string {
	var e struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(b, &e) != nil {
		return ""
	}
	return e.Code
}
