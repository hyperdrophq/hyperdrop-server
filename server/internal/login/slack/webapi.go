package slack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"hyperdrop/server/internal/login"
)

// callTimeout bounds every request to Slack: the token exchange, the signing keys and each Web
// API call.
const callTimeout = 5 * time.Second

// maxBody is the most of an answer from Slack that is read; a longer one fails the call.
const maxBody = 8 << 20

// Endpoints are the addresses of Slack's OpenID Connect provider and Web API. HTTPClient, when
// set, carries every request (its Timeout is held to callTimeout at most); nil means a client
// over http.DefaultTransport.
type Endpoints struct {
	AuthURL, TokenURL, JWKSURL, Issuer, APIBase string
	HTTPClient                                  *http.Client
}

// Production answers Slack's own endpoints.
func Production() Endpoints {
	return Endpoints{
		AuthURL:  "https://slack.com/openid/connect/authorize",
		TokenURL: "https://slack.com/api/openid.connect.token",
		JWKSURL:  "https://slack.com/openid/connect/keys",
		Issuer:   "https://slack.com",
		APIBase:  "https://slack.com/api/",
	}
}

// client answers the HTTP client every request to e goes through: e's client, or a plain one,
// with its timeout held to callTimeout and every answer's body cut off past maxBody.
func (e Endpoints) client() *http.Client {
	c := http.Client{}
	if e.HTTPClient != nil {
		c = *e.HTTPClient
	}
	if c.Timeout == 0 || c.Timeout > callTimeout {
		c.Timeout = callTimeout
	}
	base := c.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	c.Transport = capped{base}
	// No answer of the provider is followed elsewhere: a redirect of the
	// token call would send the app's secret to wherever it points.
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// capped is a transport whose answers' bodies fail once more than maxBody bytes are read.
type capped struct{ base http.RoundTripper }

func (t capped) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	resp.Body = &cappedBody{ReadCloser: resp.Body, left: maxBody}
	return resp, nil
}

var errTooLarge = errors.New("slack: the answer is too large")

type cappedBody struct {
	io.ReadCloser
	left int64
}

func (b *cappedBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		var one [1]byte
		n, err := b.ReadCloser.Read(one[:])
		if n > 0 {
			return 0, errTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.ReadCloser.Read(p)
	b.left -= int64(n)
	return n, err
}

// APIError is a Web API method's refusal: it answered "ok": false with Code.
type APIError struct {
	Method, Code string
}

func (e *APIError) Error() string { return "slack: " + e.Method + ": " + e.Code }

// webAPI calls Slack's Web API methods with one token.
type webAPI struct {
	base   string
	client *http.Client
	token  string
}

// defaultRetryAfter is the wait a rate-limited answer without a readable Retry-After asks for.
const defaultRetryAfter = 30 * time.Second

// maxRetryAfterRead bounds the Retry-After an answer can name.
const maxRetryAfterRead = 24 * time.Hour

// scopes is what an answer's x-oauth-scopes header says the token may do: present is false when
// the answer carries no such header.
type scopes struct {
	granted []string
	present bool
}

// lacks reports whether the header is present and does not grant scope.
func (s scopes) lacks(scope string) bool { return s.present && !slices.Contains(s.granted, scope) }

func readScopes(h http.Header) scopes {
	v, ok := h["X-Oauth-Scopes"]
	if !ok {
		return scopes{}
	}
	out := scopes{present: true}
	for _, part := range strings.Split(strings.Join(v, ","), ",") {
		if p := strings.TrimSpace(part); p != "" {
			out.granted = append(out.granted, p)
		}
	}
	return out
}

// retryAfter reads a Retry-After of whole seconds, defaultRetryAfter when there is none or it is
// not a number of seconds.
func retryAfter(h http.Header) time.Duration {
	n, err := strconv.ParseInt(strings.TrimSpace(h.Get("Retry-After")), 10, 64)
	if err != nil || n < 0 {
		return defaultRetryAfter
	}
	if n > int64(maxRetryAfterRead/time.Second) {
		return maxRetryAfterRead
	}
	return time.Duration(n) * time.Second
}

// call posts params to the Web API method as a form, with the token as a bearer, and decodes the
// answer into out. HTTP 429 is a *login.RateLimited; an answer with "ok": false is an *APIError;
// an answer that is not JSON of out's shape, or not HTTP 200, is an error of its own.
func (a webAPI) call(ctx context.Context, method string, params url.Values, out any) error {
	_, err := a.callScoped(ctx, method, params, out)
	return err
}

// callScoped is call, also answering the scopes the answer's header grants.
func (a webAPI) callScoped(ctx context.Context, method string, params url.Values, out any) (scopes, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+method, strings.NewReader(params.Encode()))
	if err != nil {
		return scopes{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+a.token)
	resp, err := a.client.Do(req)
	if err != nil {
		return scopes{}, fmt.Errorf("slack: %s: %w", method, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return scopes{}, fmt.Errorf("slack: %s: %w", method, &login.RateLimited{RetryAfter: retryAfter(resp.Header)})
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return scopes{}, fmt.Errorf("slack: %s: %w", method, err)
	}
	if resp.StatusCode != http.StatusOK {
		return scopes{}, fmt.Errorf("slack: %s: HTTP %d", method, resp.StatusCode)
	}
	granted := readScopes(resp.Header)
	var head struct {
		OK    *bool  `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &head); err != nil || head.OK == nil {
		return granted, fmt.Errorf("slack: %s: the answer is not a Web API answer", method)
	}
	if !*head.OK {
		code := head.Error
		if code == "" {
			code = "unknown_error"
		}
		return granted, &APIError{Method: method, Code: code}
	}
	if err := json.Unmarshal(body, out); err != nil {
		return granted, fmt.Errorf("slack: %s: %w", method, err)
	}
	return granted, nil
}
