package apibase

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// The shared transport is cloned from http.DefaultTransport at first use, so
// the proxy the process installed there (core/netproxy.Install, run before
// any command) is the one every server request goes through.
func TestTheSharedTransportFollowsTheProcessProxy(t *testing.T) {
	var seen []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.String())
		io.WriteString(w, "via proxy")
	}))
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	tr := http.DefaultTransport.(*http.Transport)
	previous := tr.Proxy
	tr.Proxy = func(*http.Request) (*url.URL, error) { return proxyURL, nil }
	defer func() { tr.Proxy = previous }()

	client, _ := newDefaultHTTP(PublicLookup)
	req, _ := http.NewRequestWithContext(context.Background(), "GET", "http://shared-transport-proxy.invalid/api/health", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "via proxy" || len(seen) != 1 || seen[0] != "http://shared-transport-proxy.invalid/api/health" {
		t.Fatalf("body %q, proxy saw %v", body, seen)
	}
}
