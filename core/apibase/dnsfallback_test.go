package apibase

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
)

// fakeDial records the addresses dialed and answers from a script: an error
// for the hostname form, a live pipe for the numeric form.
type fakeDial struct {
	dialed   []string
	byAddr   map[string]error
	fallthru net.Conn
}

func (f *fakeDial) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	f.dialed = append(f.dialed, addr)
	if err, ok := f.byAddr[addr]; ok {
		return nil, err
	}
	if f.fallthru == nil {
		a, b := net.Pipe()
		go b.Close()
		f.fallthru = a
	}
	return f.fallthru, nil
}

// The system resolver saying a name DOES NOT EXIST while a public resolver
// answers is a stale negative cache (a DNS record deleted and re-created).
// The dialer asks the public resolver and dials the address it returns, so
// every command keeps working instead of reporting "unreachable".
func TestDialFallsBackWhenSystemSaysNoSuchHost(t *testing.T) {
	fd := &fakeDial{byAddr: map[string]error{
		"stale.example.com:443": &net.DNSError{Err: "no such host", Name: "stale.example.com", IsNotFound: true},
	}}
	d := &DNSFallbackDialer{Dial: fd.dial,
		LookupPublic: func(ctx context.Context, host string) ([]string, error) {
			return []string{"198.51.100.7"}, nil
		}}
	conn, err := d.DialContext(context.Background(), "tcp", "stale.example.com:443")
	if err != nil || conn == nil {
		t.Fatalf("dial did not fall back: %v", err)
	}
	if len(fd.dialed) != 2 || fd.dialed[1] != "198.51.100.7:443" {
		t.Fatalf("dialed %v, want the public resolver's address second", fd.dialed)
	}
	if d.staleHost() != "stale.example.com" {
		t.Fatalf("staleHost = %q", d.staleHost())
	}
}

// A resolver TIMEOUT is not "this name does not exist": the network may be
// down, or a split-horizon resolver slow. Only a definitive not-found may
// trigger the fallback, or the public resolver would override deliberate
// local DNS.
func TestNoFallbackOnResolverTimeout(t *testing.T) {
	fd := &fakeDial{byAddr: map[string]error{
		"slow.example.com:443": &net.DNSError{Err: "timeout", Name: "slow.example.com", IsTimeout: true},
	}}
	d := &DNSFallbackDialer{Dial: fd.dial,
		LookupPublic: func(ctx context.Context, host string) ([]string, error) {
			t.Fatal("public resolver must not be asked on a timeout")
			return nil, nil
		}}
	if _, err := d.DialContext(context.Background(), "tcp", "slow.example.com:443"); err == nil {
		t.Fatal("want the original error")
	}
	if d.staleHost() != "" {
		t.Fatalf("staleHost = %q, want empty", d.staleHost())
	}
}

// When the public resolver cannot answer either, the ORIGINAL error is what
// the caller sees: the name really is gone, and "no such host" is the truth.
func TestFallbackFailureKeepsOriginalError(t *testing.T) {
	orig := &net.DNSError{Err: "no such host", Name: "gone.example.com", IsNotFound: true}
	fd := &fakeDial{byAddr: map[string]error{"gone.example.com:443": orig}}
	d := &DNSFallbackDialer{Dial: fd.dial,
		LookupPublic: func(ctx context.Context, host string) ([]string, error) {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}}
	_, err := d.DialContext(context.Background(), "tcp", "gone.example.com:443")
	if err != orig {
		t.Fatalf("err = %v, want the original resolver error", err)
	}
	if d.staleHost() != "" {
		t.Fatalf("staleHost = %q, want empty", d.staleHost())
	}
}

// The healthy path never pays for a second lookup.
func TestHealthyDialNeverAsksThePublicResolver(t *testing.T) {
	fd := &fakeDial{}
	d := &DNSFallbackDialer{Dial: fd.dial,
		LookupPublic: func(ctx context.Context, host string) ([]string, error) {
			t.Fatal("public resolver asked on a healthy dial")
			return nil, nil
		}}
	if _, err := d.DialContext(context.Background(), "tcp", "ok.example.com:443"); err != nil {
		t.Fatal(err)
	}
}

// End to end through the Client: a BaseURL whose hostname the system resolver
// rejects (.invalid can never resolve) still reaches the server when the
// injected public lookup points at it, and the client reports which host was
// stale so status can explain it.
func TestClientHealsAStaleDNSName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"status": "ok", "version": "9.9.9", "serverID": "cafe"})
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	u, _ := url.Parse("http://hyperdrop-stale-test.invalid:" + strconv.Itoa(port))
	c := &Client{BaseURL: u,
		DNSPublicLookup: func(ctx context.Context, host string) ([]string, error) {
			return []string{"127.0.0.1"}, nil
		}}
	h, err := c.Health(context.Background())
	if err != nil {
		t.Fatalf("health through the fallback: %v", err)
	}
	if h.Version != "9.9.9" {
		t.Fatalf("version = %q", h.Version)
	}
	if got := c.DNSStaleHost(); got != "hyperdrop-stale-test.invalid" {
		t.Fatalf("DNSStaleHost = %q", got)
	}
}

// A heal is reported only while it lasts: the dialer is shared by every
// Client of a process, so once the system resolver answers the host again,
// status must stop saying it is working around a stale name.
func TestStaleHostClearsOnceTheSystemResolverAnswers(t *testing.T) {
	notFound := &net.DNSError{Err: "no such host", Name: "stale.example.com", IsNotFound: true}
	fd := &fakeDial{byAddr: map[string]error{"stale.example.com:443": notFound}}
	d := &DNSFallbackDialer{Dial: fd.dial,
		LookupPublic: func(ctx context.Context, host string) ([]string, error) {
			return []string{"198.51.100.7"}, nil
		}}
	if _, err := d.DialContext(context.Background(), "tcp", "stale.example.com:443"); err != nil {
		t.Fatalf("heal: %v", err)
	}
	if d.staleHost() != "stale.example.com" {
		t.Fatalf("staleHost after heal = %q", d.staleHost())
	}
	// Another host dialing fine says nothing about this one.
	if _, err := d.DialContext(context.Background(), "tcp", "other.example.com:443"); err != nil {
		t.Fatal(err)
	}
	if d.staleHost() != "stale.example.com" {
		t.Fatalf("an unrelated dial cleared the heal: %q", d.staleHost())
	}
	delete(fd.byAddr, "stale.example.com:443")
	if _, err := d.DialContext(context.Background(), "tcp", "stale.example.com:443"); err != nil {
		t.Fatal(err)
	}
	if d.staleHost() != "" {
		t.Fatalf("staleHost after a good system dial = %q, want empty", d.staleHost())
	}
}
