package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	companylogin "hyperdrop/server/internal/login"
)

// A kind whose build panics fails the callers waiting for it with a build
// that could not reach its provider, remembers the failure for
// loginBuildRetry, and leaves the process running.
func TestABuildThatPanicsFailsItsCallers(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.adopted(t, "okta")
	s.freshRegistry()
	clock := s.withClock()
	reg := s.f.hd.logins
	p, err := s.f.db.LoginProvider(id)
	if err != nil {
		t.Fatal(err)
	}
	var builds atomic.Int32
	k, _ := kindOf(p.Kind)
	k.build = func(*loginRegistry, context.Context, kindConfig) (companylogin.Provider, companylogin.Roster, error) {
		builds.Add(1)
		panic("an issuer's answer nobody parses")
	}
	lines := captureLog(t)

	callers := func(n int) []error {
		errs := make([]error, n)
		done := make(chan struct{})
		go func() {
			defer close(done)
			var wg sync.WaitGroup
			for i := range errs {
				wg.Go(func() { _, _, errs[i] = reg.shared(context.Background(), k, p) })
			}
			wg.Wait()
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("callers of a build that panicked are still waiting")
		}
		return errs
	}
	for i, err := range callers(20) {
		if !errors.Is(err, companylogin.ErrUnreachable) {
			t.Fatalf("caller %d of a build that panicked = %v, want companylogin.ErrUnreachable", i, err)
		}
	}
	if n := builds.Load(); n != 1 {
		t.Fatalf("20 concurrent callers ran %d builds, want 1", n)
	}
	if !strings.Contains(lines.String(), id) || !strings.Contains(lines.String(), "an issuer's answer nobody parses") {
		t.Fatalf("the log holds %q, want a line naming the login %s and the panic", lines, id)
	}
	if strings.Count(lines.String(), "\n") != 1 {
		t.Fatalf("the log holds %q, want one line", lines)
	}

	clock.advance(loginBuildRetry - time.Second)
	if err := callers(1)[0]; !errors.Is(err, companylogin.ErrUnreachable) {
		t.Fatalf("a caller inside the wait = %v, want the remembered failure", err)
	}
	if n := builds.Load(); n != 1 {
		t.Fatalf("a caller inside the wait ran a build: %d builds, want 1", n)
	}
	clock.advance(time.Second)
	if err := callers(1)[0]; !errors.Is(err, companylogin.ErrUnreachable) {
		t.Fatalf("a caller after the wait = %v, want a failure", err)
	}
	if n := builds.Load(); n != 2 {
		t.Fatalf("a caller after the wait: %d builds, want 2", n)
	}
}

// gatedTransport holds every request of the client it wraps until open.
type gatedTransport struct {
	next    http.RoundTripper
	open    chan struct{}
	entered chan struct{}
	once    sync.Once
}

// Unwrap names the transport it wraps, whose scheme rule it keeps.
func (g *gatedTransport) Unwrap() http.RoundTripper { return g.next }

func (g *gatedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	g.once.Do(func() { close(g.entered) })
	<-g.open
	return g.next.RoundTrip(r)
}

// A caller whose own context ends while a build runs is answered at once
// with that error and leaves nothing remembered; the build runs on for the
// caller that still waits, and its provider is kept.
func TestACallerThatGivesUpLeavesTheBuildRunning(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.adopted(t, "okta")
	s.freshRegistry()
	s.withClock()
	reg := s.f.hd.logins
	gate := &gatedTransport{next: reg.outbound.Transport, open: make(chan struct{}), entered: make(chan struct{})}
	c := *reg.outbound
	c.Transport = gate
	reg.outbound = &c
	p, err := s.f.db.LoginProvider(id)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := kindOf(p.Kind)

	ctx1, cancel1 := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, _, err := reg.shared(ctx1, k, p); first <- err }()
	select {
	case <-gate.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the build never reached the issuer")
	}
	second := make(chan error, 1)
	go func() { _, _, err := reg.shared(context.Background(), k, p); second <- err }()
	time.Sleep(50 * time.Millisecond)

	cancel1()
	select {
	case err := <-first:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the caller that gave up = %v, want its own context's error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the caller that gave up is still waiting")
	}
	reg.mu.Lock()
	remembered := len(reg.failed)
	reg.mu.Unlock()
	if remembered != 0 {
		t.Fatalf("%d failures remembered after a caller gave up, want none", remembered)
	}

	close(gate.open)
	select {
	case err := <-second:
		if err != nil {
			t.Fatalf("the caller that waited on = %v, want the provider", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the caller that waited on never answered")
	}
	before := s.op.Served()
	if _, _, err := reg.shared(context.Background(), k, p); err != nil {
		t.Fatalf("a call after the build = %v", err)
	}
	if n := s.op.Served() - before; n != 0 {
		t.Fatalf("a call after the build sent the issuer %d requests, want none (the provider is kept)", n)
	}
}

var _ = io.Discard

// A build that fails with text its provider chose (a 1 MiB error page with
// newlines, quoted in the error) is logged as one short line.
func TestABuildFailureIsLoggedOnOneShortLine(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.adopted(t, "okta")
	s.freshRegistry()
	s.withClock()
	reg := s.f.hd.logins
	p, err := s.f.db.LoginProvider(id)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := kindOf(p.Kind)
	body := strings.Repeat("<html>\nFORGED log line\r\n", 1<<20/24)
	k.build = func(*loginRegistry, context.Context, kindConfig) (companylogin.Provider, companylogin.Roster, error) {
		return nil, nil, errors.New("discovery: status 502: " + body)
	}
	lines := captureLog(t)

	if _, _, err := reg.shared(context.Background(), k, p); !errors.Is(err, companylogin.ErrUnreachable) {
		t.Fatalf("the build = %v, want companylogin.ErrUnreachable", err)
	}
	got := lines.String()
	if strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, "\n") {
		t.Fatalf("the log holds %d bytes over %d lines, want one line", len(got), strings.Count(got, "\n"))
	}
	if len(got) > 700 {
		t.Fatalf("the log line is %d bytes, want at most 700", len(got))
	}
	if !strings.Contains(got, id) || !strings.Contains(got, "discovery: status 502") {
		t.Fatalf("the log holds %q, want the login and the start of the cause", got)
	}
}
