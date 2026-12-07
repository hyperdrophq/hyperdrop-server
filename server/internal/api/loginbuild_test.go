package api

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// A login's provider is built from its issuer's discovery document. Nothing
// an anonymous browser does makes the server fetch it ahead of the start
// caps, more than once at a time, or again within loginBuildRetry of a
// failed fetch.

// testClock is a time a test moves by hand.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// withClock sets the registry's clock to a testClock and answers it.
func (s oidcFixture) withClock() *testClock {
	c := &testClock{now: time.Now()}
	s.f.hd.logins.now = c.Now
	return c
}

// wantUnavailable fails unless rec is a start landing on the sign-in page
// with provider-unavailable.
func wantUnavailable(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther ||
		!strings.Contains(loc, signInPage) || !strings.Contains(loc, "login=provider-unavailable") {
		t.Errorf("%s = %d %s, want the provider-unavailable landing", what, rec.Code, loc)
	}
}

// startFrom is a browser at addr opening the start of the login id.
func (s oidcFixture) startFrom(t *testing.T, id, addr string) *httptest.ResponseRecorder {
	t.Helper()
	return s.f.req(t, "GET", "/login/"+id+"/start?keep=0&purpose=sign-in", "", "", navigation("same-origin"), from(addr))
}

// burst opens the start of the login id from n browsers at once, each at
// an address of its own, and answers their answers and how many requests
// the issuer was sent meanwhile.
func (s oidcFixture) burst(t *testing.T, id string, n int) ([]*httptest.ResponseRecorder, int) {
	t.Helper()
	before := s.op.Served()
	recs := make([]*httptest.ResponseRecorder, n)
	var wg sync.WaitGroup
	for i := range recs {
		wg.Go(func() { recs[i] = s.startFrom(t, id, fmt.Sprintf("203.0.%d.9:5000", i)) })
	}
	wg.Wait()
	return recs, s.op.Served() - before
}

func TestAnUnreachableIssuerIsAskedOnceAtATime(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.adopted(t, "okta")
	s.op.Down(true)
	s.freshRegistry()
	clock := s.withClock()

	recs, fetched := s.burst(t, id, 50)
	for i, rec := range recs {
		wantUnavailable(t, fmt.Sprintf("start %d of the first burst", i), rec)
	}
	if fetched > 1 {
		t.Fatalf("50 starts while the issuer is down sent it %d requests, want at most 1", fetched)
	}

	clock.advance(loginBuildRetry - time.Second)
	recs, fetched = s.burst(t, id, 50)
	for i, rec := range recs {
		wantUnavailable(t, fmt.Sprintf("start %d of the second burst", i), rec)
	}
	if fetched != 0 {
		t.Fatalf("50 starts within %v of a failed fetch sent the issuer %d requests, want none", loginBuildRetry, fetched)
	}

	clock.advance(time.Second)
	recs, fetched = s.burst(t, id, 50)
	for i, rec := range recs {
		wantUnavailable(t, fmt.Sprintf("start %d after the wait", i), rec)
	}
	if fetched != 1 {
		t.Fatalf("50 starts once the failure is %v old sent the issuer %d requests, want 1", loginBuildRetry, fetched)
	}

	s.op.Down(false)
	if rec := s.startFrom(t, id, "198.51.100.60:5000"); rec.Code != http.StatusSeeOther {
		t.Fatalf("a start with the issuer back, inside the wait = %d %s, want the remembered failure", rec.Code, rec.Header().Get("Location"))
	}
	clock.advance(loginBuildRetry)
	if rec := s.startFrom(t, id, "198.51.100.61:5000"); rec.Code != http.StatusFound ||
		!strings.HasPrefix(rec.Header().Get("Location"), s.op.Issuer()+"/authorize?") {
		t.Fatalf("a start with the issuer back, after the wait = %d %s, want the issuer's page", rec.Code, rec.Header().Get("Location"))
	}
}

// Forgetting a login (a write to it, its adoption of tested credentials,
// its deletion) forgets a failed build too: the next start fetches.
func TestForgettingALoginForgetsItsFailure(t *testing.T) {
	s := newOIDCFixture(t, true)
	id := s.adopted(t, "oidc")
	s.op.Down(true)
	s.freshRegistry()
	s.withClock()
	if _, fetched := s.burst(t, id, 1); fetched != 1 {
		t.Fatalf("the first start sent the issuer %d requests, want 1", fetched)
	}
	s.op.Down(false)
	s.f.hd.logins.forget(id)
	if rec := s.startFrom(t, id, "198.51.100.62:5000"); rec.Code != http.StatusFound {
		t.Fatalf("a start after forget = %d %s, want the issuer's page", rec.Code, rec.Header().Get("Location"))
	}
}

// heldPast fills the start caps of addr's address, as starts in flight
// would.
func heldPast(t *testing.T, f webFixture, addr string) {
	t.Helper()
	ip, _, _ := strings.Cut(addr, ":")
	now := time.Now()
	for i := range loginStartsPerAddress {
		if _, ok, err := f.hd.loginStarts.hold(fmt.Sprintf("held-%s-%d", ip, i), ip, now); !ok || err != nil {
			t.Fatalf("hold %d: %v %v", i, ok, err)
		}
	}
}

// Every start past a cap is refused before the provider is built: the
// issuer is sent nothing.
func TestAStartPastTheCapsFetchesNothing(t *testing.T) {
	t.Run("sign-in", func(t *testing.T) {
		s := newOIDCFixture(t, true)
		id := s.adopted(t, "okta")
		s.op.Down(true)
		s.freshRegistry()
		const addr = "198.51.100.70:5000"
		heldPast(t, s.f, addr)
		before := s.op.Served()
		landsOn(t, s.startFrom(t, id, addr), "/app/sign-in?login=locked-out")
		if n := s.op.Served() - before; n != 0 {
			t.Fatalf("a start past its address's cap sent the issuer %d requests", n)
		}
	})
	t.Run("server", func(t *testing.T) {
		s := newOIDCFixture(t, true)
		id := s.adopted(t, "okta")
		s.op.Down(true)
		s.freshRegistry()
		now := time.Now()
		for i := range loginStartsHeldMax {
			ip := fmt.Sprintf("10.%d.%d.1", i/256, i%256)
			if _, ok, err := s.f.hd.loginStarts.hold("full-"+ip, ip, now); !ok || err != nil {
				t.Fatalf("hold %d: %v %v", i, ok, err)
			}
		}
		before := s.op.Served()
		rec := s.startFrom(t, id, "198.51.100.71:5000")
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("a start with the book full = %d %s, want 503", rec.Code, rec.Body)
		}
		if n := s.op.Served() - before; n != 0 {
			t.Fatalf("a start with the book full sent the issuer %d requests", n)
		}
	})
	t.Run("device", func(t *testing.T) {
		f := newWebFixture(t, true)
		k := newOIDCKindFlow(t, f, "okta")
		k.live(t, false)
		req := newBrowserSignIn(t, k.routes(), loopbackReturn)
		k.op.Down(true)
		heldPast(t, f, browserAppAddr)
		before := k.op.Served()
		rec, _ := k.routes().deviceStart(t, k.loginID(), req.ID)
		landsOn(t, rec, "/app/sign-in?login=locked-out")
		if n := k.op.Served() - before; n != 0 {
			t.Fatalf("an app's start past its address's cap sent the issuer %d requests", n)
		}
	})
	t.Run("connect", func(t *testing.T) {
		f := newWebFixture(t, true)
		k := newOIDCKindFlow(t, f, "okta")
		k.live(t, false)
		session := f.signIn(t, false)
		k.op.Down(true)
		const addr = "198.51.100.72:5000"
		heldPast(t, f, addr)
		before := k.op.Served()
		rec := f.req(t, "POST", connectPath(k.loginID()), session, aliceConnect, from(addr))
		wantRefusal(t, "a connect past its address's cap", rec, http.StatusTooManyRequests, "locked-out")
		if n := k.op.Served() - before; n != 0 {
			t.Fatalf("a connect past its address's cap sent the issuer %d requests", n)
		}
	})
	t.Run("test", func(t *testing.T) {
		s := newLoginTestFixture(t)
		id := s.fresh(t, "okta")
		s.op.Down(true)
		const addr = "198.51.100.73:5000"
		heldPast(t, s.f, addr)
		before := s.op.Served()
		wantRefusal(t, "a test past its address's cap", s.postTest(t, s.session, id, naming(t, s.f, id, testPassword), from(addr)),
			http.StatusTooManyRequests, "locked-out")
		if n := s.op.Served() - before; n != 0 {
			t.Fatalf("a test past its address's cap sent the issuer %d requests", n)
		}
	})
}

// lockedLog is a log destination safe for concurrent writes.
type lockedLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// A live login whose issuer answers but cannot be built from (another
// issuer reported, a discovery document that does not parse) lands every start on
// provider-unavailable, and its cause is logged once when the failure is
// recorded, not once per start that reads the remembered failure.
func TestABuildThatFailsIsLoggedOnceAndUnavailable(t *testing.T) {
	for _, c := range []struct {
		name    string
		breakIt func(s oidcFixture)
		cause   string
	}{
		{"another issuer", func(s oidcFixture) { s.op.DiscoveryIssuer("https://other.example") }, "other.example"},
		{"a malformed document", func(s oidcFixture) {
			s.op.Handle("GET /.well-known/openid-configuration", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"issuer":`))
			}))
		}, "building its provider failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newOIDCFixture(t, true)
			id := s.adopted(t, "okta")
			c.breakIt(s)
			s.freshRegistry()
			s.withClock()
			var logged lockedLog
			log.SetOutput(&logged)
			t.Cleanup(func() { log.SetOutput(os.Stderr) })

			const n = 20
			for i := range n {
				wantUnavailable(t, fmt.Sprintf("start %d", i), s.startFrom(t, id, fmt.Sprintf("203.0.113.%d:5000", i+1)))
			}
			out := logged.String()
			if strings.Contains(out, "internal error") {
				t.Fatalf("a failed build logged an internal error:\n%s", out)
			}
			lines := 0
			for _, l := range strings.Split(out, "\n") {
				if strings.Contains(l, id) && strings.Contains(l, c.cause) {
					lines++
				}
			}
			if lines != 1 {
				t.Fatalf("%d starts in one retry window logged the cause %d times, want once:\n%s", n, lines, out)
			}
		})
	}
}
