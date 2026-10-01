package serve

import (
	"bufio"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"hyperdrop/servermanagement/flow"
)

func newTestServer(t *testing.T, idle time.Duration) (*Server, string, *[]flow.Input) {
	t.Helper()
	var acts []flow.Input
	var mu sync.Mutex
	assets := fstest.MapFS{"index.html": {Data: []byte("<html>page</html>")}, "static/app.js": {Data: []byte("//js")}}
	s := New(assets, func() flow.Screen { return flow.Screen{Screen: "connect"} },
		func(in flow.Input) { mu.Lock(); acts = append(acts, in); mu.Unlock() },
		Options{IdleTimeout: idle})
	u, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, u, &acts
}

func token(u string) (base, tok string) {
	parsed, _ := url.Parse(u)
	return "http://" + parsed.Host, strings.TrimPrefix(parsed.Fragment, "t=")
}

func client(t *testing.T) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, Timeout: 5 * time.Second}
}

func openSession(t *testing.T, c *http.Client, base, tok string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", base+"/session", strings.NewReader(`{"token":"`+tok+`"}`))
	req.Header.Set("Origin", base)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestTheURLBindsLoopbackAndCarriesTheTokenInTheFragment(t *testing.T) {
	_, u, _ := newTestServer(t, time.Minute)
	if !strings.HasPrefix(u, "http://127.0.0.1:") || !strings.Contains(u, "/#t=") {
		t.Fatalf("url %q", u)
	}
	base, tok := token(u)
	if len(tok) < 40 {
		t.Fatalf("token %q too short", tok)
	}
	resp, err := http.Get(base + "/")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("index: %v %v", resp, err)
	}
}

func TestStateRoutesNeedTheSessionCookie(t *testing.T) {
	_, u, _ := newTestServer(t, time.Minute)
	base, _ := token(u)
	req, _ := http.NewRequest("POST", base+"/act", strings.NewReader(`{"action":"check"}`))
	req.Header.Set("Origin", base)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 401 {
		t.Fatalf("act without a session: %d", resp.StatusCode)
	}
	resp, _ = http.Get(base + "/events")
	if resp.StatusCode != 401 {
		t.Fatalf("events without a session: %d", resp.StatusCode)
	}
}

func TestTheTokenIsAcceptedOnce(t *testing.T) {
	_, u, _ := newTestServer(t, time.Minute)
	base, tok := token(u)
	c := client(t)
	if resp := openSession(t, c, base, tok); resp.StatusCode != 204 {
		t.Fatalf("first session: %d", resp.StatusCode)
	}
	if resp := openSession(t, client(t), base, tok); resp.StatusCode != 403 {
		t.Fatalf("second session with the same token: %d", resp.StatusCode)
	}
	if resp := openSession(t, client(t), base, "wrong"); resp.StatusCode != 403 {
		t.Fatalf("wrong token: %d", resp.StatusCode)
	}
}

func TestAForeignHostOriginOrSiteIsRefusedBeforeAnyHandler(t *testing.T) {
	_, u, _ := newTestServer(t, time.Minute)
	base, tok := token(u)
	c := client(t)
	openSession(t, c, base, tok)
	cases := []struct {
		name string
		set  func(*http.Request)
	}{
		{"host", func(r *http.Request) { r.Host = "evil.example:80" }},
		{"origin", func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") }},
		{"site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }},
	}
	for _, tc := range cases {
		req, _ := http.NewRequest("POST", base+"/act", strings.NewReader(`{"action":"check"}`))
		req.Header.Set("Origin", base)
		tc.set(req)
		resp, _ := c.Do(req)
		if resp.StatusCode != 403 {
			t.Fatalf("%s: %d, want 403", tc.name, resp.StatusCode)
		}
	}
}

func TestEventsStreamTheCurrentScreenThenPushes(t *testing.T) {
	s, u, acts := newTestServer(t, time.Minute)
	base, tok := token(u)
	c := client(t)
	openSession(t, c, base, tok)
	req, _ := http.NewRequest("GET", base+"/events", nil)
	resp, err := c.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("events: %v %v", resp, err)
	}
	r := bufio.NewReader(resp.Body)
	readEvent := func() string {
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(line, "data: ") {
				return strings.TrimSpace(strings.TrimPrefix(line, "data: "))
			}
		}
	}
	if first := readEvent(); !strings.Contains(first, `"screen":"connect"`) {
		t.Fatalf("first event %q", first)
	}
	if !s.Connected() {
		t.Fatal("a page is connected")
	}
	s.Push(flow.Screen{Screen: "domain"})
	if next := readEvent(); !strings.Contains(next, `"screen":"domain"`) {
		t.Fatalf("pushed %q", next)
	}
	areq, _ := http.NewRequest("POST", base+"/act", strings.NewReader(`{"action":"check","values":{"host":"h"}}`))
	areq.Header.Set("Origin", base)
	areq.Header.Set("Sec-Fetch-Site", "same-origin")
	if aresp, _ := c.Do(areq); aresp.StatusCode != 204 {
		t.Fatalf("act: %d", aresp.StatusCode)
	}
	if len(*acts) != 1 || (*acts)[0].Action != "check" || (*acts)[0].Values["host"] != "h" {
		t.Fatalf("acts %+v", *acts)
	}
}

// With no page connected for the idle window the server tells its owner,
// who exits; a page that is connected keeps it alive.
func TestIdleFiresOnlyWithNoPage(t *testing.T) {
	var fired int
	var mu sync.Mutex
	assets := fstest.MapFS{"index.html": {Data: []byte("x")}}
	s := New(assets, func() flow.Screen { return flow.Screen{} }, func(flow.Input) {},
		Options{IdleTimeout: 100 * time.Millisecond, OnIdle: func() { mu.Lock(); fired++; mu.Unlock() }})
	u, _ := s.Start()
	defer s.Close()
	time.Sleep(250 * time.Millisecond)
	mu.Lock()
	n := fired
	mu.Unlock()
	if n != 1 {
		t.Fatalf("idle fired %d times, want once", n)
	}
	base, tok := token(u)
	c := client(t)
	openSession(t, c, base, tok)
	req, _ := http.NewRequest("GET", base+"/events", nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	time.Sleep(250 * time.Millisecond)
	mu.Lock()
	n = fired
	mu.Unlock()
	if n != 1 {
		t.Fatalf("idle fired while a page was connected: %d", n)
	}
}

// A page that has fallen behind still ends on the newest screen: pushes
// replace the pending one rather than being dropped.
func TestPushKeepsTheNewestScreen(t *testing.T) {
	s, _, _ := newTestServer(t, time.Minute)
	ch := make(chan flow.Screen, 1)
	s.mu.Lock()
	s.pages[ch] = struct{}{}
	s.mu.Unlock()
	for i := 0; i < 40; i++ {
		s.Push(flow.Screen{Screen: "s" + strconv.Itoa(i)})
	}
	if got := (<-ch).Screen; got != "s39" {
		t.Fatalf("read %q, want the last pushed", got)
	}
	select {
	case sc := <-ch:
		t.Fatalf("a stale screen is still queued: %q", sc.Screen)
	default:
	}
}

func idleServer(t *testing.T, timeout time.Duration, busy func() bool) (*Server, string, func() int) {
	t.Helper()
	var fired int
	var mu sync.Mutex
	assets := fstest.MapFS{"index.html": {Data: []byte("x")}}
	s := New(assets, func() flow.Screen { return flow.Screen{} }, func(flow.Input) {},
		Options{IdleTimeout: timeout, OnIdle: func() { mu.Lock(); fired++; mu.Unlock() }, Busy: busy})
	u, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, u, func() int { mu.Lock(); defer mu.Unlock(); return fired }
}

// An install in progress keeps the wizard up with no page connected; once
// it ends the idle window starts over.
func TestIdleDoesNotFireWhileBusy(t *testing.T) {
	var busy atomic.Bool
	busy.Store(true)
	_, _, fired := idleServer(t, 80*time.Millisecond, busy.Load)
	time.Sleep(300 * time.Millisecond)
	if n := fired(); n != 0 {
		t.Fatalf("idle fired %d times while busy", n)
	}
	busy.Store(false)
	time.Sleep(300 * time.Millisecond)
	if n := fired(); n != 1 {
		t.Fatalf("idle fired %d times after the install, want once", n)
	}
}

// A page that connects and leaves between two ticks still re-arms the idle
// rule, so the next idle stretch fires again.
func TestAConnectBetweenTicksRearmsIdle(t *testing.T) {
	timeout := 200 * time.Millisecond
	_, u, fired := idleServer(t, timeout, nil)
	time.Sleep(timeout + 2*timeout/4)
	if n := fired(); n != 1 {
		t.Fatalf("idle fired %d times, want once", n)
	}
	base, tok := token(u)
	c := client(t)
	openSession(t, c, base, tok)
	resp, err := c.Get(base + "/events")
	if err != nil {
		t.Fatal(err)
	}
	bufio.NewReader(resp.Body).ReadString('\n')
	resp.Body.Close()
	time.Sleep(2 * timeout)
	if n := fired(); n != 2 {
		t.Fatalf("idle fired %d times after a brief connect, want twice", n)
	}
}

// A screen pushed right before Close still reaches the page: the flow's
// finished screen is the last one, and the page only says the run is over
// when it saw it.
func TestCloseDeliversTheScreenPushedBeforeIt(t *testing.T) {
	for i := 0; i < 20; i++ {
		s, u, _ := newTestServer(t, time.Minute)
		base, tok := token(u)
		c := client(t)
		openSession(t, c, base, tok)
		req, _ := http.NewRequest("GET", base+"/events", nil)
		resp, err := c.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("events: %v %v", resp, err)
		}
		r := bufio.NewReader(resp.Body)
		if line, err := r.ReadString('\n'); err != nil || !strings.Contains(line, `"screen":"connect"`) {
			t.Fatalf("first %q %v", line, err)
		}
		s.Push(flow.Screen{Screen: "done", Finished: true})
		s.Close()
		var got string
		for {
			line, err := r.ReadString('\n')
			if strings.HasPrefix(line, "data: ") {
				got = line
			}
			if err != nil {
				break
			}
		}
		if !strings.Contains(got, `"finished":true`) {
			t.Fatalf("run %d: the stream ended without the finished screen, last %q", i, got)
		}
		resp.Body.Close()
	}
}

// A reopened window gets a fresh one-time token: the new token opens a
// session once, the spent one stays spent, and the page already open keeps
// its session.
func TestReissueMintsAFreshTokenAndKeepsTheOpenSession(t *testing.T) {
	s, u, _ := newTestServer(t, time.Minute)
	base, tok := token(u)
	first := client(t)
	if resp := openSession(t, first, base, tok); resp.StatusCode != 204 {
		t.Fatalf("first session: %d", resp.StatusCode)
	}

	again := s.Reissue()
	againBase, againTok := token(again)
	if againBase != base || againTok == "" || againTok == tok || !strings.Contains(again, "/#t=") {
		t.Fatalf("reissued url %q from %q", again, u)
	}
	if resp := openSession(t, client(t), base, tok); resp.StatusCode != 403 {
		t.Fatalf("the spent token after a reissue: %d", resp.StatusCode)
	}
	second := client(t)
	if resp := openSession(t, second, base, againTok); resp.StatusCode != 204 {
		t.Fatalf("the reissued token: %d", resp.StatusCode)
	}
	if resp := openSession(t, client(t), base, againTok); resp.StatusCode != 403 {
		t.Fatalf("the reissued token twice: %d", resp.StatusCode)
	}
	for name, c := range map[string]*http.Client{"first": first, "second": second} {
		req, _ := http.NewRequest("POST", base+"/act", strings.NewReader(`{"action":"check"}`))
		req.Header.Set("Origin", base)
		resp, err := c.Do(req)
		if err != nil || resp.StatusCode != 204 {
			t.Fatalf("%s window's session after the reissue: %v %v", name, resp, err)
		}
	}
}

// A token reissued before the first one was exchanged replaces it.
func TestReissueSpendsAnUnusedToken(t *testing.T) {
	s, u, _ := newTestServer(t, time.Minute)
	base, tok := token(u)
	_, againTok := token(s.Reissue())
	if resp := openSession(t, client(t), base, tok); resp.StatusCode != 403 {
		t.Fatalf("the replaced token: %d", resp.StatusCode)
	}
	if resp := openSession(t, client(t), base, againTok); resp.StatusCode != 204 {
		t.Fatalf("the reissued token: %d", resp.StatusCode)
	}
}

// Two pages on two loopback ports share one browser's cookies, which are
// not isolated by port: each page's session cookie is named for its port,
// so opening the second never replaces the first page's session.
func TestTwoPagesOnTwoPortsKeepTheirOwnSessions(t *testing.T) {
	_, u1, acts1 := newTestServer(t, time.Minute)
	_, u2, acts2 := newTestServer(t, time.Minute)
	base1, tok1 := token(u1)
	base2, tok2 := token(u2)
	c := client(t)
	if resp := openSession(t, c, base1, tok1); resp.StatusCode != 204 {
		t.Fatalf("first page's session: %d", resp.StatusCode)
	}
	if resp := openSession(t, c, base2, tok2); resp.StatusCode != 204 {
		t.Fatalf("second page's session: %d", resp.StatusCode)
	}
	for _, base := range []string{base1, base2} {
		req, _ := http.NewRequest("POST", base+"/act", strings.NewReader(`{"action":"check"}`))
		req.Header.Set("Origin", base)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 204 {
			t.Fatalf("act on %s after both sessions opened: %d", base, resp.StatusCode)
		}
	}
	if len(*acts1) != 1 || len(*acts2) != 1 {
		t.Fatalf("acts %d and %d, want 1 each", len(*acts1), len(*acts2))
	}
}
