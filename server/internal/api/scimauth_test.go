package api

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/scim"
)

// The token is the only way in: no header, another scheme, another token,
// the token with a byte changed, a HyperDrop token and a web session are
// each 401 and write nothing; the token as a bearer token, its scheme in
// any case, or bare, is served, with no X-HyperDrop-Client.
func TestTheTokenIsTheOnlyWayIn(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	x := scimFixOn(t, f.h, f.hd, f.db, f.host())
	changed := []byte(x.token)
	changed[len(changed)-1] ^= 1
	session, err := f.db.MintWebSession("alice", "browser", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for what, edit := range map[string]func(*http.Request){
		"no header":            authorization(""),
		"Basic":                authorization("Basic " + x.token),
		"another token":        authorization("Bearer " + newSCIMToken(t)),
		"a byte changed":       authorization("Bearer " + string(changed)),
		"bare, a byte changed": authorization(string(changed)),
		"bare, no prefix":      authorization(strings.TrimPrefix(x.token, scimTokenPrefix)),
		"Bearer alone":         authorization("Bearer"),
		"a HyperDrop token":    authorization("Bearer " + f.aliceDevice),
		"a web session": func(r *http.Request) {
			r.Header.Del("Authorization")
			r.AddCookie(&http.Cookie{Name: webCookie, Value: session})
		},
	} {
		rec := x.req(t, "POST", "/scim/v2/Users", userBody("ann@example.com", "s-ann", "", true), edit)
		wantSCIMError(t, what, rec, 401, "")
		if rec.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("%s: no WWW-Authenticate", what)
		}
	}
	if n := x.users(t); n != 0 {
		t.Fatalf("the refused requests wrote %d rows", n)
	}
	wantSCIM(t, "bearer in lower case", x.req(t, "GET", "/scim/v2/Users", "", authorization("bearer "+x.token)), 200)
	wantSCIM(t, "BEARER", x.req(t, "GET", "/scim/v2/Users", "", authorization("BEARER "+x.token)), 200)
	wantSCIM(t, "bare", x.req(t, "GET", "/scim/v2/Users", "", authorization(x.token)), 200)
	rec := x.req(t, "GET", "/scim/v2/Users", "")
	wantSCIM(t, "no X-HyperDrop-Client", rec, 200)
	if x.req(t, "GET", "/scim/v2/Users", "").Header().Get("X-HyperDrop-Client") != "" {
		t.Fatal("the answer names a client")
	}
}

// scimKey is the lockout key a SCIM request from addr counts its guesses under.
func scimKey(addr string) string {
	host, _, _ := net.SplitHostPort(addr)
	return scimGuessPrefix + addrKey(host)
}

// Ten wrong tokens from one address, sent as bearer tokens, bare and
// missing, lock it out: a wrong or missing token from it is still 401, and
// the right token, compared all the same, is served, as a bearer token and
// bare. Being served does not clear the count. Another address is served.
func TestGuessesLockTheAddressOut(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	for i := range pwFailLimit {
		wrong := "Bearer " + newSCIMToken(t)
		switch i % 3 {
		case 1:
			wrong = newSCIMToken(t)
		case 2:
			wrong = ""
		}
		wantSCIMError(t, "a wrong token", x.req(t, "GET", "/scim/v2/Users", "", authorization(wrong)), 401, "")
	}
	if !x.hd.limits.login.blocked(scimKey(scimAddr), x.clock.now()) {
		t.Fatal("ten wrong tokens did not lock the address out")
	}
	wantSCIM(t, "the right token, locked out", x.req(t, "GET", "/scim/v2/Users", ""), 200)
	wantSCIM(t, "the right token bare, locked out", x.req(t, "GET", "/scim/v2/Users", "", authorization(x.token)), 200)
	wantSCIMError(t, "a wrong token, locked out", x.req(t, "GET", "/scim/v2/Users", "", authorization("Bearer "+newSCIMToken(t))), 401, "")
	wantSCIMError(t, "a wrong bare token, locked out", x.req(t, "GET", "/scim/v2/Users", "", authorization(newSCIMToken(t))), 401, "")
	wantSCIMError(t, "no token, locked out", x.req(t, "GET", "/scim/v2/Users", "", authorization("")), 401, "")
	if !x.hd.limits.login.blocked(scimKey(scimAddr), x.clock.now()) {
		t.Fatal("being served cleared the lockout")
	}
	wantSCIM(t, "another address", x.req(t, "GET", "/scim/v2/Users", "", fromAddress("192.0.2.99:4000")), 200)
}

// Nine wrong tokens leave an address one guess, and twenty requests with
// the right token from it at once are each served or rate limited, never
// 401: the right token holds no guess while it is served.
func TestConcurrentRightTokensAreNeverRefused(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	for range pwFailLimit - 1 {
		wantSCIMError(t, "a wrong token", x.req(t, "GET", "/scim/v2/Users", "", authorization("Bearer "+newSCIMToken(t))), 401, "")
	}
	held := &holdingSCIMStore{scimStore: x.hd.scimStore, entered: make(chan struct{}), release: make(chan struct{})}
	x.hd.scimStore = held
	const n = 20
	codes := make(chan *httptest.ResponseRecorder, n)
	for range n {
		go func() { codes <- x.req(t, "GET", "/scim/v2/Users", "") }()
	}
	var answered []*httptest.ResponseRecorder
	for inside := 0; inside+len(answered) < n; {
		select {
		case <-held.entered:
			inside++
		case rec := <-codes:
			answered = append(answered, rec)
		}
	}
	close(held.release)
	for len(answered) < n {
		answered = append(answered, <-codes)
	}
	for i, rec := range answered {
		if rec.Code != http.StatusOK && rec.Code != http.StatusTooManyRequests {
			t.Errorf("request %d: %d %s", i, rec.Code, rec.Body)
		}
	}
}

// holdingSCIMStore holds every list inside the store until release closes,
// saying so on entered first.
type holdingSCIMStore struct {
	scimStore
	entered, release chan struct{}
}

func (s *holdingSCIMStore) SCIMUsers(providerID string, f metadb.SCIMFilter, start, count int) ([]metadb.SCIMUser, int, error) {
	s.entered <- struct{}{}
	<-s.release
	return s.scimStore.SCIMUsers(providerID, f, start, count)
}

// An administrator who rotates the token while the provider still sends the
// old one: the old one locks its address out, the current one is served
// from it all the same, and the mint forgets the lockout; the old one is
// refused after it.
func TestAMintForgetsTheLockout(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	old := x.token
	x.token = x.mint(t)
	for range pwFailLimit {
		wantSCIMError(t, "the old token", x.req(t, "GET", "/scim/v2/Users", "", authorization("Bearer "+old)), 401, "")
	}
	if !x.hd.limits.login.blocked(scimKey(scimAddr), x.clock.now()) {
		t.Fatal("the old token did not lock the address out")
	}
	wantSCIM(t, "the current token, locked out", x.req(t, "GET", "/scim/v2/Users", ""), 200)
	x.token = x.mint(t)
	if x.hd.limits.login.blocked(scimKey(scimAddr), x.clock.now()) {
		t.Fatal("the mint kept the lockout")
	}
	wantSCIM(t, "the new token", x.req(t, "GET", "/scim/v2/Users", ""), 200)
	wantSCIMError(t, "the old token after the mint", x.req(t, "GET", "/scim/v2/Users", "", authorization("Bearer "+old)), 401, "")
}

// Retry-After is the wait rounded up to whole seconds: a token refilled
// every 1.4 seconds says 2.
func TestRetryAfterRoundsUp(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	x.hd.scimRate = newTokenLimiter(1, 3600/1.4)
	wantSCIM(t, "the first", x.req(t, "GET", "/scim/v2/Users", ""), 200)
	rec := x.req(t, "GET", "/scim/v2/Users", "")
	wantSCIMError(t, "the second", rec, 429, "")
	if got := rec.Header().Get("Retry-After"); got != "2" {
		t.Fatalf("Retry-After %q, want 2", got)
	}
}

// A token is served 20 requests at one instant; past them each request
// waits for its token, the 21st 50 ms, the 40th a second, and the 41st,
// which would wait longer than a second, is 429 with Retry-After at once.
// A second later the bucket serves again.
func TestTheRate(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	served := f.hd.scimRate
	x := scimFixOn(t, f.h, f.hd, f.db, f.host())
	f.hd.scimRate = served
	var waits []time.Duration
	f.hd.scimWait = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	for i := range 2 * scimRateDefault {
		wantSCIM(t, "request "+strconv.Itoa(i+1), x.req(t, "GET", "/scim/v2/Users", ""), 200)
	}
	if len(waits) != scimRateDefault || waits[0] != 50*time.Millisecond || waits[len(waits)-1] != time.Second {
		t.Fatalf("waits %v, want %d from 50ms to 1s", waits, scimRateDefault)
	}
	rec := x.req(t, "GET", "/scim/v2/Users", "")
	wantSCIMError(t, "the 41st", rec, 429, "")
	if got := rec.Header().Get("Retry-After"); got != "2" {
		t.Fatalf("Retry-After %q", got)
	}
	if len(waits) != scimRateDefault {
		t.Fatalf("the refused request waited: %v", waits)
	}
	x.clock.add(3 * time.Second)
	wantSCIM(t, "later", x.req(t, "GET", "/scim/v2/Users", ""), 200)
}

// A provider that sends one request at a time, as fast as it is answered,
// is paced at the rate and never refused: 60 requests back to back are 60
// answers, the last 40 each after a wait of 50 ms.
func TestASerialClientIsPacedNotRefused(t *testing.T) {
	t.Parallel()
	f := newWebFixture(t, true)
	served := f.hd.scimRate
	x := scimFixOn(t, f.h, f.hd, f.db, f.host())
	f.hd.scimRate = served
	start := x.clock.now()
	f.hd.scimWait = func(_ context.Context, d time.Duration) error {
		x.clock.add(d)
		return nil
	}
	for i := range 60 {
		wantSCIM(t, "request "+strconv.Itoa(i+1), x.req(t, "GET", "/scim/v2/Users", ""), 200)
	}
	if took := x.clock.now().Sub(start); took < 1900*time.Millisecond || took > 2100*time.Millisecond {
		t.Fatalf("60 requests took %v, want about 2s", took)
	}
}

// At most scimWaitersMax requests wait for one login's token at a time: the
// next is 429 at once, and every waiter is served once its token is due.
// A waiter whose request ends stops waiting, is not served, and gives its
// place and its token back.
func TestTheWaitersAreBounded(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	// One token at once, refilled every millisecond: the cap on waiters,
	// not the second, is what refuses here.
	x.hd.scimRate = newTokenLimiter(1, 1000*3600)
	release := make(chan struct{})
	waiting := make(chan struct{}, 64)
	x.hd.scimWait = func(ctx context.Context, d time.Duration) error {
		waiting <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	wantSCIM(t, "the burst", x.req(t, "GET", "/scim/v2/Users", ""), 200)

	ctx, cancel := context.WithCancel(context.Background())
	gone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		gone <- x.req(t, "GET", "/scim/v2/Users", "", func(r *http.Request) { *r = *r.WithContext(ctx) })
	}()
	<-waiting
	cancel()
	rec := <-gone
	if rec.Body.Len() != 0 {
		t.Fatalf("the cancelled request was answered %d %s", rec.Code, rec.Body)
	}

	answers := make(chan *httptest.ResponseRecorder, scimWaitersMax)
	for range scimWaitersMax {
		go func() { answers <- x.req(t, "GET", "/scim/v2/Users", "") }()
	}
	for range scimWaitersMax {
		<-waiting
	}
	refused := x.req(t, "GET", "/scim/v2/Users", "")
	wantSCIMError(t, "a waiter past the cap", refused, 429, "")
	if refused.Header().Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	close(release)
	for i := range scimWaitersMax {
		wantSCIM(t, "waiter "+strconv.Itoa(i+1), <-answers, 200)
	}
}

// A body past scim.MaxBody is 413 in SCIM's shape and writes nothing.
func TestABodyPastTheLimit(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	body := userBody("ann@example.com", "s-ann", "", true)
	body += strings.Repeat(" ", scim.MaxBody+1-len(body))
	wantSCIMError(t, "a body past the limit", x.req(t, "POST", "/scim/v2/Users", body), 413, "")
	if n := x.users(t); n != 0 {
		t.Fatalf("%d rows", n)
	}
	wantSCIM(t, "a body at the limit", x.req(t, "POST", "/scim/v2/Users", body[:scim.MaxBody]), 201)
}

// A presented token longer than scimTokenMax bytes, as a bearer token or
// bare, is 401 and a wrong guess, refused before the token held is read;
// one of exactly scimTokenMax bytes is compared.
func TestAnOverlongTokenIsAWrongGuess(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	long := scimTokenPrefix + strings.Repeat("a", scimTokenMax+1-len(scimTokenPrefix))
	read := x.store.named("holder")
	wantSCIMError(t, "an overlong bearer token", x.req(t, "GET", "/scim/v2/Users", "", authorization("Bearer "+long)), 401, "")
	wantSCIMError(t, "an overlong bare token", x.req(t, "GET", "/scim/v2/Users", "", authorization(long)), 401, "")
	if got := x.store.named("holder"); got != read {
		t.Fatalf("an overlong token read the token held %d times", got-read)
	}
	if left := x.hd.limits.login.left(scimKey(scimAddr), x.clock.now()); left != pwFailLimit-2 {
		t.Fatalf("%d guesses left after two overlong tokens, want %d", left, pwFailLimit-2)
	}
	wantSCIMError(t, "a token at the bound", x.req(t, "GET", "/scim/v2/Users", "", authorization("Bearer "+long[:scimTokenMax])), 401, "")
	if got := x.store.named("holder"); got != read+1 {
		t.Fatalf("a token at the bound read the token held %d times, want 1", got-read)
	}
}

// waitingOf is the reservations of key in l still counted as waiting, and
// whether l keeps a bucket for key.
func waitingOf(l *createLimiter, key string) (waiting int, kept bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.byUser[key]
	if b == nil {
		return 0, false
	}
	return b.waiting, true
}

// A reservation whose wait rounds down to 0 ns is still one that waits: its
// release is handed back with it, releasing it leaves nobody counted as
// waiting, and the bucket is pruned once it has refilled.
func TestAZeroWaitIsReleased(t *testing.T) {
	t.Parallel()
	// One token at once, refilled every tenth of a nanosecond: the token
	// taken ahead of the refill is due in less than a nanosecond.
	l := newTokenLimiter(1, 1e10*3600)
	now := time.Now()
	if wait, release, _, ok := l.reserve("p", now, scimWaitMax, scimWaitersMax); !ok || wait != 0 || release != nil {
		t.Fatalf("the burst: wait %v, release %v, ok %v", wait, release != nil, ok)
	}
	wait, release, _, ok := l.reserve("p", now, scimWaitMax, scimWaitersMax)
	if !ok || wait != 0 || release == nil {
		t.Fatalf("past the burst: wait %v, release %v, ok %v; want a 0 ns wait to release", wait, release != nil, ok)
	}
	if n, _ := waitingOf(l, "p"); n != 1 {
		t.Fatalf("%d waiting before the release", n)
	}
	release(true)
	if n, _ := waitingOf(l, "p"); n != 0 {
		t.Fatalf("%d waiting after the release", n)
	}
	if _, _, _, ok := l.reserve("q", now.Add(2*time.Hour), scimWaitMax, scimWaitersMax); !ok {
		t.Fatal("another key refused")
	}
	if _, kept := waitingOf(l, "p"); kept {
		t.Fatal("the refilled bucket was not pruned")
	}
}

// The endpoint releases every reservation that waits, a 0 ns one included:
// after the requests are answered nobody is counted as waiting.
func TestTheEndpointReleasesAZeroWait(t *testing.T) {
	t.Parallel()
	x := newSCIMFix(t)
	x.hd.scimRate = newTokenLimiter(1, 1e10*3600)
	for i := range 3 {
		wantSCIM(t, "request "+strconv.Itoa(i+1), x.req(t, "GET", "/scim/v2/Users", ""), 200)
	}
	if n, kept := waitingOf(x.hd.scimRate, x.id); !kept || n != 0 {
		t.Fatalf("%d counted as waiting (bucket kept %v), want 0", n, kept)
	}
}
