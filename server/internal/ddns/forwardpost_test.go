package ddns

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"hyperdrop/server/internal/forward"
)

// oldFreeRig is a server on share.example.com whose old address is the
// free name alice.hyperdrop.link, with a clock and an observed address the
// test moves.
func oldFreeRig(t *testing.T) (r *forwardRig, names *fakeNames, now *time.Time, addr *string) {
	t.Helper()
	r, names = freeRig(t)
	clock := time.Unix(1_800_000_000, 0)
	observed := "203.0.113.7"
	r.u.Now = func() time.Time { return clock }
	r.u.addr = func(context.Context) (string, bool) { return observed, observed != "" }
	r.set(t, "share.example.com")
	// The first tick's heartbeat is due: the entry was last updated long
	// before the test's clock.
	if err := r.u.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	names.forget()
	return r, names, &clock, &observed
}

func TestTheOldFreeNameFollowsAMovedAddress(t *testing.T) {
	r, names, now, addr := oldFreeRig(t)
	*now = now.Add(TickInterval)
	if err := r.u.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := names.seen(); got != nil {
		t.Fatalf("an unchanged address posted: %v", got)
	}
	*addr = "203.0.113.99"
	*now = now.Add(TickInterval)
	if err := r.u.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := names.seen(); !reflect.DeepEqual(got, []string{"/v1/update tok-alice"}) {
		t.Fatalf("calls = %v", got)
	}
	e, _ := r.fwd.Get("alice.hyperdrop.link")
	if e.LastProbe != "203.0.113.99" || e.LastUpdate != now.Unix() || e.State != forward.StateForwarding {
		t.Fatalf("entry = %+v", e)
	}
	// And the heartbeat, with the address unchanged.
	names.forget()
	*now = now.Add(Heartbeat)
	_ = r.u.Tick(context.Background())
	if got := names.seen(); !reflect.DeepEqual(got, []string{"/v1/update tok-alice"}) {
		t.Fatalf("heartbeat calls = %v", got)
	}
}

func TestARecipeAndAnOldFreeNameTickInOneLoop(t *testing.T) {
	r, names, now, addr := oldFreeRig(t)
	var requests atomic.Int64
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer provider.Close()
	r.u.RecipeHTTP = provider.Client()
	cfg := HTTPConfig{Mode: "custom", Domain: "share.example.com",
		Requests: []HTTPRequest{{Method: "PUT", URL: provider.URL + "/a", SuccessJSON: map[string]any{"success": true}}}}
	if err := r.u.ConfigureHTTP(cfg); err != nil {
		t.Fatalf("a recipe beside an old free name was refused: %v", err)
	}
	*addr = "203.0.113.50"
	*now = now.Add(TickInterval)
	_ = r.u.Tick(context.Background())
	if requests.Load() == 0 {
		t.Fatal("the recipe never ran")
	}
	if got := names.seen(); !reflect.DeepEqual(got, []string{"/v1/update tok-alice"}) {
		t.Fatalf("calls = %v", got)
	}
}

func TestATokenTheRegistryForgotEndsTheOldAddressForGood(t *testing.T) {
	r, names, now, addr := oldFreeRig(t)
	names.mu.Lock()
	names.refused["tok-alice"] = true
	names.mu.Unlock()
	*addr = "203.0.113.99"
	*now = now.Add(TickInterval)
	if err := r.u.Tick(context.Background()); err != nil {
		t.Fatalf("the old name's end failed the tick: %v", err)
	}
	if _, ok := r.fwd.Get("alice.hyperdrop.link"); ok {
		t.Fatal("the entry stayed")
	}
	if !reflect.DeepEqual(r.ended, []string{"alice.hyperdrop.link"}) || r.fwd.Releasing() != nil {
		t.Fatalf("ended %v, releasing %v", r.ended, r.fwd.Releasing())
	}
	names.forget()
	for range 5 {
		*addr += "0"
		*now = now.Add(Heartbeat)
		_ = r.u.Tick(context.Background())
	}
	if got := names.seen(); got != nil {
		t.Fatalf("retried after the end: %v", got)
	}
	if r.u.forwardsWatched() {
		t.Fatal("the loop still has an old free name to watch")
	}
}

func TestAFailingOldNameBacksOffOnItsOwn(t *testing.T) {
	r, names, now, addr := oldFreeRig(t)
	names.mu.Lock()
	names.down = true
	names.mu.Unlock()
	*addr = "203.0.113.99"
	*now = now.Add(TickInterval)
	if err := r.u.Tick(context.Background()); err != nil {
		t.Fatalf("the old name's failure failed the tick: %v", err)
	}
	e, _ := r.fwd.Get("alice.hyperdrop.link")
	if e.State != forward.StateFailing || e.Detail == "" || e.Failures != 1 || e.RetryAt != now.Add(TickInterval).Unix() {
		t.Fatalf("entry = %+v", e)
	}
	if r.u.failStreak != 0 || !r.u.backoffUntil.IsZero() {
		t.Fatalf("the slot's backoff moved: streak %d, until %v", r.u.failStreak, r.u.backoffUntil)
	}
	if c := r.store.Snapshot().Connectivity; c.Alert || c.IncidentAt != 0 {
		t.Fatalf("the current address's status carries the old name's failure: %+v", c)
	}
	// Inside the backoff nothing is sent; after it the post goes through
	// and the entry forwards again.
	names.forget()
	*now = now.Add(time.Minute)
	_ = r.u.Tick(context.Background())
	if got := names.seen(); got != nil {
		t.Fatalf("posted inside the backoff: %v", got)
	}
	names.mu.Lock()
	names.down = false
	names.mu.Unlock()
	*now = now.Add(TickInterval)
	_ = r.u.Tick(context.Background())
	e, _ = r.fwd.Get("alice.hyperdrop.link")
	if e.State != forward.StateForwarding || e.Failures != 0 || e.LastError != "" || e.LastProbe != "203.0.113.99" {
		t.Fatalf("entry after recovery = %+v", e)
	}
}

func TestAnOwedDisconnectIsWorkedOffByTheLoop(t *testing.T) {
	r, names, now, _ := oldFreeRig(t)
	names.mu.Lock()
	names.down = true
	names.mu.Unlock()
	r.set(t, "next.example.com")
	if got := r.fwd.Releasing(); len(got) != 1 {
		t.Fatalf("releasing = %v", got)
	}
	*now = now.Add(TickInterval)
	_ = r.u.Tick(context.Background())
	if got := r.fwd.Releasing(); len(got) != 1 {
		t.Fatalf("an unanswered disconnect was dropped: %v", got)
	}
	names.mu.Lock()
	names.down = false
	names.mu.Unlock()
	names.forget()
	*now = now.Add(TickInterval)
	_ = r.u.Tick(context.Background())
	if got := names.seen(); !reflect.DeepEqual(got, []string{"/v1/name tok-alice"}) {
		t.Fatalf("calls = %v", got)
	}
	if r.fwd.Releasing() != nil || r.u.forwardsWatched() {
		t.Fatalf("releasing = %v", r.fwd.Releasing())
	}
}

// An old own domain gives the loop nothing to do: the server stays
// unwatched and its ticks reach neither the names service nor a resolver.
func TestAnOldOwnDomainSendsNothingOnTheSchedule(t *testing.T) {
	lookups := countLookups(t)
	names, srv := newFakeNames(t)
	r := wire(t, t.TempDir(), srv)
	var observed atomic.Int64
	r.u.addr = func(context.Context) (string, bool) { observed.Add(1); return "203.0.113.7", true }
	now := time.Unix(1_800_000_000, 0)
	r.u.Now = func() time.Time { return now }
	r.set(t, "a.example.com")
	r.set(t, "b.example.com")
	tickSeveral(t, r.u, &now, 3)
	if observed.Load() != 0 || lookups.Load() != 0 || names.seen() != nil {
		t.Fatalf("observed %d, lookups %d, calls %v", observed.Load(), lookups.Load(), names.seen())
	}
}
