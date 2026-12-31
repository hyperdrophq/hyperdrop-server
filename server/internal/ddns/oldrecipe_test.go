package ddns

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// recipeProvider is a DNS provider a recipe updates: it records each
// request's domain and address, and refuses while down.
type recipeProvider struct {
	srv  *httptest.Server
	mu   sync.Mutex
	got  []string
	down bool
}

func newRecipeProvider(t *testing.T) *recipeProvider {
	t.Helper()
	p := &recipeProvider{}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var sent struct{ Domain, IP string }
		_ = json.Unmarshal(body, &sent)
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.down {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		p.got = append(p.got, sent.Domain+" "+sent.IP)
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *recipeProvider) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.got
	p.got = nil
	return out
}

func (p *recipeProvider) setDown(down bool) {
	p.mu.Lock()
	p.down = down
	p.mu.Unlock()
}

func (p *recipeProvider) recipe(domain string) HTTPConfig {
	return HTTPConfig{Mode: "custom", Domain: domain, Secrets: map[string]string{"token": "secret-" + domain},
		Requests: []HTTPRequest{{Method: "PUT", URL: p.srv.URL + "/records",
			Headers:     map[string]string{"Authorization": "Bearer {{.token}}"},
			Body:        `{"domain":"{{.domain}}","ip":"{{.ipv4}}"}`,
			SuccessJSON: map[string]any{"success": true}}}}
}

// oldRecipeRig is a server on a.example.com with a recipe that published
// 203.0.113.7, then moved to b.example.com, which has none.
func oldRecipeRig(t *testing.T) (r *forwardRig, p *recipeProvider, now *time.Time, addr *string) {
	t.Helper()
	r = wire(t, t.TempDir(), nil)
	p = newRecipeProvider(t)
	clock := time.Unix(1_800_000_000, 0)
	observed := "203.0.113.7"
	r.u.Now = func() time.Time { return clock }
	r.u.addr = func(context.Context) (string, bool) { return observed, observed != "" }
	r.u.RecipeHTTP = p.srv.Client()
	r.u.ProbeHost = func(_ context.Context, host, _ string, _ []byte) HostStatus {
		return HostStatus{Host: host, DNS: "current", HTTPS: "valid"}
	}
	r.set(t, "a.example.com")
	if err := r.u.ConfigureHTTP(p.recipe("a.example.com")); err != nil {
		t.Fatal(err)
	}
	if err := r.u.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := p.seen(); !reflect.DeepEqual(got, []string{"a.example.com 203.0.113.7"}) {
		t.Fatalf("the first publication = %v", got)
	}
	r.set(t, "b.example.com")
	return r, p, &clock, &observed
}

func TestALeftOwnDomainTakesItsRecipeWithIt(t *testing.T) {
	r, _, _, _ := oldRecipeRig(t)
	if st := r.store.Snapshot(); st.Custom != nil || st.Connectivity.Mode != "" {
		t.Fatalf("the slot still runs the recipe: %+v", st.Custom)
	}
	e, ok := r.fwd.Get("a.example.com")
	if !ok || !e.Recipes() || e.LastProbe != "203.0.113.7" || e.LastUpdate == 0 {
		t.Fatalf("entry = %+v", e)
	}
	if c := entryRecipe(e); c == nil || c.Secrets["token"] != "secret-a.example.com" {
		t.Fatalf("the kept recipe = %+v", c)
	}
}

func TestTheOldOwnDomainFollowsAMovedAddress(t *testing.T) {
	r, p, now, addr := oldRecipeRig(t)
	kicked := 0
	r.u.ForwardPublished = func(string) { kicked++ }
	*now = now.Add(TickInterval)
	_ = r.u.Tick(context.Background())
	if got := p.seen(); got != nil {
		t.Fatalf("an unchanged address ran the old recipe: %v", got)
	}
	*addr = "203.0.113.50"
	*now = now.Add(TickInterval)
	_ = r.u.Tick(context.Background())
	if got := p.seen(); !reflect.DeepEqual(got, []string{"a.example.com 203.0.113.50"}) {
		t.Fatalf("after the move: %v", got)
	}
	if e, _ := r.fwd.Get("a.example.com"); e.LastProbe != "203.0.113.50" || e.LastError != "" {
		t.Fatalf("entry = %+v", e)
	}
	if kicked != 1 {
		t.Fatalf("the certificate check was asked %d times", kicked)
	}
	for _, ev := range r.store.Snapshot().Connectivity.Events {
		if ev.Kind == "request-succeeded" && ev.At > now.Add(-TickInterval).Unix() {
			t.Fatalf("the old recipe wrote the current address's activity: %+v", ev)
		}
	}
	// Twelve hours on, the old domain's records are written again.
	*now = now.Add(Heartbeat)
	_ = r.u.Tick(context.Background())
	if got := p.seen(); !reflect.DeepEqual(got, []string{"a.example.com 203.0.113.50"}) {
		t.Fatalf("the reconcile = %v", got)
	}
}

// The old domain publishes what the current domain's recipe published, not
// the raw observation.
func TestTheOldOwnDomainPublishesTheCurrentRecipesAddress(t *testing.T) {
	r, p, now, addr := oldRecipeRig(t)
	if err := r.u.ConfigureHTTP(p.recipe("b.example.com")); err != nil {
		t.Fatal(err)
	}
	*addr = "203.0.113.60"
	*now = now.Add(TickInterval)
	_ = r.u.Tick(context.Background())
	got := p.seen()
	want := []string{"b.example.com 203.0.113.60", "a.example.com 203.0.113.60"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

func TestStopForwardingEndsTheOldRecipe(t *testing.T) {
	r, p, now, addr := oldRecipeRig(t)
	if err := r.u.EndForward(context.Background(), "a.example.com"); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		*addr += "1"
		*now = now.Add(Heartbeat)
		_ = r.u.Tick(context.Background())
	}
	if got := p.seen(); got != nil {
		t.Fatalf("the ended recipe ran: %v", got)
	}
	if r.u.forwardsWatched() {
		t.Fatal("the loop still has the old recipe to run")
	}
}

func TestANewerMoveDropsTheOldRecipe(t *testing.T) {
	r, p, now, addr := oldRecipeRig(t)
	r.set(t, "c.example.com")
	if got := r.old(); !reflect.DeepEqual(got, []string{"b.example.com"}) {
		t.Fatalf("old = %v", got)
	}
	*addr = "203.0.113.70"
	*now = now.Add(Heartbeat)
	_ = r.u.Tick(context.Background())
	if got := p.seen(); got != nil {
		t.Fatalf("the dropped recipe ran: %v", got)
	}
}

func TestMovingBackReturnsTheRecipeToTheSlot(t *testing.T) {
	r, p, now, addr := oldRecipeRig(t)
	if err := r.u.ConfigureHTTP(p.recipe("b.example.com")); err != nil {
		t.Fatal(err)
	}
	r.set(t, "a.example.com")
	st := r.store.Snapshot()
	if st.Custom == nil || st.Custom.Domain != "a.example.com" || st.LastProbe != "203.0.113.7" {
		t.Fatalf("slot = %+v", st.Custom)
	}
	if e, ok := r.fwd.Get("b.example.com"); !ok || !e.Recipes() {
		t.Fatalf("b's entry = %+v", e)
	}
	if _, ok := r.fwd.Get("a.example.com"); ok {
		t.Fatal("the current domain is still listed")
	}
	*addr = "203.0.113.80"
	*now = now.Add(TickInterval)
	_ = r.u.Tick(context.Background())
	got := p.seen()
	want := []string{"a.example.com 203.0.113.80", "b.example.com 203.0.113.80"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

func TestAFailingOldRecipeBacksOffOnItsOwn(t *testing.T) {
	r, p, now, addr := oldRecipeRig(t)
	p.setDown(true)
	*addr = "203.0.113.90"
	*now = now.Add(TickInterval)
	_ = r.u.Tick(context.Background())
	e, _ := r.fwd.Get("a.example.com")
	if e.Failures != 1 || e.LastError == "" || e.RetryAt <= now.Unix() || e.LastProbe != "203.0.113.7" {
		t.Fatalf("entry after a failure = %+v", e)
	}
	if c := r.store.Snapshot().Connectivity; c.Alert || strings.Contains(c.LastError, "DDNS request") {
		t.Fatalf("the old recipe's failure reached the current address's status: %+v", c)
	}
	p.setDown(false)
	p.seen()
	*now = now.Add(TickInterval / 2)
	_ = r.u.Tick(context.Background())
	if got := p.seen(); got != nil {
		t.Fatalf("retried before its time: %v", got)
	}
	*now = time.Unix(e.RetryAt, 0)
	_ = r.u.Tick(context.Background())
	if got := p.seen(); !reflect.DeepEqual(got, []string{"a.example.com 203.0.113.90"}) {
		t.Fatalf("after the backoff: %v", got)
	}
	if e, _ := r.fwd.Get("a.example.com"); e.Failures != 0 || e.LastError != "" {
		t.Fatalf("entry after recovery = %+v", e)
	}
}

// An own domain left with no recipe still gives the loop nothing to do.
func TestAnOwnDomainLeftWithoutARecipeKeepsNone(t *testing.T) {
	r := wire(t, t.TempDir(), nil)
	r.set(t, "a.example.com")
	r.set(t, "b.example.com")
	if e, _ := r.fwd.Get("a.example.com"); e.Recipes() || r.u.forwardsWatched() {
		t.Fatalf("entry = %+v", e)
	}
}

// An own domain left for a free name keeps its recipe through the claim, and
// then publishes the address the names service holds for the free name.
func TestOwnToFreeKeepsTheRecipeOnTheFreeNamesAddress(t *testing.T) {
	r, names := freeRig(t)
	p := newRecipeProvider(t)
	clock := time.Unix(1_800_000_000, 0)
	r.u.Now = func() time.Time { return clock }
	r.u.addr = func(context.Context) (string, bool) { return "203.0.113.7", true }
	r.u.RecipeHTTP = p.srv.Client()
	r.u.ProbeHost = func(_ context.Context, host, _ string, _ []byte) HostStatus {
		return HostStatus{Host: host, DNS: "current", HTTPS: "valid"}
	}
	r.set(t, "share.example.com")
	if err := r.u.ConfigureHTTP(p.recipe("share.example.com")); err != nil {
		t.Fatal(err)
	}
	_ = r.u.Tick(context.Background())
	p.seen()
	if err := r.u.Choose(context.Background(), "alice", "server"); err != nil {
		t.Fatal(err)
	}
	if got := r.dom.Current(); got != "alice.hyperdrop.link" {
		t.Fatalf("domain = %s", got)
	}
	if st := r.store.Snapshot(); st.Custom != nil || st.Name != "alice" {
		t.Fatalf("slot = %+v", st)
	}
	e, ok := r.fwd.Get("share.example.com")
	if !ok || !e.Recipes() || e.LastProbe != "203.0.113.7" {
		t.Fatalf("entry = %+v", e)
	}
	names.forget()
	clock = clock.Add(Heartbeat)
	_ = r.u.Tick(context.Background())
	if got := p.seen(); !reflect.DeepEqual(got, []string{"share.example.com 203.0.113.7"}) {
		t.Fatalf("the old recipe = %v", got)
	}
}

// Back from a free name to the own domain it left: the free name the move
// parks is still in the slot while the list is settled, and the domain's
// recipe must survive that to return to the slot.
func TestOwnToFreeAndBackReturnsTheRecipe(t *testing.T) {
	r, _ := freeRig(t)
	p := newRecipeProvider(t)
	clock := time.Unix(1_800_000_000, 0)
	r.u.Now = func() time.Time { return clock }
	r.u.addr = func(context.Context) (string, bool) { return "203.0.113.7", true }
	r.u.RecipeHTTP = p.srv.Client()
	r.u.ProbeHost = func(_ context.Context, host, _ string, _ []byte) HostStatus {
		return HostStatus{Host: host, DNS: "current", HTTPS: "valid"}
	}
	r.set(t, "share.example.com")
	if err := r.u.ConfigureHTTP(p.recipe("share.example.com")); err != nil {
		t.Fatal(err)
	}
	_ = r.u.Tick(context.Background())
	if err := r.u.Choose(context.Background(), "alice", "server"); err != nil {
		t.Fatal(err)
	}
	r.set(t, "share.example.com")
	st := r.store.Snapshot()
	if st.Custom == nil || st.Custom.Domain != "share.example.com" || st.Custom.Secrets["token"] != "secret-share.example.com" {
		t.Fatalf("slot after the move back = %+v", st.Custom)
	}
	if _, ok := r.fwd.Get("share.example.com"); ok {
		t.Fatal("the current domain is still listed")
	}
	if e, ok := r.fwd.Get("alice.hyperdrop.link"); !ok || !e.Free() {
		t.Fatalf("the free name's entry = %+v", e)
	}
}
