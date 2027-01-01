package ddns

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/forward"
)

// fakeNames is a names service that records every call as "<path> <who>",
// who being the bearer token of an update or a release and the name of a
// claim. Tokens in refused answer 401; names in approve are claimed at once
// and every other claim waits for account approval.
type fakeNames struct {
	mu      sync.Mutex
	calls   []string
	refused map[string]bool
	approve map[string]bool
	tokens  map[string]string
	down    bool
}

func newFakeNames(t *testing.T) (*fakeNames, *httptest.Server) {
	t.Helper()
	f := &fakeNames{refused: map[string]bool{}, approve: map[string]bool{}, tokens: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if f.down {
			f.calls = append(f.calls, r.URL.Path+" down")
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		switch r.URL.Path {
		case "/v1/claim":
			var body struct{ Name, Token string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.calls = append(f.calls, "/v1/claim "+body.Name)
			if !f.approve[body.Name] {
				w.WriteHeader(http.StatusPreconditionRequired)
				_, _ = w.Write([]byte(`{"code":"account-required","error":"approve it","approvalURL":"https://gethyperdrop.com/account/?c=x","challenge":"abc","expiresAt":99999999999}`))
				return
			}
			f.tokens[body.Name] = body.Token
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"name":"` + body.Name + `","expiresAt":9}`))
		case "/v1/update":
			f.calls = append(f.calls, "/v1/update "+token)
			if f.refused[token] {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"ip":"203.0.113.7","state":"active","expiresAt":99}`))
		case "/v1/name":
			f.calls = append(f.calls, "/v1/name "+token)
			if f.refused[token] {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeNames) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeNames) forget() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

func (f *fakeNames) released() []string {
	var out []string
	for _, c := range f.seen() {
		if rest, ok := strings.CutPrefix(c, "/v1/name "); ok {
			out = append(out, rest)
		}
	}
	return out
}

func (f *fakeNames) claimed() []string {
	var out []string
	for _, c := range f.seen() {
		if rest, ok := strings.CutPrefix(c, "/v1/claim "); ok {
			out = append(out, rest)
		}
	}
	return out
}

// freeRig is a rig serving the free name alice.hyperdrop.link with the
// token tok-alice.
func freeRig(t *testing.T) (*forwardRig, *fakeNames) {
	t.Helper()
	countLookups(t)
	names, srv := newFakeNames(t)
	dir := t.TempDir()
	writeFile(t, dir, "domain", "alice.hyperdrop.link\n")
	writeFile(t, dir, "ddns", `{"name":"alice","token":"tok-alice","lastUpdate":5,"lastIP":"203.0.113.7","lastProbe":"203.0.113.7"}`)
	return wire(t, dir, srv), names
}

func TestFreeToOwnKeepsTheNameConnected(t *testing.T) {
	r, names := freeRig(t)
	r.set(t, "share.example.com")
	if got := names.released(); got != nil {
		t.Fatalf("the names service was told to disconnect %v", got)
	}
	e, ok := r.fwd.Get("alice.hyperdrop.link")
	if !ok || !e.Free() || e.Token != "tok-alice" || e.LastIP != "203.0.113.7" || e.LastUpdate != 5 {
		t.Fatalf("old address = %+v, %v", e, ok)
	}
	if st := r.store.Snapshot(); st.Name != "" || st.Token != "" || !st.Disconnected {
		t.Fatalf("slot = %+v, want empty and disconnected", st)
	}
	if got := r.old(); !reflect.DeepEqual(got, []string{"alice.hyperdrop.link"}) {
		t.Fatalf("old addresses = %v", got)
	}
}

// The disconnect an older client sends after its domain change finds an
// empty slot: it reaches no names service and the old address stays.
func TestADisconnectAfterTheRetireChangesNothing(t *testing.T) {
	r, names := freeRig(t)
	r.set(t, "share.example.com")
	names.forget()
	if err := r.u.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := names.seen(); got != nil {
		t.Fatalf("calls = %v", got)
	}
	if e, ok := r.fwd.Get("alice.hyperdrop.link"); !ok || e.Token != "tok-alice" {
		t.Fatalf("old address = %+v, %v", e, ok)
	}
}

func TestBackToTheOldFreeNameMakesNoClaim(t *testing.T) {
	r, names := freeRig(t)
	r.set(t, "share.example.com")
	if err := r.u.Choose(context.Background(), "alice", "server-1"); err != nil {
		t.Fatal(err)
	}
	if got := names.claimed(); got != nil {
		t.Fatalf("claimed %v", got)
	}
	if got := names.seen(); !reflect.DeepEqual(got, []string{"/v1/update tok-alice"}) {
		t.Fatalf("calls = %v, want the one heartbeat that proves the token", got)
	}
	if r.dom.Current() != "alice.hyperdrop.link" {
		t.Fatalf("domain = %q", r.dom.Current())
	}
	if st := r.store.Snapshot(); !held(st) || st.Name != "alice" || st.Token != "tok-alice" {
		t.Fatalf("slot = %+v", st)
	}
	es := r.fwd.Entries()
	if len(es) != 1 || es[0].Domain != "share.example.com" || es[0].Kind != forward.KindOwn {
		t.Fatalf("forwards = %+v, want the own domain alone", es)
	}
	if r.ended != nil {
		t.Fatalf("a swap ended %v", r.ended)
	}
}

func TestReplacingAFreeNameKeepsTheOldOneConnected(t *testing.T) {
	r, names := freeRig(t)
	err := r.u.Replace(context.Background(), "bravo", "server-1")
	var approval *ServiceError
	if !errors.As(err, &approval) || approval.Code != "account-required" {
		t.Fatalf("Replace = %v, want the approval wait", err)
	}
	// While the new name waits, the served name is parked with its token
	// and nothing was released.
	if got := names.released(); got != nil {
		t.Fatalf("released %v while the replacement waits", got)
	}
	if e, ok := r.fwd.Get("alice.hyperdrop.link"); !ok || e.Token != "tok-alice" {
		t.Fatalf("parked entry = %+v, %v", e, ok)
	}
	if r.dom.Current() != "alice.hyperdrop.link" || r.old() != nil {
		t.Fatalf("domain %q, old %v", r.dom.Current(), r.old())
	}
	names.mu.Lock()
	names.approve["bravo"] = true
	names.mu.Unlock()
	if err := r.u.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.dom.Current() != "bravo.hyperdrop.link" {
		t.Fatalf("domain = %q", r.dom.Current())
	}
	if got := r.old(); !reflect.DeepEqual(got, []string{"alice.hyperdrop.link"}) {
		t.Fatalf("old addresses = %v", got)
	}
	if st := r.store.Snapshot(); !held(st) || st.Name != "bravo" {
		t.Fatalf("slot = %+v", st)
	}
	if got := names.released(); got != nil {
		t.Fatalf("released %v", got)
	}

	// And back: the old name returns with its token, and bravo becomes the
	// old address with its own.
	bravoToken := r.store.Snapshot().Token
	names.forget()
	if err := r.u.Replace(context.Background(), "alice", "server-1"); err != nil {
		t.Fatal(err)
	}
	if names.claimed() != nil || names.released() != nil {
		t.Fatalf("calls = %v", names.seen())
	}
	if r.dom.Current() != "alice.hyperdrop.link" || r.store.Snapshot().Token != "tok-alice" {
		t.Fatalf("domain %q, slot %+v", r.dom.Current(), r.store.Snapshot())
	}
	es := r.fwd.Entries()
	if len(es) != 1 || es[0].Domain != "bravo.hyperdrop.link" || es[0].Token != bravoToken {
		t.Fatalf("forwards = %+v", es)
	}
}

func TestGivingUpAReplacementReturnsTheParkedName(t *testing.T) {
	r, names := freeRig(t)
	_ = r.u.Replace(context.Background(), "bravo", "server-1")
	bravoToken := r.store.Snapshot().Token
	if err := r.u.CancelCandidate(context.Background(), "bravo"); err != nil {
		t.Fatal(err)
	}
	if got := names.released(); !reflect.DeepEqual(got, []string{bravoToken}) {
		t.Fatalf("released %v, want the candidate alone", got)
	}
	if st := r.store.Snapshot(); !held(st) || st.Name != "alice" || st.Token != "tok-alice" || st.LastUpdate != 5 || st.Disconnected {
		t.Fatalf("slot = %+v", st)
	}
	if es := r.fwd.Entries(); len(es) != 0 {
		t.Fatalf("forwards = %+v", es)
	}
}

func TestARefusedReplacementReturnsTheParkedName(t *testing.T) {
	r, _ := freeRig(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"taken"}`))
	}))
	defer srv.Close()
	r.u.names = &Client{BaseURL: srv.URL}
	if err := r.u.Replace(context.Background(), "bravo", "server-1"); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("Replace = %v", err)
	}
	if st := r.store.Snapshot(); !held(st) || st.Name != "alice" || st.Token != "tok-alice" {
		t.Fatalf("slot = %+v", st)
	}
}

// Giving up a move back to the old free name empties the slot and leaves
// the name connected as the old address.
func TestGivingUpAMoveBackReleasesNothing(t *testing.T) {
	r, names := freeRig(t)
	r.set(t, "share.example.com")
	names.mu.Lock()
	names.down = true
	names.mu.Unlock()
	if err := r.u.Choose(context.Background(), "alice", "server-1"); err == nil {
		t.Fatal("the move back succeeded with the names service down")
	}
	if st := r.store.Snapshot(); !st.Pending || !st.Approved || st.Token != "tok-alice" {
		t.Fatalf("slot = %+v, want the approved claim staged", st)
	}
	names.mu.Lock()
	names.down = false
	names.mu.Unlock()
	names.forget()
	if err := r.u.CancelCandidate(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	if got := names.seen(); got != nil {
		t.Fatalf("calls = %v", got)
	}
	if e, ok := r.fwd.Get("alice.hyperdrop.link"); !ok || e.Token != "tok-alice" || r.store.Snapshot().Name != "" {
		t.Fatalf("old address %+v, %v; slot %+v", e, ok, r.store.Snapshot())
	}
	if r.dom.Current() != "share.example.com" {
		t.Fatalf("domain = %q", r.dom.Current())
	}
}

func TestAKeptTokenTheRegistryForgotFallsBackToAClaim(t *testing.T) {
	r, names := freeRig(t)
	r.set(t, "share.example.com")
	names.mu.Lock()
	names.refused["tok-alice"] = true
	names.mu.Unlock()
	err := r.u.Choose(context.Background(), "alice", "server-1")
	var approval *ServiceError
	if !errors.As(err, &approval) || approval.Code != "account-required" {
		t.Fatalf("Choose = %v, want a fresh claim waiting for approval", err)
	}
	if got := names.claimed(); !reflect.DeepEqual(got, []string{"alice"}) {
		t.Fatalf("claimed %v", got)
	}
	if st := r.store.Snapshot(); st.Token == "tok-alice" || !st.Pending {
		t.Fatalf("slot = %+v", st)
	}
	if _, ok := r.fwd.Get("alice.hyperdrop.link"); ok || !reflect.DeepEqual(r.ended, []string{"alice.hyperdrop.link"}) {
		t.Fatalf("the dead old address stayed: ended %v", r.ended)
	}
}

func TestLeavingASecondAddressQueuesTheOldFreeNamesDisconnect(t *testing.T) {
	r, names := freeRig(t)
	r.set(t, "b.example.com")
	r.set(t, "c.example.com")
	if got := r.old(); !reflect.DeepEqual(got, []string{"b.example.com"}) {
		t.Fatalf("old addresses = %v", got)
	}
	if got := r.fwd.Releasing(); !reflect.DeepEqual(got, []forward.Release{{Name: "alice", Token: "tok-alice"}}) {
		t.Fatalf("releasing = %v", got)
	}
	if !reflect.DeepEqual(r.ended, []string{"alice.hyperdrop.link"}) {
		t.Fatalf("ended = %v", r.ended)
	}
	if got := names.released(); got != nil {
		t.Fatalf("the move itself called the names service: %v", got)
	}
}

// File states a stop between two writes leaves behind, and what the next
// start makes of each.
func TestSettleCompletesAnInterruptedMove(t *testing.T) {
	const held = `{"name":"alice","token":"tok-alice","lastUpdate":5,"lastIP":"203.0.113.7","lastProbe":"203.0.113.7"}`
	const listed = `{"v":1,"names":[{"domain":"alice.hyperdrop.link","kind":"free","since":1,"state":"forwarding","name":"alice","token":"tok-alice","lastUpdate":5}]}`
	cases := []struct {
		name, domain, slot, forwards string
		wantSlot                     string
		wantOld                      []string
	}{
		{"the retire stopped before the slot was emptied", "share.example.com", held, listed, "", []string{"alice.hyperdrop.link"}},
		{"a volume whose server moved off its free name under an older release", "share.example.com", held, "", "", []string{"alice.hyperdrop.link"}},
		{"the move stopped before the domain write", "alice.hyperdrop.link", held, listed, "alice", nil},
		{"a replacement stopped after parking the served name", "alice.hyperdrop.link", `{"name":"","token":""}`, listed, "alice", nil},
		{"the move back stopped before the domain write", "share.example.com",
			`{"name":"alice","token":"tok-alice","pending":true,"approved":true}`, listed, "alice", []string{"alice.hyperdrop.link"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			countLookups(t)
			names, srv := newFakeNames(t)
			dir := t.TempDir()
			writeFile(t, dir, "domain", c.domain+"\n")
			writeFile(t, dir, "ddns", c.slot)
			if c.forwards != "" {
				writeFile(t, dir, "forwards", c.forwards)
			}
			r := wire(t, dir, srv)
			r.u.Settle()
			if got := r.store.Snapshot().Name; got != c.wantSlot {
				t.Fatalf("slot holds %q, want %q", got, c.wantSlot)
			}
			if got := r.store.Snapshot().Token; c.wantSlot != "" && got != "tok-alice" {
				t.Fatalf("slot holds the token %q, want the one the name works with", got)
			}
			if got := r.old(); !reflect.DeepEqual(got, c.wantOld) {
				t.Fatalf("old addresses = %v, want %v", got, c.wantOld)
			}
			if c.wantOld != nil {
				if e, _ := r.fwd.Get(c.wantOld[0]); e.Token != "tok-alice" {
					t.Fatalf("old address lost its token: %+v", e)
				}
			}
			if got := names.released(); got != nil {
				t.Fatalf("released %v", got)
			}
		})
	}
}

// twoTokensRig serves alice.hyperdrop.link with tok-alice parked in the
// forwards file while the slot claims the name anew with tok-new.
func twoTokensRig(t *testing.T) (*forwardRig, *fakeNames) {
	t.Helper()
	countLookups(t)
	names, srv := newFakeNames(t)
	dir := t.TempDir()
	writeFile(t, dir, "domain", "alice.hyperdrop.link\n")
	writeFile(t, dir, "ddns", `{"name":"alice","token":"tok-new","pending":true,"serverID":"server-1","enrollment":{"approvalURL":"https://gethyperdrop.com/account/#code=x","challenge":"n","expiresAt":99999999999}}`)
	writeFile(t, dir, "forwards", `{"v":1,"names":[{"domain":"alice.hyperdrop.link","kind":"free","since":1,"state":"forwarding","name":"alice","token":"tok-alice","lastUpdate":5}]}`)
	return wire(t, dir, srv), names
}

func twoTokensKept(t *testing.T, r *forwardRig) {
	t.Helper()
	if st := r.store.Snapshot(); st.Token != "tok-new" || !st.Pending {
		t.Fatalf("slot = %+v, want the claim kept", st)
	}
	if e, ok := r.fwd.Get("alice.hyperdrop.link"); !ok || e.Token != "tok-alice" {
		t.Fatalf("parked entry = %+v, %v", e, ok)
	}
	if s := r.u.NameStatus("alice.hyperdrop.link"); s != NameServes {
		t.Fatalf("status = %q while the parked token may work", s)
	}
}

// Neither file can tell which token works, so settling keeps both.
func TestSettleKeepsBothTokensOfAName(t *testing.T) {
	r, names := twoTokensRig(t)
	r.u.Settle()
	twoTokensKept(t, r)
	if got := names.seen(); got != nil {
		t.Fatalf("calls = %v", got)
	}
}

func TestAParkedTokenThatWorksTakesTheNameBack(t *testing.T) {
	r, names := twoTokensRig(t)
	if err := r.u.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := r.store.Snapshot(); !held(st) || st.Token != "tok-alice" || st.Enrollment != nil {
		t.Fatalf("slot = %+v", st)
	}
	if len(r.fwd.Entries()) != 0 || names.claimed() != nil || names.released() != nil || r.ended != nil {
		t.Fatalf("forwards %+v, calls %v, ended %v", r.fwd.Entries(), names.seen(), r.ended)
	}
}

// The registry granted the claim and its answer was lost: the parked token
// is revoked, and the claim's own is the one that works.
func TestAGrantedClaimWhoseAnswerWasLostKeepsItsToken(t *testing.T) {
	r, names := twoTokensRig(t)
	names.refused["tok-alice"], names.approve["alice"] = true, true
	if err := r.u.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := r.store.Snapshot(); !held(st) || st.Token != "tok-new" || st.LastUpdate == 0 {
		t.Fatalf("slot = %+v", st)
	}
	if len(r.fwd.Entries()) != 0 || r.ended != nil || r.dom.Current() != "alice.hyperdrop.link" {
		t.Fatalf("forwards %+v, ended %v, domain %q", r.fwd.Entries(), r.ended, r.dom.Current())
	}
}

func TestAnOutageKeepsBothTokens(t *testing.T) {
	r, names := twoTokensRig(t)
	names.down = true
	_ = r.u.Tick(context.Background())
	twoTokensKept(t, r)
}

// A refusal can be the names service's own failure, so it ends the redirect
// to the name and not the token.
func TestARefusedParkedTokenIsKeptAndNotCountedOn(t *testing.T) {
	r, names := twoTokensRig(t)
	now := time.Unix(1_800_000_000, 0)
	r.u.Now = func() time.Time { return now }
	names.refused["tok-alice"] = true
	_ = r.u.Tick(context.Background())
	_ = r.u.Tick(context.Background())
	asked := 0
	for _, c := range names.seen() {
		if c == "/v1/update tok-alice" {
			asked++
		}
	}
	if asked != 1 {
		t.Fatalf("asked %d times at once: %v", asked, names.seen())
	}
	if e, ok := r.fwd.Get("alice.hyperdrop.link"); !ok || e.Token != "tok-alice" {
		t.Fatalf("the parked token is gone: %+v, %v", e, ok)
	}
	if s := r.u.NameStatus("alice.hyperdrop.link"); s != NameNeedsApproval {
		t.Fatalf("status = %q", s)
	}
	// An outage after the refusal does not bring the redirect back.
	now = now.Add(time.Hour)
	names.down = true
	_ = r.u.Tick(context.Background())
	if s := r.u.NameStatus("alice.hyperdrop.link"); s != NameNeedsApproval {
		t.Fatalf("status after an outage = %q", s)
	}
	now = now.Add(24 * time.Hour)
	names.down, names.refused["tok-alice"] = false, false
	_ = r.u.Tick(context.Background())
	if st := r.store.Snapshot(); !held(st) || st.Token != "tok-alice" || r.u.NameStatus("alice.hyperdrop.link") != NameServes {
		t.Fatalf("slot = %+v", st)
	}
}

func TestARefusalIsKnownWhenTheForwardsFileCannotBeWritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root")
	}
	r, names := twoTokensRig(t)
	names.refused["tok-alice"] = true
	if err := os.Chmod(r.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(r.dir, 0o700) })
	_ = r.u.Tick(context.Background())
	if s := r.u.NameStatus("alice.hyperdrop.link"); s == NameServes {
		t.Fatal("a refused name still counts as serving")
	}
}

// Giving up the claim returns the refused token as a refused one.
func TestGivingUpTheClaimKeepsTheRefusal(t *testing.T) {
	r, names := twoTokensRig(t)
	names.refused["tok-alice"] = true
	_ = r.u.Tick(context.Background())
	if err := r.u.CancelCandidate(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	if st := r.store.Snapshot(); st.Token != "tok-alice" || !st.tokenRefused() {
		t.Fatalf("slot = %+v", st)
	}
	if s := r.u.NameStatus("alice.hyperdrop.link"); s != NameNotHeld {
		t.Fatalf("status = %q", s)
	}
}

// A claim already known to be granted never asks with the parked token.
func TestAnApprovedClaimIsNotGivenUp(t *testing.T) {
	r, names := twoTokensRig(t)
	if err := r.store.change(func(s *State) { s.Approved = true; s.Enrollment = nil }); err != nil {
		t.Fatal(err)
	}
	if err := r.u.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := r.store.Snapshot(); !held(st) || st.Token != "tok-new" || len(r.fwd.Entries()) != 0 {
		t.Fatalf("slot = %+v, forwards %+v, calls %v", st, r.fwd.Entries(), names.seen())
	}
}

// The interrupted move back finishes at the next tick: the staged claim
// publishes and adopts the name without a claim.
func TestAnInterruptedMoveBackFinishesAtTheNextTick(t *testing.T) {
	countLookups(t)
	names, srv := newFakeNames(t)
	dir := t.TempDir()
	writeFile(t, dir, "domain", "share.example.com\n")
	writeFile(t, dir, "ddns", `{"name":"alice","token":"tok-alice","pending":true,"approved":true}`)
	writeFile(t, dir, "forwards", `{"v":1,"names":[{"domain":"alice.hyperdrop.link","kind":"free","since":1,"state":"forwarding","name":"alice","token":"tok-alice"}]}`)
	r := wire(t, dir, srv)
	if err := r.u.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.dom.Current() != "alice.hyperdrop.link" || names.claimed() != nil {
		t.Fatalf("domain %q, claims %v", r.dom.Current(), names.claimed())
	}
	if got := r.old(); !reflect.DeepEqual(got, []string{"share.example.com"}) {
		t.Fatalf("old addresses = %v", got)
	}
}

// EndForward tells the names service failing from the forwards file
// failing: only the first is ErrNamesUnreachable.
func TestEndForwardNamesTheFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root")
	}
	r, names := freeRig(t)
	r.set(t, "share.example.com")
	names.mu.Lock()
	names.down = true
	names.mu.Unlock()
	err := r.u.EndForward(context.Background(), "alice.hyperdrop.link")
	if !errors.Is(err, ErrNamesUnreachable) || errors.Is(err, ErrNotForwarding) {
		t.Fatalf("with the names service down: %v", err)
	}
	if _, ok := r.fwd.Get("alice.hyperdrop.link"); !ok {
		t.Fatal("the entry was removed although the name was not disconnected")
	}
	names.mu.Lock()
	names.down = false
	names.mu.Unlock()
	if err := os.Chmod(r.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(r.dir, 0o700) })
	err = r.u.EndForward(context.Background(), "alice.hyperdrop.link")
	if err == nil || errors.Is(err, ErrNamesUnreachable) || errors.Is(err, ErrNotForwarding) {
		t.Fatalf("with the forwards file unwritable: %v", err)
	}
	if err := r.u.EndForward(context.Background(), "other.example.com"); !errors.Is(err, ErrNotForwarding) {
		t.Fatalf("an unlisted domain: %v", err)
	}
}
