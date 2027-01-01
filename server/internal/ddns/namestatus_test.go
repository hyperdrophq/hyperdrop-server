package ddns

import (
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// A name the registry refused stays refused through any later failure, in
// this run and the next: it may already belong to another server. Only an
// update that succeeds brings it back.
func TestARefusedNameIsNotHeldUntilAnUpdateSucceeds(t *testing.T) {
	const domain = "alice.hyperdrop.link"
	for _, refusal := range []int{http.StatusUnauthorized, http.StatusGone} {
		status := http.StatusOK
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/claim" {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"name":"alice"}`))
				return
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"name":"alice","ip":"203.0.113.7","state":"active"}`))
		}))
		u, store := emptyUpdaterFor(t, srv)
		now := time.Unix(2000000000, 0)
		u.Now = func() time.Time { return now }
		if err := u.Choose(context.Background(), "alice", "server"); err != nil {
			t.Fatal(err)
		}
		if got := u.NameStatus(domain); got != NameServes {
			t.Fatalf("connected: %q", got)
		}
		// Each tick is past the heartbeat and every wait after a failure.
		tick := func(answer int) {
			status = answer
			now = now.Add(Heartbeat + 2*MaxBackoff)
			_ = u.Tick(context.Background())
		}
		tick(http.StatusServiceUnavailable)
		if got := u.NameStatus(domain); got != NameServes {
			t.Errorf("an outage of the names service: %q, want the name to keep serving", got)
		}
		tick(refusal)
		tick(http.StatusServiceUnavailable)
		if got := u.NameStatus(domain); got != NameNotHeld {
			t.Errorf("refused with %d, then an outage: %q", refusal, got)
		}
		reloaded, err := Load(store.path)
		if err != nil {
			t.Fatal(err)
		}
		if got := NewUpdater(reloaded, &Client{}, nil).NameStatus(domain); got != NameNotHeld {
			t.Errorf("refused with %d, after a restart: %q", refusal, got)
		}
		tick(http.StatusOK)
		if got := u.NameStatus(domain); got != NameServes {
			t.Errorf("accepted again: %q", got)
		}
		srv.Close()
	}
}

// A state file without the refused field records a refusal in lastError.
func TestARefusalRecordedOnlyAsTheLastErrorIsKept(t *testing.T) {
	s, _ := tempStore(t)
	if err := s.Set("alice", "token"); err != nil {
		t.Fatal(err)
	}
	_ = s.change(func(st *State) { st.LastUpdate = 5; st.LastError = ErrReleased.Error() })
	if err := s.Record("", "", 6, "timeout"); err != nil {
		t.Fatal(err)
	}
	if got := NewUpdater(s, &Client{}, nil).NameStatus("alice.hyperdrop.link"); got != NameNotHeld {
		t.Errorf("status = %q", got)
	}
}

// An approval link an earlier run saved is logged by the next one even when
// the names service does not answer, and never once the account approved.
func TestASavedApprovalLinkIsLoggedAfterARestart(t *testing.T) {
	answer := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	for _, c := range []struct {
		answer string
		logged int
	}{{"", 1}, {`{"code":"unreachable","error":"approved"}`, 0}, {`{"code":"certificates","error":"approved"}`, 0}} {
		answer = c.answer
		u, store := emptyUpdaterFor(t, srv)
		u.Now = func() time.Time { return time.Unix(2000000000, 0) }
		if err := store.BeginClaim("alice", "machine", "server"); err != nil {
			t.Fatal(err)
		}
		_ = store.change(func(s *State) {
			s.Enrollment = &Enrollment{ApprovalURL: "https://gethyperdrop.com/account/#code=saved", Challenge: "nonce", ExpiresAt: 2000000600}
		})
		var out strings.Builder
		log.SetOutput(&out)
		for range 2 {
			_ = u.Take(context.Background(), "alice", "server")
		}
		log.SetOutput(os.Stderr)
		if got := strings.Count(out.String(), "#code=saved"); got != c.logged {
			t.Errorf("answer %q: the link is logged %d times, want %d", c.answer, got, c.logged)
		}
	}
}
