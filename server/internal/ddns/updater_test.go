package ddns

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A service that counts posts and answers with whatever address it is told
// the caller came from.
func fakeService(t *testing.T, posts *atomic.Int64, ip *string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		posts.Add(1)
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"` + *ip + `","changed":true,"state":"active","expiresAt":9000}`))
	}))
}

func updaterFor(t *testing.T, srv *httptest.Server, addr func(context.Context) (string, bool)) (*Updater, *Store) {
	t.Helper()
	s, err := Load(filepath.Join(t.TempDir(), "ddns"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("alice", "tok"); err != nil {
		t.Fatal(err)
	}
	u := NewUpdater(s, &Client{BaseURL: srv.URL}, addr)
	return u, s
}

// The whole point of the cadence: check often, post rarely. Posting every
// tick would cap the service near seventy servers.
func TestTicksPostOnlyWhenTheAddressChanges(t *testing.T) {
	var posts atomic.Int64
	ip := "203.0.113.7"
	srv := fakeService(t, &posts, &ip)
	defer srv.Close()

	u, s := updaterFor(t, srv, func(context.Context) (string, bool) { return ip, true })
	if err := u.Tick(context.Background()); err != nil {
		t.Fatalf("first tick: %v", err)
	}
	if posts.Load() != 1 {
		t.Fatalf("first tick posted %d times, want 1", posts.Load())
	}
	for i := 0; i < 10; i++ {
		if err := u.Tick(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if posts.Load() != 1 {
		t.Fatalf("posted %d times for an unchanged address, want 1", posts.Load())
	}
	if got := s.Snapshot(); got.LastIP != "203.0.113.7" {
		t.Fatalf("lastIP %q", got.LastIP)
	}
}

func TestAMovedAddressPostsAtOnce(t *testing.T) {
	var posts atomic.Int64
	ip := "203.0.113.7"
	srv := fakeService(t, &posts, &ip)
	defer srv.Close()

	u, _ := updaterFor(t, srv, func(context.Context) (string, bool) { return ip, true })
	_ = u.Tick(context.Background())
	ip = "198.51.100.4"
	_ = u.Tick(context.Background())
	if posts.Load() != 2 {
		t.Fatalf("posted %d times, want 2", posts.Load())
	}
}

// The daily heartbeat is what keeps the name: sixty days of silence releases
// it, however unchanged the address has been.
func TestAStaleHeartbeatPostsEvenWithAnUnchangedAddress(t *testing.T) {
	var posts atomic.Int64
	ip := "203.0.113.7"
	srv := fakeService(t, &posts, &ip)
	defer srv.Close()

	u, _ := updaterFor(t, srv, func(context.Context) (string, bool) { return ip, true })
	now := time.Unix(1_000_000, 0)
	u.Now = func() time.Time { return now }
	_ = u.Tick(context.Background())
	_ = u.Tick(context.Background())
	if posts.Load() != 1 {
		t.Fatalf("posted %d, want 1 before the day is up", posts.Load())
	}
	now = now.Add(Heartbeat + time.Minute)
	_ = u.Tick(context.Background())
	if posts.Load() != 2 {
		t.Fatalf("posted %d, want the daily heartbeat", posts.Load())
	}
}

// Every provider failing is no news, not a reason to post or to forget the
// address we already know.
func TestAnUnknownAddressPostsNothingAndKeepsTheLastOne(t *testing.T) {
	var posts atomic.Int64
	ip := "203.0.113.7"
	srv := fakeService(t, &posts, &ip)
	defer srv.Close()

	known := true
	u, s := updaterFor(t, srv, func(context.Context) (string, bool) {
		if !known {
			return "", false
		}
		return ip, true
	})
	_ = u.Tick(context.Background())
	known = false
	for i := 0; i < 5; i++ {
		_ = u.Tick(context.Background())
	}
	if posts.Load() != 1 {
		t.Fatalf("posted %d times while the address was unknown, want 1", posts.Load())
	}
	if got := s.Snapshot(); got.LastIP != "203.0.113.7" {
		t.Fatalf("forgot the last known address: %+v", got)
	}
}

func TestAFailedPostIsRecordedAndDoesNotAdvanceTheLastUpdate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	u, s := updaterFor(t, srv, func(context.Context) (string, bool) { return "203.0.113.7", true })
	if err := u.Tick(context.Background()); err == nil {
		t.Fatal("a failing service was not an error")
	}
	got := s.Snapshot()
	if got.LastError == "" {
		t.Fatal("nothing was recorded for the app to show")
	}
	if got.LastUpdate != 0 {
		t.Fatalf("a failure advanced lastUpdate: %+v", got)
	}
}

// A server with no name does nothing at all, which is every server that
// never took one.
func TestAnUnconfiguredServerNeverPosts(t *testing.T) {
	var posts atomic.Int64
	ip := "203.0.113.7"
	srv := fakeService(t, &posts, &ip)
	defer srv.Close()

	s, err := Load(filepath.Join(t.TempDir(), "ddns"))
	if err != nil {
		t.Fatal(err)
	}
	u := NewUpdater(s, &Client{BaseURL: srv.URL}, func(context.Context) (string, bool) {
		return ip, true
	})
	if err := u.Tick(context.Background()); err != nil {
		t.Fatalf("Tick on an unconfigured server: %v", err)
	}
	if posts.Load() != 0 {
		t.Fatalf("posted %d times with no name", posts.Load())
	}
}

// A released name is terminal: the loop must stop trying rather than post
// every minute forever against a name somebody else now holds.
func TestAReleasedNameStopsTheLoop(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write([]byte(`{"error":"released"}`))
	}))
	defer srv.Close()

	u, s := updaterFor(t, srv, func(context.Context) (string, bool) { return "203.0.113.7", true })
	err := u.Tick(context.Background())
	if !errors.Is(err, ErrReleased) {
		t.Fatalf("Tick error %v, want ErrReleased", err)
	}
	if got := s.Snapshot(); got.LastError == "" {
		t.Fatal("the release was not recorded where the app can show it")
	}
}

// PUT /api/ddns's forced Tick and a concurrent migration cutover can both
// call Stop on the same updater; only one may close the channel. The
// goroutines line up on a shared start signal so they reach Stop as close
// to simultaneously as the scheduler allows.
func TestStopTwiceDoesNotPanic(t *testing.T) {
	s, err := Load(filepath.Join(t.TempDir(), "ddns"))
	if err != nil {
		t.Fatal(err)
	}
	u := NewUpdater(s, &Client{}, func(context.Context) (string, bool) { return "", false })

	const callers = 50
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			u.Stop()
		}()
	}
	close(start)
	wg.Wait()
	u.Stop() // a later call, after every other one returned, must also be safe.
}

// PUT /api/ddns forces a Tick while Run's loop may be ticking on its own
// schedule. Both must not read the same stale snapshot and post twice for
// one unchanged address.
func TestConcurrentTicksPostAtMostOnce(t *testing.T) {
	var posts atomic.Int64
	ip := "203.0.113.7"
	srv := fakeService(t, &posts, &ip)
	defer srv.Close()

	u, _ := updaterFor(t, srv, func(context.Context) (string, bool) { return ip, true })

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = u.Tick(context.Background())
		}()
	}
	wg.Wait()
	if posts.Load() != 1 {
		t.Fatalf("posted %d times for one unchanged address ticked concurrently, want 1", posts.Load())
	}
}
