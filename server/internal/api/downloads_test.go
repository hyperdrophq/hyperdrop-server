package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"hyperdrop/server/internal/store"
)

// The count answers "is anyone pulling this share right now", which an owner
// about to delete or change it needs.
func TestDownloadsCountsWhatIsInFlight(t *testing.T) {
	d := newDownloads()
	if got := d.active("a"); got != 0 {
		t.Fatalf("idle share = %d", got)
	}
	end := d.begin("a")
	if got := d.active("a"); got != 1 {
		t.Errorf("during = %d, want 1", got)
	}
	end()
	if got := d.active("a"); got != 0 {
		t.Errorf("after = %d, want 0", got)
	}
}

func TestDownloadsAreCountedPerShare(t *testing.T) {
	d := newDownloads()
	endA := d.begin("a")
	defer endA()
	if got := d.active("b"); got != 0 {
		t.Errorf("other share = %d, want 0", got)
	}
}

func TestDownloadsCountConcurrentReadersOfOneShare(t *testing.T) {
	d := newDownloads()
	first, second := d.begin("a"), d.begin("a")
	if got := d.active("a"); got != 2 {
		t.Fatalf("two readers = %d", got)
	}
	first()
	if got := d.active("a"); got != 1 {
		t.Errorf("one left = %d", got)
	}
	second()
	if got := d.active("a"); got != 0 {
		t.Errorf("none left = %d", got)
	}
}

// An end() called twice (a handler that both defers and calls it) must not
// push the count below zero and hide a real download.
func TestDownloadsEndIsIdempotent(t *testing.T) {
	d := newDownloads()
	end := d.begin("a")
	end()
	end()
	if got := d.active("a"); got != 0 {
		t.Fatalf("after a double end = %d, want 0", got)
	}
	end2 := d.begin("a")
	defer end2()
	if got := d.active("a"); got != 1 {
		t.Errorf("a later reader = %d, want 1", got)
	}
}

// The map must not grow forever: a share nobody is reading holds no entry.
func TestDownloadsForgetsIdleShares(t *testing.T) {
	d := newDownloads()
	end := d.begin("a")
	end()
	d.mu.Lock()
	n := len(d.n)
	d.mu.Unlock()
	if n != 0 {
		t.Fatalf("tracked shares after everyone left = %d, want 0", n)
	}
}

func TestDownloadsIsSafeUnderConcurrency(t *testing.T) {
	d := newDownloads()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			end := d.begin("a")
			_ = d.active("a")
			end()
		}()
	}
	wg.Wait()
	if got := d.active("a"); got != 0 {
		t.Fatalf("after the storm = %d, want 0", got)
	}
}

// The route is what a client actually reads, so it is tested end to end:
// idle answers zero, a download in flight answers one, and another account
// cannot ask about a share it does not own.
func TestShareDownloadsRouteReportsIdle(t *testing.T) {
	h := newTestAPI(t)
	id, _ := shareWithFiles(t, h, "s", map[string]string{"a.txt": "data"})
	rec := doReq(t, h, "GET", "/api/shares/"+id+"/downloads", testToken, "")
	if rec.Code != 200 {
		t.Fatalf("code = %d %s", rec.Code, rec.Body)
	}
	var got struct{ Active int }
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Active != 0 {
		t.Errorf("idle share = %d, want 0", got.Active)
	}
}

func TestShareDownloadsRouteIsOwnerScoped(t *testing.T) {
	h, um := newTestAPIWithUsers(t)
	id, _ := shareWithFiles(t, h, "s", map[string]string{"a.txt": "data"})
	other := seedUser(t, um, "someone")
	rec := doReq(t, h, "GET", "/api/shares/"+id+"/downloads", other, "")
	if rec.Code != 404 {
		t.Fatalf("another account's read = %d, want 404", rec.Code)
	}
}

// A served file counts WHILE it is being written, which is the whole point:
// the owner asks mid-download and gets a non-zero answer.
func TestADownloadInFlightIsCounted(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := New(st, testUsers(t), "2.0.0", testDomain(t))
	id, slugs := shareWithFiles(t, h, "s", map[string]string{"a.txt": "data"})
	slug := slugs["a.txt"]

	seen := make(chan int, 1)
	// The count is read from INSIDE the response write, which is the only
	// moment a real download is in flight.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/download/"+id+"/"+slug, nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(&countingRecorder{ResponseRecorder: rec, onWrite: func() {
			select {
			case seen <- activeDownloadsVia(t, h, id):
			default:
			}
		}}, req)
	}()
	<-done
	select {
	case n := <-seen:
		if n != 1 {
			t.Fatalf("count while serving = %d, want 1", n)
		}
	default:
		t.Fatal("the response wrote no body, so nothing was measured")
	}
	if n := activeDownloadsVia(t, h, id); n != 0 {
		t.Fatalf("count after serving = %d, want 0", n)
	}
}

// activeDownloadsVia reads the count the way a client does, through the route,
// so the test covers the wiring and not just the counter.
func activeDownloadsVia(t *testing.T, h http.Handler, id string) int {
	t.Helper()
	rec := doReq(t, h, "GET", "/api/shares/"+id+"/downloads", testToken, "")
	if rec.Code != 200 {
		t.Fatalf("downloads route = %d %s", rec.Code, rec.Body)
	}
	var got struct{ Active int }
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	return got.Active
}

// countingRecorder runs a hook the first time the handler writes body bytes.
type countingRecorder struct {
	*httptest.ResponseRecorder
	onWrite func()
	fired   bool
}

func (c *countingRecorder) Write(p []byte) (int, error) {
	if !c.fired {
		c.fired = true
		c.onWrite()
	}
	return c.ResponseRecorder.Write(p)
}
