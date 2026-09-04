package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
)

// newTestWatchAPI builds the handler directly (rather than through New) so a
// test can shorten the 50 s park — the tests here are about the blocking
// behaviour, and waiting out the real timeout would take minutes.
func newTestWatchAPI(t *testing.T, timeout time.Duration) (http.Handler, *store.Store, *users.Manager) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	um := testUsers(t)
	h := newHandler(st, um, "2.0.0", testDomain(t), nil)
	h.watch.watchTimeout = timeout
	return h.routes(), st, um
}

type watchResp struct {
	Cursor  string `json:"cursor"`
	Changed bool   `json:"changed"`
	Code    string `json:"code"`
}

func getWatch(t *testing.T, h http.Handler, token, since string) (int, watchResp) {
	t.Helper()
	rec := doReq(t, h, "GET", "/api/shares/watch?since="+since, token, "")
	var body watchResp
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
	}
	return rec.Code, body
}

func TestWatchAnswersAFirstCallImmediately(t *testing.T) {
	h, _, _ := newTestWatchAPI(t, time.Minute)
	start := time.Now()
	code, body := getWatch(t, h, testToken, "")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if !body.Changed {
		t.Fatal("a client with no cursor has nothing to compare — say changed")
	}
	if body.Cursor == "" {
		t.Fatal("the response must always carry the current cursor")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("first call blocked")
	}
}

func TestWatchRequiresAToken(t *testing.T) {
	h, _, _ := newTestWatchAPI(t, time.Second)
	if code, _ := getWatch(t, h, "", ""); code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", code)
	}
}

func TestWatchWakesWhenAShareIsCreated(t *testing.T) {
	h, st, _ := newTestWatchAPI(t, 10*time.Second)
	_, first := getWatch(t, h, testToken, "")

	done := make(chan watchResp, 1)
	go func() {
		_, b := getWatch(t, h, testToken, first.Cursor)
		done <- b
	}()
	time.Sleep(200 * time.Millisecond) // let the request park
	if _, err := st.CreateShare(store.CreateOptions{Name: "woken", Owner: users.AdminName}); err != nil {
		t.Fatal(err)
	}

	select {
	case b := <-done:
		if !b.Changed {
			t.Fatal("creating a share must wake the watcher")
		}
		if b.Cursor == first.Cursor {
			t.Fatal("the cursor must move so the next poll does not re-fire")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("watcher never woke")
	}
}

func TestWatchTimesOutUnchanged(t *testing.T) {
	h, _, _ := newTestWatchAPI(t, 300*time.Millisecond)
	_, first := getWatch(t, h, testToken, "")
	code, b := getWatch(t, h, testToken, first.Cursor)
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if b.Changed {
		t.Fatal("nothing changed")
	}
	if b.Cursor != first.Cursor {
		t.Fatalf("an unchanged answer must return the same cursor: %q -> %q", first.Cursor, b.Cursor)
	}
}

func TestWatchIsOwnerScoped(t *testing.T) {
	h, st, um := newTestWatchAPI(t, 900*time.Millisecond)
	guestToken := seedUser(t, um, "guest")
	_, gFirst := getWatch(t, h, guestToken, "")

	done := make(chan watchResp, 1)
	go func() {
		_, b := getWatch(t, h, guestToken, gFirst.Cursor)
		done <- b
	}()
	time.Sleep(150 * time.Millisecond)
	// The ADMIN's share, not the guest's.
	if _, err := st.CreateShare(store.CreateOptions{Name: "not yours", Owner: users.AdminName}); err != nil {
		t.Fatal(err)
	}

	select {
	case b := <-done:
		if b.Changed {
			t.Fatal("another account's share must not wake this watcher")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("watcher never returned")
	}
}

// Admin's listing is every owner's, so a guest's share must wake it.
func TestWatchWakesAdminForAnotherOwnersShare(t *testing.T) {
	h, st, um := newTestWatchAPI(t, 10*time.Second)
	seedUser(t, um, "guest")
	_, first := getWatch(t, h, testToken, "")

	done := make(chan watchResp, 1)
	go func() {
		_, b := getWatch(t, h, testToken, first.Cursor)
		done <- b
	}()
	time.Sleep(200 * time.Millisecond)
	if _, err := st.CreateShare(store.CreateOptions{Name: "guest's", Owner: "guest"}); err != nil {
		t.Fatal(err)
	}

	select {
	case b := <-done:
		if !b.Changed {
			t.Fatal("admin sees every share, so a guest's new share is a change for admin")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("admin watcher never woke")
	}
}

func TestWatchRefusesPastThePerOwnerCap(t *testing.T) {
	h, _, _ := newTestWatchAPI(t, 3*time.Second)
	_, first := getWatch(t, h, testToken, "")

	// Hold watchMaxPerOwner requests open, then try one more.
	for i := 0; i < watchMaxPerOwner; i++ {
		go getWatch(t, h, testToken, first.Cursor)
	}
	time.Sleep(500 * time.Millisecond)
	code, b := getWatch(t, h, testToken, first.Cursor)
	if code != http.StatusTooManyRequests {
		t.Fatalf("want 429 past the cap, got %d", code)
	}
	if b.Code != "too-many-watchers" {
		t.Fatalf("want a code the client can act on, got %q", b.Code)
	}
}

// The route is a literal segment under /api/shares/{id} — Go's ServeMux must
// prefer it, or "watch" would be read as a share id and 404.
func TestWatchIsNotSwallowedByTheShareIDRoute(t *testing.T) {
	h, _, _ := newTestWatchAPI(t, time.Second)
	rec := doReq(t, h, "GET", "/api/shares/watch", testToken, "")
	if rec.Code == http.StatusNotFound {
		t.Fatal("GET /api/shares/{id} matched \"watch\" as an id")
	}
	if !strings.Contains(rec.Body.String(), "cursor") {
		t.Fatalf("not the watch response: %s", rec.Body.String())
	}
}
