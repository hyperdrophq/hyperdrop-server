package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hyperdrop/server/internal/users"
)

func setTTL(t *testing.T, um *users.Manager, name string, seconds int64) {
	t.Helper()
	if _, err := um.Update(name, users.Settings{MaxShareTTLSeconds: &seconds}); err != nil {
		t.Fatal(err)
	}
}

func shareExpiry(t *testing.T, rec *httptest.ResponseRecorder) *time.Time {
	t.Helper()
	var out struct {
		ID        string     `json:"id"`
		ExpiresAt *time.Time `json:"expiresAt"`
	}
	unmarshal(t, rec, &out)
	return out.ExpiresAt
}

// wantExpiryNear asserts exp is within a minute of now+want.
func wantExpiryNear(t *testing.T, exp *time.Time, want time.Duration, label string) {
	t.Helper()
	if exp == nil {
		t.Fatalf("%s: no expiry set", label)
	}
	d := time.Until(*exp)
	if d > want+time.Minute || d < want-time.Minute {
		t.Fatalf("%s: expiry in %s, want ~%s", label, d, want)
	}
}

func TestTTLClampOnCreate(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	setTTL(t, um, "alice", 3600)

	// No expiry requested → exactly the cap.
	rec := doReq(t, h, "POST", "/api/shares", alice, `{"name":"a"}`)
	wantExpiryNear(t, shareExpiry(t, rec), time.Hour, "no expiry")

	// Longer than the cap → clamped.
	rec = doReq(t, h, "POST", "/api/shares", alice, `{"name":"b","expiresInSeconds":7200}`)
	wantExpiryNear(t, shareExpiry(t, rec), time.Hour, "over cap")

	// Shorter stays as requested.
	rec = doReq(t, h, "POST", "/api/shares", alice, `{"name":"c","expiresInSeconds":600}`)
	wantExpiryNear(t, shareExpiry(t, rec), 10*time.Minute, "under cap")

	// Unlimited users (admin) are untouched.
	rec = doReq(t, h, "POST", "/api/shares", testToken, `{"name":"d"}`)
	if exp := shareExpiry(t, rec); exp != nil {
		t.Fatalf("admin share got an expiry: %v", exp)
	}
}

func TestTTLClampOnPatch(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	setTTL(t, um, "alice", 3600)
	id := createShareAs(t, h, alice, `{"name":"a"}`)

	rec := doReq(t, h, "PATCH", "/api/shares/"+id, alice, `{"expiresInSeconds":7200}`)
	wantExpiryNear(t, shareExpiry(t, rec), time.Hour, "patch over cap")

	// Removing the expiry is not allowed past the cap either — it becomes
	// the cap.
	rec = doReq(t, h, "PATCH", "/api/shares/"+id, alice, `{"expiresInSeconds":0}`)
	wantExpiryNear(t, shareExpiry(t, rec), time.Hour, "patch remove")

	// Admin editing alice's share is bound by ALICE's limit.
	rec = doReq(t, h, "PATCH", "/api/shares/"+id, testToken, `{"expiresInSeconds":7200}`)
	wantExpiryNear(t, shareExpiry(t, rec), time.Hour, "admin edit of limited user")
}

// noEmbedFixture uploads a viewable file for a no-embed user and returns its
// /view URL.
func noEmbedFixture(t *testing.T, h http.Handler, um *users.Manager) string {
	t.Helper()
	alice := seedUser(t, um, "alice")
	yes := true
	if _, err := um.Update("alice", users.Settings{NoEmbed: &yes}); err != nil {
		t.Fatal(err)
	}
	id := createShareAs(t, h, alice, `{"name":"pic"}`)
	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/pic.png", alice, "pngbytes")
	var up struct {
		Slug string `json:"slug"`
	}
	unmarshal(t, rec, &up)
	return "/view/" + id + "/" + up.Slug
}

func TestNoEmbedHeadersAndRedirect(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	url := noEmbedFixture(t, h, um)

	// Direct open: served, but stamped with CORP so browsers refuse it as a
	// cross-origin subresource.
	rec := doReq(t, h, "GET", url, "", "")
	if rec.Code != 200 {
		t.Fatalf("direct open: %d", rec.Code)
	}
	if got := rec.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Fatalf("CORP header: %q", got)
	}

	// Explicit cross-site embed fetch → redirected to the share page.
	req := httptest.NewRequest("GET", url, nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Sec-Fetch-Dest", "image")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != 302 {
		t.Fatalf("cross-site embed: %d, want 302", rec2.Code)
	}

	// Cross-site NAVIGATION (clicking a link on another site) still works.
	req = httptest.NewRequest("GET", url, nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Sec-Fetch-Dest", "document")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req)
	if rec3.Code != 200 {
		t.Fatalf("cross-site navigation: %d, want 200", rec3.Code)
	}
}

func TestEmbedAllowedByDefault(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	id := createShareAs(t, h, alice, `{"name":"pic"}`)
	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/pic.png", alice, "png")
	var up struct {
		Slug string `json:"slug"`
	}
	unmarshal(t, rec, &up)
	req := httptest.NewRequest("GET", "/view/"+id+"/"+up.Slug, nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Sec-Fetch-Dest", "image")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != 200 {
		t.Fatalf("default embed: %d, want 200", rec2.Code)
	}
	if got := rec2.Header().Get("Cross-Origin-Resource-Policy"); got != "" {
		t.Fatalf("unexpected CORP for embed-allowed user: %q", got)
	}
}

func TestSuspendedOwnerPublicLinks404(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	id := createShareAs(t, h, alice, `{"name":"s"}`)
	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/a.txt", alice, "hello")
	var up struct {
		Slug string `json:"slug"`
	}
	unmarshal(t, rec, &up)

	// /share/{id}/status is in this list because it used to be the one public
	// route that checked existence and expiry but not the OWNER, so a
	// suspended account's file names and upload progress stayed readable
	// while every other link for the same share correctly 404'd.
	paths := []string{"/share/" + id, "/share/" + id + "/status",
		"/view/" + id + "/" + up.Slug, "/download/" + id + "/" + up.Slug, "/zip/" + id}
	for _, p := range paths {
		if rec := doReq(t, h, "GET", p, "", ""); rec.Code == 404 {
			t.Fatalf("%s dead before suspension: %d", p, rec.Code)
		}
	}

	yes := true
	um.Update("alice", users.Settings{Disabled: &yes})
	for _, p := range paths {
		if rec := doReq(t, h, "GET", p, "", ""); rec.Code != 404 {
			t.Errorf("%s while suspended: %d, want 404", p, rec.Code)
		}
	}

	no := false
	um.Update("alice", users.Settings{Disabled: &no})
	for _, p := range paths {
		if rec := doReq(t, h, "GET", p, "", ""); rec.Code == 404 {
			t.Errorf("%s after resume: %d, want served again", p, rec.Code)
		}
	}
}
