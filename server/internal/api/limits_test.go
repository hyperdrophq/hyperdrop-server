package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"hyperdrop/server/internal/metadb"
)

// noEmbedFixture uploads a viewable file for a no-embed user and returns its
// /view URL.
func noEmbedFixture(t *testing.T, h http.Handler, um *metadb.DB) string {
	t.Helper()
	alice := seedUser(t, um, "alice")
	yes := true
	if _, err := um.UpdateUser("alice", metadb.Settings{NoEmbed: &yes}); err != nil {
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

	// /share/{id}/status is in this list because it is the public route most
	// easily left checking existence and expiry but not the OWNER, which
	// keeps a suspended account's file names and upload progress readable
	// while every other link for the same share correctly 404s.
	paths := []string{"/share/" + id, "/share/" + id + "/status",
		"/view/" + id + "/" + up.Slug, "/download/" + id + "/" + up.Slug, "/zip/" + id}
	for _, p := range paths {
		if rec := doReq(t, h, "GET", p, "", ""); rec.Code == 404 {
			t.Fatalf("%s dead before suspension: %d", p, rec.Code)
		}
	}

	yes := true
	um.UpdateUser("alice", metadb.Settings{Disabled: &yes})
	for _, p := range paths {
		if rec := doReq(t, h, "GET", p, "", ""); rec.Code != 404 {
			t.Errorf("%s while suspended: %d, want 404", p, rec.Code)
		}
	}

	no := false
	um.UpdateUser("alice", metadb.Settings{Disabled: &no})
	for _, p := range paths {
		if rec := doReq(t, h, "GET", p, "", ""); rec.Code == 404 {
			t.Errorf("%s after resume: %d, want served again", p, rec.Code)
		}
	}
}
