package api

import (
	"net/http"
	"strings"
	"testing"
)

// The app's list needs to know which drops have a thumbnail without probing
// one URL per row, so every listed entry reports hasPoster.
func TestListReportsHasPoster(t *testing.T) {
	h := newTestAPI(t)
	withPoster := createDrop(t, h, "shot")
	without := createDrop(t, h, "plain")
	if code := putPoster(t, h, withPoster, "\xff\xd8 jpeg"); code != http.StatusNoContent {
		t.Fatalf("PUT poster = %d", code)
	}
	var listing struct {
		Drops []struct {
			ID        string `json:"id"`
			HasPoster bool   `json:"hasPoster"`
		} `json:"drops"`
	}
	rec := doReq(t, h, "GET", "/api/drops", testToken, "")
	unmarshal(t, rec, &listing)
	got := map[string]bool{}
	for _, s := range listing.Drops {
		got[s.ID] = s.HasPoster
	}
	if !got[withPoster] || got[without] {
		t.Fatalf("hasPoster flags = %v", got)
	}

	var one struct {
		HasPoster bool `json:"hasPoster"`
	}
	rec = doReq(t, h, "GET", "/api/drops/"+withPoster, testToken, "")
	unmarshal(t, rec, &one)
	if !one.HasPoster {
		t.Error("GET /api/drops/{id} did not report hasPoster")
	}
}

// The owner's own app fetches thumbnails over this authenticated route. A
// password on the drop does not withhold the image here: the caller has
// proven ownership, unlike the anonymous unfurler bots the public card route
// refuses.
func TestOwnerPosterRouteServesProtectedDrops(t *testing.T) {
	h := newTestAPI(t)
	id := createDropWithPassword(t, h, "secret", "hunter2")
	if code := putPoster(t, h, id, "\xff\xd8 frame"); code != http.StatusNoContent {
		t.Fatalf("PUT poster = %d", code)
	}
	rec := doReq(t, h, "GET", "/api/drops/"+id+"/poster", testToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("owner GET = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/jpeg" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "private, max-age=3600" {
		t.Errorf("Cache-Control = %q", cc)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("poster served without nosniff")
	}
	if !strings.Contains(rec.Body.String(), "frame") {
		t.Errorf("body = %q", rec.Body.String())
	}
}

func TestOwnerPosterRouteRefusals(t *testing.T) {
	h, um, _ := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	bob := seedUser(t, um, "bob")
	id := createDropAs(t, h, alice, `{"name":"shot"}`)
	if rec := doReq(t, h, "PUT", "/api/drops/"+id+"/poster", alice, "\xff\xd8 x"); rec.Code != http.StatusNoContent {
		t.Fatalf("PUT poster = %d", rec.Code)
	}
	// Another account gets a plain 404, indistinguishable from no drop.
	if rec := doReq(t, h, "GET", "/api/drops/"+id+"/poster", bob, ""); rec.Code != http.StatusNotFound {
		t.Errorf("other account's GET = %d", rec.Code)
	}
	if rec := doReq(t, h, "GET", "/api/drops/"+id+"/poster", "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous GET = %d", rec.Code)
	}
	// The owner of a drop with no sidecar: 404 too.
	bare := createDropAs(t, h, alice, `{"name":"bare"}`)
	if rec := doReq(t, h, "GET", "/api/drops/"+bare+"/poster", alice, ""); rec.Code != http.StatusNotFound {
		t.Errorf("no-sidecar GET = %d", rec.Code)
	}
}
