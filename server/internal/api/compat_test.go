package api

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// /api/health carries the window's server-side bound beside the features,
// unauthenticated, because a client reads both before it sends a token.
func TestHealthPublishesTheWindowAndTheFeatures(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "GET", "/api/health", "", "")
	if rec.Code != 200 {
		t.Fatalf("health = %d %s", rec.Code, rec.Body)
	}
	var got struct {
		MinClientContract string   `json:"minClientContract"`
		Features          []string `json:"features"`
	}
	unmarshal(t, rec, &got)
	if got.MinClientContract != MinClientContract {
		t.Fatalf("minClientContract = %q, want %q", got.MinClientContract, MinClientContract)
	}
	if !slices.Contains(got.Features, "rangedUpload") {
		t.Fatalf("features = %v, want rangedUpload among them", got.Features)
	}
}

// MAJOR.MINOR exactly: a client parses it the way it parses a version.
func TestMinClientContractIsMajorDotMinor(t *testing.T) {
	parts := strings.Split(MinClientContract, ".")
	if len(parts) != 2 {
		t.Fatalf("MinClientContract %q is not MAJOR.MINOR", MinClientContract)
	}
	for _, p := range parts {
		if _, err := strconv.Atoi(p); err != nil {
			t.Fatalf("MinClientContract %q: %v", MinClientContract, err)
		}
	}
}
