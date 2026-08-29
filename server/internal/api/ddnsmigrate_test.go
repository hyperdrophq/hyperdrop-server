package api

import (
	"encoding/json"
	"net/http"
	"testing"
)

func ddnsState(t *testing.T, h http.Handler) struct {
	Configured bool   `json:"configured"`
	Name       string `json:"name"`
} {
	t.Helper()
	rec := doReq(t, h, "GET", "/api/ddns", testToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/ddns = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Configured bool   `json:"configured"`
		Name       string `json:"name"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

// The name is the user's address, so it follows the data. It rides finalize,
// which is already where the domain and certificates change hands.
func TestFinalizeTakesOverTheFreeName(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	tok := openSession(t, h)

	body := `{"ddns":{"name":"alice","token":"tok-123"}}`
	if rec := doReq(t, h, "POST", "/api/migrate/finalize", tok, body); rec.Code != http.StatusOK {
		t.Fatalf("finalize: %d %s", rec.Code, rec.Body)
	}
	if got := ddnsState(t, h); !got.Configured || got.Name != "alice" {
		t.Fatalf("destination reports %+v after the handover", got)
	}
}

// A migration from a server with no free name must not invent one.
func TestFinalizeWithoutAFreeNameLeavesTheDestinationAlone(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	tok := openSession(t, h)

	if rec := doReq(t, h, "POST", "/api/migrate/finalize", tok, `{}`); rec.Code != http.StatusOK {
		t.Fatalf("finalize: %d %s", rec.Code, rec.Body)
	}
	if got := ddnsState(t, h); got.Configured {
		t.Fatalf("destination invented a name: %+v", got)
	}
}

// A half-filled handover is refused rather than written: a name with no
// token can never be updated, so the destination would hold an address it
// cannot keep and would lose it silently after sixty days.
func TestFinalizeRefusesAFreeNameWithNoToken(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	tok := openSession(t, h)

	body := `{"ddns":{"name":"alice"}}`
	rec := doReq(t, h, "POST", "/api/migrate/finalize", tok, body)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("finalize with a tokenless name = %d, want 400", rec.Code)
	}
	if got := ddnsState(t, h); got.Configured {
		t.Fatalf("a refused handover was written anyway: %+v", got)
	}
}

// Changing the domain must not take the free name away: links already issued
// under it outlive the change that supersedes them.
func TestChangingTheDomainKeepsTheFreeName(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	tok := openSession(t, h)
	if rec := doReq(t, h, "POST", "/api/migrate/finalize", tok,
		`{"ddns":{"name":"alice","token":"tok-123"}}`); rec.Code != http.StatusOK {
		t.Fatalf("finalize: %d %s", rec.Code, rec.Body)
	}

	// Adopt is the behind-NAT arm, which skips the points-here check the
	// test environment cannot satisfy.
	rec := doReq(t, h, "PUT", "/api/domain", testToken,
		`{"domain":"drop.example.com","adopt":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/domain = %d %s", rec.Code, rec.Body)
	}
	if got := ddnsState(t, h); !got.Configured || got.Name != "alice" {
		t.Fatalf("changing the domain took the free name away: %+v", got)
	}
}
