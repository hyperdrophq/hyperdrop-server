package api

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestDDNSReportsNothingConfiguredOnAFreshServer(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "GET", "/api/ddns", testToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var out struct {
		Configured bool   `json:"configured"`
		Name       string `json:"name"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Configured || out.Name != "" {
		t.Fatalf("fresh server reports %+v", out)
	}
}

func TestPutDDNSRefusesANameTheServiceWouldNotIssue(t *testing.T) {
	h := newTestAPI(t)
	for _, name := range []string{"bob", "", "Alice", "al_ice", "-alice", "alice-",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		body := `{"name":"` + name + `","token":"tok"}`
		rec := doReq(t, h, "PUT", "/api/ddns", testToken, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("name %q gave %d, want 400", name, rec.Code)
		}
	}
}

func TestPutDDNSRefusesAMissingToken(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "PUT", "/api/ddns", testToken, `{"name":"alice"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", rec.Code)
	}
}

func TestDeleteDDNSIsIdempotent(t *testing.T) {
	h := newTestAPI(t)
	for i := 0; i < 2; i++ {
		rec := doReq(t, h, "DELETE", "/api/ddns", testToken, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("delete %d gave %d", i, rec.Code)
		}
	}
}

// The routes are the owner's own surface and must refuse anyone else.
func TestDDNSRoutesAreAdminOnly(t *testing.T) {
	h := newTestAPI(t)
	for _, m := range []string{"GET", "PUT", "DELETE"} {
		rec := doReq(t, h, m, "/api/ddns", "", `{"name":"alice","token":"t"}`)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
			t.Errorf("%s unauthenticated gave %d", m, rec.Code)
		}
	}
}
