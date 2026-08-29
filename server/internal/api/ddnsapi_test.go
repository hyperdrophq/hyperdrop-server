package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/store"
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
		"al--ice", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		body := `{"name":"` + name + `","token":"tok"}`
		rec := doReq(t, h, "PUT", "/api/ddns", testToken, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("name %q gave %d, want 400", name, rec.Code)
		}
	}
}

// The 3-30 middle run in the route's regex makes 5 and 32 the shortest and
// longest names the service accepts; either bound off by one would refuse
// a name the service itself would issue.
func TestPutDDNSAcceptsBoundaryLengthNames(t *testing.T) {
	for _, name := range []string{"aaaaa", strings.Repeat("a", 32)} {
		h := newTestAPI(t)
		body := `{"name":"` + name + `","token":"tok"}`
		rec := doReq(t, h, "PUT", "/api/ddns", testToken, body)
		if rec.Code != http.StatusOK {
			t.Errorf("name of length %d (%q) gave %d, want 200 (%s)", len(name), name, rec.Code, rec.Body)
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

// Deleting twice must succeed both times, and the name must actually be
// gone afterwards: a no-op Clear would also pass a test that never checks.
func TestDeleteDDNSIsIdempotent(t *testing.T) {
	h := newTestAPI(t)
	if rec := doReq(t, h, "PUT", "/api/ddns", testToken, `{"name":"alice","token":"tok"}`); rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d body %s", rec.Code, rec.Body)
	}
	for i := 0; i < 2; i++ {
		rec := doReq(t, h, "DELETE", "/api/ddns", testToken, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("delete %d gave %d", i, rec.Code)
		}
	}
	rec := doReq(t, h, "GET", "/api/ddns", testToken, "")
	var out struct {
		Configured bool `json:"configured"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Configured {
		t.Fatal("GET after DELETE still reports configured")
	}
}

// The routes are the owner's own surface: they must refuse an
// unauthenticated caller AND a signed-in caller who is not the admin.
func TestDDNSRoutesAreAdminOnly(t *testing.T) {
	h := newTestAPI(t)
	for _, m := range []string{"GET", "PUT", "DELETE"} {
		rec := doReq(t, h, m, "/api/ddns", "", `{"name":"alice","token":"t"}`)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
			t.Errorf("%s unauthenticated gave %d", m, rec.Code)
		}
	}

	h2, um := newTestAPIWithUsers(t)
	nonAdmin := seedUser(t, um, "bob")
	for _, m := range []string{"GET", "PUT", "DELETE"} {
		rec := doReq(t, h2, m, "/api/ddns", nonAdmin, `{"name":"alice","token":"t"}`)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s as a non-admin gave %d, want 403", m, rec.Code)
		}
	}
}

// putDDNS must persist the name, THEN post the update, THEN adopt the
// domain: adopting first would put a name that has not been confirmed with
// the service in front of ACME, and posting before persisting would leave
// nothing on disk if the process died mid-request. The stub names service
// reads the domain manager and the ddns store AT THE MOMENT it is called,
// which is the only way to observe an ordering bug rather than just an
// end state a reordering would also reach.
func TestPutDDNSOrdersPersistPostThenAdopt(t *testing.T) {
	_, dom := newDomainAPI(t, "203.0.113.7")
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, err := ddns.Load(filepath.Join(t.TempDir(), "ddns"))
	if err != nil {
		t.Fatal(err)
	}

	var sawPersisted, sawAdoptedEarly atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawPersisted.Store(s.Snapshot().Name == "alice")
		sawAdoptedEarly.Store(dom.Current() == ddns.FQDN("alice"))
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"203.0.113.7","changed":true,"state":"active","expiresAt":9000}`))
	}))
	defer srv.Close()

	upd := ddns.NewUpdater(s, &ddns.Client{BaseURL: srv.URL},
		func(context.Context) (string, bool) { return "203.0.113.7", true })
	h := New(st, testUsers(t), "2.0.0", dom, upd)

	rec := doReq(t, h, "PUT", "/api/ddns", testToken, `{"name":"alice","token":"tok"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d body %s", rec.Code, rec.Body)
	}
	if !sawPersisted.Load() {
		t.Fatal("the names service was posted to before the name was persisted")
	}
	if sawAdoptedEarly.Load() {
		t.Fatal("the domain was adopted before the names service confirmed the update")
	}
	if dom.Current() != ddns.FQDN("alice") {
		t.Fatalf("Current() = %q after PUT, want the adopted name", dom.Current())
	}
}

// Giving up a name must not touch the domain the server currently serves:
// links issued under it keep working until it lapses on its own.
func TestDeleteDDNSDoesNotChangeTheDomain(t *testing.T) {
	_, dom := newDomainAPI(t, "203.0.113.7")
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	upd, _ := testDDNS(t)
	h := New(st, testUsers(t), "2.0.0", dom, upd)

	if rec := doReq(t, h, "PUT", "/api/ddns", testToken, `{"name":"alice","token":"tok"}`); rec.Code != http.StatusOK {
		t.Fatalf("PUT = %d body %s", rec.Code, rec.Body)
	}
	before := dom.Current()
	if before == "" {
		t.Fatal("PUT did not adopt a domain")
	}

	if rec := doReq(t, h, "DELETE", "/api/ddns", testToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("DELETE = %d body %s", rec.Code, rec.Body)
	}
	if dom.Current() != before {
		t.Fatalf("DELETE changed the domain from %q to %q", before, dom.Current())
	}
}
