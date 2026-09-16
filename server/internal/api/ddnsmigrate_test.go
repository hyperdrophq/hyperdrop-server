package api

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/store"
)

// waitForHit polls until the stub names service has been hit at least once.
// GET /api/ddns reports the STORE, which a dropped Start call would leave
// looking identical to a working one; only an actual request to the stub
// proves the heartbeat ran.
func waitForHit(t *testing.T, hits *atomic.Int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for hits.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no heartbeat was posted for the name this server just took over")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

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
// which is already where the domain and certificates change hands, and the
// destination begins heartbeating for it immediately, not only once it
// happens to restart.
func TestFinalizeTakesOverTheFreeName(t *testing.T) {
	h, upd, hits := migrateAPIWithDDNS(t)
	tok := openSession(t, h)

	body := `{"ddns":{"name":"alice","token":"tok-123"}}`
	if rec := doReq(t, h, "POST", "/api/migrate/finalize", tok, body); rec.Code != http.StatusOK {
		t.Fatalf("finalize: %d %s", rec.Code, rec.Body)
	}
	if got := ddnsState(t, h); !got.Configured || got.Name != "alice" {
		t.Fatalf("destination reports %+v after the handover", got)
	}
	if got := upd.Store().Snapshot(); got.Name != "alice" || got.Token != "tok-123" {
		t.Fatalf("the updater's own store disagrees with GET /api/ddns: %+v", got)
	}
	waitForHit(t, hits)
}

// A free name is served under its own certificate, independent of the
// domain: without one, the first heartbeat this test just observed moves the
// A record here while nothing here can complete the TLS handshake for it.
func TestFinalizeGetsACertificateForTheFreeName(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PrepareSchema(); err != nil {
		t.Fatal(err)
	}
	dom, err := domain.Load(filepath.Join(t.TempDir(), "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	var managed []string
	dom.Manage = func(d string) error { managed = append(managed, d); return nil }
	upd, _ := testDDNS(t)
	h := NewWithMigration(st, testUsers(t), migrateTestVersion, dom, upd, Deployment{DataDir: dir})
	tok := openSession(t, h)

	body := `{"ddns":{"name":"alice","token":"tok-123"}}`
	if rec := doReq(t, h, "POST", "/api/migrate/finalize", tok, body); rec.Code != http.StatusOK {
		t.Fatalf("finalize: %d %s", rec.Code, rec.Body)
	}
	want := ddns.FQDN("alice")
	for _, d := range managed {
		if d == want {
			return
		}
	}
	t.Fatalf("finalize never asked for a certificate for %s; managed = %v", want, managed)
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

// A finalize that fails after the free name is validated but before the
// certificate work completes must not leave the destination heartbeating for
// a name the source may still hold: two servers on the same token would each
// post their own address, and the name would flap between them.
func TestFinalizeFailingPartwayLeavesNoFreeNameConfigured(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	tok := openSession(t, h)

	// A cert asset path outside the data directory makes writeCertAssets
	// fail before the ddns store is ever touched.
	body := `{"ddns":{"name":"alice","token":"tok-123"},"certs":{"../escape":"AAAA"}}`
	rec := doReq(t, h, "POST", "/api/migrate/finalize", tok, body)
	if rec.Code == http.StatusOK {
		t.Fatalf("finalize with an escaping cert path succeeded: %d %s", rec.Code, rec.Body)
	}
	if got := ddnsState(t, h); got.Configured {
		t.Fatalf("a failed finalize left a free name configured: %+v", got)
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
