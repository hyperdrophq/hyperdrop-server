package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/migrate"
)

// A read-only source must keep SERVING while it stops ACCEPTING: that is what
// makes the cutover invisible to recipients holding links.
func TestReadOnlyRefusesWritesButServesReads(t *testing.T) {
	h, st, _ := newMigrateAPI(t)
	st.SetReadOnly(true)

	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"blocked"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("POST /api/shares = %d, want 409 (%s)", rec.Code, rec.Body)
	}
	var out struct {
		Code string `json:"code"`
	}
	unmarshal(t, rec, &out)
	if out.Code != "read-only" {
		t.Fatalf("code = %q, want read-only", out.Code)
	}

	// Reads keep working.
	if rec := doReq(t, h, "GET", "/api/shares", testToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/shares while read-only = %d, want 200", rec.Code)
	}
	if rec := doReq(t, h, "GET", "/api/health", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("health while read-only = %d, want 200", rec.Code)
	}
}

// The migration itself must keep working while the source is frozen, or the
// cutover could never finish.
func TestReadOnlyDoesNotBlockMigrationRoutes(t *testing.T) {
	h, st, _ := newMigrateAPI(t)
	st.SetReadOnly(true)
	if rec := doReq(t, h, "GET", "/api/migrate", testToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/migrate while read-only = %d, want 200", rec.Code)
	}
}

func TestMigrateStatusIsIdleBeforeAnyRun(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	rec := doReq(t, h, "GET", "/api/migrate", testToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var out struct {
		Phase string `json:"phase"`
	}
	unmarshal(t, rec, &out)
	if out.Phase != "" {
		t.Fatalf("phase = %q, want idle (empty)", out.Phase)
	}
}

func TestMigrateStartRequiresDestination(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	if rec := doReq(t, h, "POST", "/api/migrate", testToken, `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestMigrateControlIsAdminOnly(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	for _, m := range []string{"GET", "POST", "DELETE"} {
		rec := doReq(t, h, m, "/api/migrate", "", `{}`)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s /api/migrate unauthenticated = %d, want 401", m, rec.Code)
		}
	}
}

func TestMigrateCutoverWithoutARunIsRefused(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	rec := doReq(t, h, "POST", "/api/migrate/cutover", testToken, `{"domain":"drop.example.com"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("cutover with no migration = %d, want 409", rec.Code)
	}
}

// Cancel and rollback must lift the freeze even with no live controller — that
// is the escape hatch after a restart left the source frozen.
func TestCancelLiftsReadOnlyWithoutAController(t *testing.T) {
	h, st, _ := newMigrateAPI(t)
	st.SetReadOnly(true)
	if rec := doReq(t, h, "DELETE", "/api/migrate", testToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("cancel = %d, want 200", rec.Code)
	}
	if st.ReadOnly() {
		t.Fatal("cancel did not lift the freeze")
	}

	st.SetReadOnly(true)
	if rec := doReq(t, h, "POST", "/api/migrate/rollback", testToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("rollback = %d, want 200", rec.Code)
	}
	if st.ReadOnly() {
		t.Fatal("rollback did not lift the freeze")
	}
}

func TestFinishRetiresTheSource(t *testing.T) {
	h, st, _ := newMigrateAPI(t)
	if rec := doReq(t, h, "POST", "/api/migrate/finish", testToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("finish = %d, want 200", rec.Code)
	}
	if !st.ReadOnly() {
		t.Fatal("a retired source is still accepting writes")
	}
}

// A migration outlives the process that started it: the copy runs for hours and
// a reboot, a deploy or an OOM in between is ordinary. The cutover must pick up
// from the persisted state rather than answering "no migration is running"
// forever — which is what a restart between copy and cutover used to cause.
func TestCutoverWorksAfterARestart(t *testing.T) {
	h, _, dir := newMigrateAPI(t)

	// A migration that got as far as a converged copy, with no live controller
	// in this process — exactly the state a restart leaves behind.
	if err := migrate.SaveState(filepath.Join(dir, "migration.json"), migrate.State{
		Phase:       migrate.PhaseCopied,
		DestBaseURL: "http://127.0.0.1:9", // unreachable is fine; it must not 409
		DestToken:   "hd_m_persisted",
	}); err != nil {
		t.Fatal(err)
	}

	rec := doReq(t, h, "POST", "/api/migrate/cutover", testToken, `{"domain":""}`)
	if rec.Code == http.StatusConflict {
		t.Fatalf("cutover after a restart = 409 %s — the persisted migration "+
			"can never be finished", rec.Body)
	}
	if rec.Code != http.StatusAccepted {
		t.Fatalf("cutover = %d, want 202 (%s)", rec.Code, rec.Body)
	}

	// The cutover it started is now retrying against an unreachable
	// destination — correctly, and forever. Stop it, or the goroutine keeps
	// rewriting migration.json while the temp dir is being removed.
	doReq(t, h, "DELETE", "/api/migrate", testToken, "")
	deadline := time.Now().Add(5 * time.Second)
	for {
		st, _ := migrate.LoadState(filepath.Join(dir, "migration.json"))
		if !st.Active() || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// With nothing ever started, it must still refuse.
func TestCutoverWithNoMigrationAtAllIsRefused(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	if rec := doReq(t, h, "POST", "/api/migrate/cutover", testToken, `{}`); rec.Code != http.StatusConflict {
		t.Fatalf("cutover with no migration = %d, want 409", rec.Code)
	}
}

func TestMigrateProbeReportsReachability(t *testing.T) {
	h, _, _ := newMigrateAPI(t)

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","serverID":"abc","version":"9.9.9"}`))
	}))
	defer up.Close()

	rec := doReq(t, h, "POST", "/api/migrate/probe", testToken, `{"url":"`+up.URL+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("probe = %d, want 200 (%s)", rec.Code, rec.Body)
	}
	var out struct {
		Reachable bool   `json:"reachable"`
		Error     string `json:"error"`
	}
	unmarshal(t, rec, &out)
	if !out.Reachable {
		t.Fatalf("reachable = false for a live server: %+v", out)
	}
	// It must never echo the body — otherwise an admin has turned their server
	// into a general-purpose fetcher.
	if strings.Contains(rec.Body.String(), "serverID") {
		t.Fatalf("the probe echoed the response body: %s", rec.Body)
	}
}

func TestMigrateProbeReportsUnreachable(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	// Port 9 (discard) is reserved and refuses fast, so this never hits a real
	// service on a developer's machine.
	rec := doReq(t, h, "POST", "/api/migrate/probe", testToken, `{"url":"http://127.0.0.1:9"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("probe = %d, want 200 even when unreachable", rec.Code)
	}
	var out struct {
		Reachable bool   `json:"reachable"`
		Error     string `json:"error"`
	}
	unmarshal(t, rec, &out)
	if out.Reachable || out.Error == "" {
		t.Fatalf("want unreachable with a reason, got %+v", out)
	}
}

func TestMigrateProbeIsAdminOnly(t *testing.T) {
	h, _, _ := newMigrateAPI(t)
	if rec := doReq(t, h, "POST", "/api/migrate/probe", "", `{"url":"http://x"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated probe = %d, want 401", rec.Code)
	}
}

// The open health endpoint is how a LAN-pinned client learns the box it can
// still reach is the one that was migrated AWAY: the certificate and the
// serverID both survive a migration by design, so the read-only freeze is
// the only telltale the source has.
func TestHealthReportsReadOnly(t *testing.T) {
	h, st := newTestAPIStore(t)
	rec := doReq(t, h, "GET", "/api/health", "", "")
	if strings.Contains(rec.Body.String(), "readOnly") {
		t.Fatalf("a writable server advertises readOnly: %s", rec.Body)
	}
	st.SetReadOnly(true)
	rec = doReq(t, h, "GET", "/api/health", "", "")
	if !strings.Contains(rec.Body.String(), `"readOnly":true`) {
		t.Fatalf("health while frozen = %s, want readOnly:true", rec.Body)
	}
}
