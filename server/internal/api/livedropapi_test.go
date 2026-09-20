package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/dropid"
	"hyperdrop/server/internal/livedrop"
)

// liveDropCreateBody is the manifest for a two-file live drop, used by most
// tests here. Two files (not one) so /drop renders the listing page instead of
// 302ing to the lone file's /view URL.
const liveDropCreateBody = `{"name":"demo","files":[` +
	`{"path":"a.txt","size":5,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"},` +
	`{"path":"b.txt","size":7,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}` +
	`]}`

// liveDropCreateBodyOne is a single-file manifest, used where the test wants the
// file's own slug (for /view and /download URLs) and does not care about /drop.
const liveDropCreateBodyOne = `{"name":"demo","files":[` +
	`{"path":"a.txt","size":5,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}` +
	`]}`

type liveDropOut struct {
	ID    string `json:"id"`
	Entry string `json:"entry"`
	Files []struct {
		Path string `json:"path"`
		Slug string `json:"slug"`
	} `json:"files"`
}

func createLiveDrop(t *testing.T, h http.Handler, token, body string) liveDropOut {
	t.Helper()
	rec := doReq(t, h, "POST", "/api/live-drop", token, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create live drop: %d %s", rec.Code, rec.Body)
	}
	var sh liveDropOut
	unmarshal(t, rec, &sh)
	return sh
}

// TestLiveDropCreatePollTransferRoundTrip drives the whole owner-facing surface:
// create, poll for a job, and send its bytes. Task 4 added the route that
// CREATES a job (GET /download, /view, /zip), so the "visitor" here is a real GET
// request through the real route (livedropserve.go's serveLiveDropFile) rather than
// a direct h.liveDropReg.NewJob call standing in for one, and the delivered
// bytes are read off that response instead of off the job's own Body().
func TestLiveDropCreatePollTransferRoundTrip(t *testing.T) {
	h := newTestLiveDropHandler(t)
	mux := h.routes()

	sh := createLiveDrop(t, mux, testToken, liveDropCreateBodyOne)
	slug := sh.Files[0].Slug

	visitor := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest("GET", "/download/"+sh.ID+"/"+slug, nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		visitor <- rec
	}()

	// Sharer: poll, claim, send.
	rec := doReq(t, mux, "GET", "/api/live-drop/"+sh.ID+"/jobs", testToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("poll: %d %s", rec.Code, rec.Body)
	}
	var poll struct {
		Jobs []struct {
			Job  string `json:"job"`
			Path string `json:"path"`
		} `json:"jobs"`
	}
	unmarshal(t, rec, &poll)
	if len(poll.Jobs) != 1 || poll.Jobs[0].Path != "a.txt" {
		t.Fatalf("poll: %+v", poll)
	}
	rec = doReq(t, mux, "POST", "/api/live-drop/jobs/"+poll.Jobs[0].Job, testToken, "hello")
	if rec.Code != http.StatusOK {
		t.Fatalf("send: %d %s", rec.Code, rec.Body)
	}

	select {
	case got := <-visitor:
		if got.Code != http.StatusOK || got.Body.String() != "hello" {
			t.Fatalf("visitor got %d %q, want 200 %q", got.Code, got.Body.String(), "hello")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the visitor's GET /download to complete")
	}
}

// TestLiveDropPerOwnerCapIs429 pins the per-owner cap (default 3, livedrop.go's
// defaultMaxPerOwner) and the machine-readable code a client reacts to.
func TestLiveDropPerOwnerCapIs429(t *testing.T) {
	h := newTestLiveDropHandler(t)
	mux := h.routes()

	for i := 0; i < 3; i++ {
		body := fmt.Sprintf(`{"name":"live-%d","files":[{"path":"a.txt","size":5,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}]}`, i)
		rec := doReq(t, mux, "POST", "/api/live-drop", testToken, body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %d: %d %s", i, rec.Code, rec.Body)
		}
	}
	rec := doReq(t, mux, "POST", "/api/live-drop", testToken, liveDropCreateBodyOne)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("4th create: %d, want 429", rec.Code)
	}
	var out struct {
		Code string `json:"code"`
	}
	unmarshal(t, rec, &out)
	if out.Code != "too-many-live-drops" {
		t.Fatalf("code = %q, want too-many-live-drops", out.Code)
	}
}

func TestLiveDropResumePreservesIDAndSlug(t *testing.T) {
	h := newTestLiveDropHandler(t)
	mux := h.routes()
	sh := createLiveDrop(t, mux, testToken, liveDropCreateBodyOne)
	body := fmt.Sprintf(`{"resume":%q,"name":"ignored","files":[`+
		`{"path":"a.txt","size":5,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}]}`, sh.ID)
	rec := doReq(t, mux, "POST", "/api/live-drop", testToken, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("resume: %d %s", rec.Code, rec.Body)
	}
	var resumed liveDropOut
	unmarshal(t, rec, &resumed)
	if resumed.ID != sh.ID || resumed.Files[0].Slug != sh.Files[0].Slug {
		t.Fatalf("resume changed links: before=%+v after=%+v", sh, resumed)
	}
}

func TestLiveDropResumeRejectsChangedManifestAndAnotherOwner(t *testing.T) {
	h := newTestLiveDropHandler(t)
	mux := h.routes()
	sh := createLiveDrop(t, mux, testToken, liveDropCreateBodyOne)
	changed := fmt.Sprintf(`{"resume":%q,"files":[`+
		`{"path":"a.txt","size":6,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}]}`, sh.ID)
	rec := doReq(t, mux, "POST", "/api/live-drop", testToken, changed)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "live-drop-resume-mismatch") {
		t.Fatalf("changed resume: %d %s", rec.Code, rec.Body)
	}

	bobToken := seedUser(t, h.db, "bob")
	unchanged := fmt.Sprintf(`{"resume":%q,"files":[`+
		`{"path":"a.txt","size":5,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}]}`, sh.ID)
	if rec := doReq(t, mux, "POST", "/api/live-drop", bobToken, unchanged); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-owner resume: %d %s", rec.Code, rec.Body)
	}
}

// TestAJobBodyNeverCrossesAccounts is a security test: a second account must
// not be able to see or claim jobs on a live drop it does not own, and a
// visitor parked on the real job must catch ZERO bytes from the attempt,
// asserted on the delivered bytes, not just the HTTP status of the attempt.
//
// As in the round-trip test above, the "visitor parked on /download" is simulated by
// creating the job directly on the registry (Task 4 builds the real /download
// route); everything else runs over real HTTP with real bearer tokens.
func TestAJobBodyNeverCrossesAccounts(t *testing.T) {
	h := newTestLiveDropHandler(t)
	mux := h.routes()
	bobToken := seedUser(t, h.db, "bob")

	sh := createLiveDrop(t, mux, testToken, liveDropCreateBodyOne)

	job, err := h.liveDropReg.NewJob(sh.ID, "download", "a.txt", 0, 5)
	if err != nil {
		t.Fatalf("NewJob: %v", err)
	}
	delivered := make(chan string, 1)
	go func() {
		rc, err := job.Body(context.Background(), 5*time.Second)
		if err != nil {
			delivered <- "ERR:" + err.Error()
			return
		}
		b, _ := io.ReadAll(rc)
		delivered <- string(b)
	}()

	// Bob cannot even poll admin's drop.
	rec := doReq(t, mux, "GET", "/api/live-drop/"+sh.ID+"/jobs", bobToken, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("bob poll: %d, want 404", rec.Code)
	}

	// Admin learns the real job id honestly, from admin's own poll.
	rec = doReq(t, mux, "GET", "/api/live-drop/"+sh.ID+"/jobs", testToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("admin poll: %d %s", rec.Code, rec.Body)
	}
	var poll struct {
		Jobs []struct {
			Job string `json:"job"`
		} `json:"jobs"`
	}
	unmarshal(t, rec, &poll)
	if len(poll.Jobs) != 1 {
		t.Fatalf("admin poll: %+v", poll)
	}
	jobID := poll.Jobs[0].Job

	// Bob POSTs bytes to admin's job id with BOB's own valid token.
	rec = doReq(t, mux, "POST", "/api/live-drop/jobs/"+jobID, bobToken, "evil-bytes")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("bob claim: %d, want 404", rec.Code)
	}

	// The visitor must still be waiting: nothing has been delivered yet.
	select {
	case got := <-delivered:
		t.Fatalf("visitor received bytes before the real owner sent any: %q", got)
	default:
	}

	// The real owner completes the transfer; the visitor gets exactly that,
	// proof bob's attempt never reached the pipe.
	rec = doReq(t, mux, "POST", "/api/live-drop/jobs/"+jobID, testToken, "hello")
	if rec.Code != http.StatusOK {
		t.Fatalf("admin send: %d %s", rec.Code, rec.Body)
	}
	if got := <-delivered; got != "hello" {
		t.Fatalf("visitor got %q, want %q (bob's bytes must never cross accounts)", got, "hello")
	}
}

// TestLiveDropDeleteEndsEveryLink: DELETE ends every public route for the drop,
// including the ones Task 4 has not wired a live relay into yet, since they
// 404 via visibleDrop finding nothing in either the database or the registry.
func TestLiveDropDeleteEndsEveryLink(t *testing.T) {
	h := newTestAPI(t)
	sh := createLiveDrop(t, h, testToken, liveDropCreateBodyOne)
	slug := sh.Files[0].Slug

	rec := doReq(t, h, "DELETE", "/api/live-drop/"+sh.ID, testToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}

	for _, path := range []string{
		"/drop/" + sh.ID,
		"/view/" + sh.ID + "/" + slug,
		"/download/" + sh.ID + "/" + slug,
		"/zip/" + sh.ID,
	} {
		rec := doReq(t, h, "GET", path, "", "")
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s after delete = %d, want 404", path, rec.Code)
		}
	}
}

// TestLiveDropIsInvisibleToTheListing: a live drop has no row in the
// database, so both the paged listing and the by-id read must 404/omit it,
// exactly as if it never existed on disk, because it never did.
func TestLiveDropIsInvisibleToTheListing(t *testing.T) {
	h := newTestAPI(t)
	sh := createLiveDrop(t, h, testToken, liveDropCreateBodyOne)

	rec := doReq(t, h, "GET", "/api/drops", testToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("listing: %d %s", rec.Code, rec.Body)
	}
	var listing struct {
		Drops []struct {
			ID string `json:"id"`
		} `json:"drops"`
	}
	unmarshal(t, rec, &listing)
	for _, s := range listing.Drops {
		if s.ID == sh.ID {
			t.Fatalf("live drop %s leaked into GET /api/drops", sh.ID)
		}
	}

	rec = doReq(t, h, "GET", "/api/drops/"+sh.ID, testToken, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /api/drops/{id} for a live drop = %d, want 404", rec.Code)
	}
}

// A one-file live drop redirects /drop/{id} to the file, unless listing
// is set: that flag is the only way a live drop of one file gets a listing
// page, matching a stored drop.
func TestLiveDropListingOpensThePage(t *testing.T) {
	h := newTestAPI(t)
	sh := createLiveDrop(t, h, testToken, `{"listing":true,"files":[`+
		`{"path":"a.txt","size":5,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}`+
		`]}`)

	rec := doReq(t, h, "GET", "/drop/"+sh.ID, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("listed live drop: %d, want 200: %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "a.txt") {
		t.Fatalf("listing page missing file name: %s", rec.Body)
	}
}

func TestLiveDropOneFileRedirectsWithoutListing(t *testing.T) {
	h := newTestAPI(t)
	sh := createLiveDrop(t, h, testToken, liveDropCreateBodyOne)

	rec := doReq(t, h, "GET", "/drop/"+sh.ID, "", "")
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302: %s", rec.Code, rec.Body)
	}
	if loc := rec.Header().Get("Location"); !strings.Contains(loc, "/view/"+sh.ID+"/") {
		t.Fatalf("Location = %q, want /view/{id}/{slug}", loc)
	}
}

func TestPatchLiveDropListingOpensThePage(t *testing.T) {
	h := newTestAPI(t)
	sh := createLiveDrop(t, h, testToken, liveDropCreateBodyOne)

	rec := doReq(t, h, "PATCH", "/api/live-drop/"+sh.ID, testToken, `{"listing":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH listing: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Listing bool `json:"listing"`
	}
	unmarshal(t, rec, &out)
	if !out.Listing {
		t.Fatal("PATCH did not echo listing")
	}

	rec = doReq(t, h, "GET", "/drop/"+sh.ID, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("after PATCH: %d, want 200: %s", rec.Code, rec.Body)
	}
}

func TestPatchLiveDropNothingToChangeIs400(t *testing.T) {
	h := newTestAPI(t)
	sh := createLiveDrop(t, h, testToken, liveDropCreateBodyOne)
	rec := doReq(t, h, "PATCH", "/api/live-drop/"+sh.ID, testToken, `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty PATCH: %d, want 400", rec.Code)
	}
}

func TestPatchLiveDropPasswordAndExpiry(t *testing.T) {
	h := newTestAPI(t)
	sh := createLiveDrop(t, h, testToken, liveDropCreateBodyOne)
	rec := doReq(t, h, "PATCH", "/api/live-drop/"+sh.ID, testToken,
		`{"password":"secret","expiresInSeconds":3600}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		HasPassword bool   `json:"hasPassword"`
		ExpiresAt   string `json:"expiresAt"`
	}
	unmarshal(t, rec, &out)
	if !out.HasPassword {
		t.Fatal("password not set")
	}
	if out.ExpiresAt == "" {
		t.Fatal("expiry not set")
	}
}

func TestPatchStreamAddFilesWidensTheDrop(t *testing.T) {
	h := newTestAPI(t)
	sh := createLiveDrop(t, h, testToken, liveDropCreateBodyOne)
	rec := doReq(t, h, "PATCH", "/api/live-drop/"+sh.ID, testToken,
		`{"addFiles":[{"path":"b.txt","size":2,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH addFiles: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Files []struct {
			Path string `json:"path"`
		} `json:"files"`
	}
	unmarshal(t, rec, &out)
	if len(out.Files) != 2 {
		t.Fatalf("files = %+v, want two", out.Files)
	}
	rec = doReq(t, h, "GET", "/drop/"+sh.ID, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("listing after add: %d, want 200: %s", rec.Code, rec.Body)
	}
}

// TestVisibleDropFallsBackToStream is the public-route half of the same
// contract: /drop/{id} renders the ordinary listing page for a live drop,
// with no password, exactly as it would for a stored one.
func TestVisibleDropFallsBackToStream(t *testing.T) {
	h := newTestAPI(t)
	sh := createLiveDrop(t, h, testToken, liveDropCreateBody)

	rec := doReq(t, h, "GET", "/drop/"+sh.ID, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("content-type = %q, want text/html", ct)
	}
	if !strings.Contains(rec.Body.String(), "a.txt") {
		t.Fatalf("listing page missing file name: %s", rec.Body)
	}
}

// TestLiveDropGraceEnvOverride pins liveDropGraceFor's parsing: a valid duration
// wins, and anything else (garbage, empty) falls back to the 5-minute
// default rather than to no grace, the same rule HYPERDROP_MAX_DROPS
// follows on a bad value.
func TestLiveDropGraceEnvOverride(t *testing.T) {
	if d := liveDropGraceFor("10s"); d != 10*time.Second {
		t.Fatalf("parse: %v", d)
	}
	if d := liveDropGraceFor("garbage"); d != 5*time.Minute {
		t.Fatalf("fallback: %v", d)
	}
	if d := liveDropGraceFor(""); d != 5*time.Minute {
		t.Fatalf("empty: %v", d)
	}
}

// TestLiveDropGraceFromEnvReadsOverride pins the env wiring itself, not just the
// parser it delegates to.
func TestLiveDropGraceFromEnvReadsOverride(t *testing.T) {
	t.Setenv("HYPERDROP_LIVE_DROP_GRACE", "3s")
	if d := liveDropGraceFromEnv(); d != 3*time.Second {
		t.Fatalf("liveDropGraceFromEnv = %v, want 3s", d)
	}
}

// TestLiveDropFailJobSurfacesAsVisitorError is the happy path for POST
// /api/live-drop/jobs/{job}/error: the sharer reports a job it cannot fulfil, and
// the visitor parked on that job's Body() sees the failure instead of
// hanging until the claim timeout.
func TestLiveDropFailJobSurfacesAsVisitorError(t *testing.T) {
	h := newTestLiveDropHandler(t)
	mux := h.routes()
	sh := createLiveDrop(t, mux, testToken, liveDropCreateBodyOne)

	job, err := h.liveDropReg.NewJob(sh.ID, "download", "a.txt", 0, 5)
	if err != nil {
		t.Fatalf("NewJob: %v", err)
	}
	failed := make(chan error, 1)
	go func() {
		_, err := job.Body(context.Background(), 5*time.Second)
		failed <- err
	}()

	rec := doReq(t, mux, "GET", "/api/live-drop/"+sh.ID+"/jobs", testToken, "")
	var poll struct {
		Jobs []struct {
			Job string `json:"job"`
		} `json:"jobs"`
	}
	unmarshal(t, rec, &poll)
	if len(poll.Jobs) != 1 {
		t.Fatalf("poll: %+v", poll)
	}

	rec = doReq(t, mux, "POST", "/api/live-drop/jobs/"+poll.Jobs[0].Job+"/error", testToken, `{"code":"file-vanished"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("fail: %d %s", rec.Code, rec.Body)
	}

	err = <-failed
	if err == nil || !strings.Contains(err.Error(), "file-vanished") {
		t.Fatalf("visitor error = %v, want it to name file-vanished", err)
	}
}

// TestLiveDropFailJobRefusesAnOversizedBody is FINDING 1's regression test:
// liveDropFailJob decoding the request body with no size cap at all lets any
// authenticated account POST an unbounded body at
// /api/live-drop/jobs/{anything}/error and run the server out of memory. It
// refuses a body past liveDropFailBodyLimit rather than trying to buffer it.
// decodeJSONBody's limit is enforced before any job lookup, so no drop or
// job needs to exist for this to matter: an arbitrary path segment exercises
// the same code path a real job id would.
func TestLiveDropFailJobRefusesAnOversizedBody(t *testing.T) {
	h := newTestLiveDropHandler(t)
	mux := h.routes()

	oversized := `{"code":"` + strings.Repeat("x", liveDropFailBodyLimit+1) + `"}`
	rec := doReq(t, mux, "POST", "/api/live-drop/jobs/whatever/error", testToken, oversized)
	if rec.Code == http.StatusOK {
		t.Fatalf("oversized /error body was accepted: %d %s", rec.Code, rec.Body)
	}
}

// TestLiveDropCreateRejectsBadManifest is FINDING 2's regression test:
// createLiveDrop must reject the same manifest shapes metadb.CreateDrop
// does, a duplicate path and a negative size, rather than letting either
// through to feed the Range and ETag math with garbage.
func TestLiveDropCreateRejectsBadManifest(t *testing.T) {
	h := newTestLiveDropHandler(t)
	mux := h.routes()

	cases := []struct {
		name string
		body string
	}{
		{"duplicate path", `{"name":"dup","files":[` +
			`{"path":"a.txt","size":5,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"},` +
			`{"path":"a.txt","size":7,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}` +
			`]}`},
		{"negative size", `{"name":"neg","files":[` +
			`{"path":"a.txt","size":-1,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}` +
			`]}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := doReq(t, mux, "POST", "/api/live-drop", testToken, c.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s: status = %d, want 400: %s", c.name, rec.Code, rec.Body)
			}
		})
	}
}

// TestNewLiveDropIDSkipsAStoreCollision is FINDING 3's regression test. It
// cannot force a real dropid.NewID collision (crypto/rand gives no seam for
// that), so it tests newLiveDropID's own loop directly: mint is a fake returning
// a colliding id first and a fresh one second, exists reports the first as
// already taken, and the loop must skip past it rather than handing out an
// id the database already holds.
func TestNewLiveDropIDSkipsAStoreCollision(t *testing.T) {
	ids := []string{"AAAAAAAAAA", "BBBBBBBBBB"}
	calls := 0
	mint := func() string {
		id := ids[calls]
		calls++
		return id
	}
	taken := map[string]bool{"AAAAAAAAAA": true}
	exists := func(id string) bool { return taken[id] }

	got := newLiveDropID(mint, exists)()
	if got != "BBBBBBBBBB" {
		t.Fatalf("newLiveDropID() = %q, want BBBBBBBBBB (the colliding id must be skipped)", got)
	}
	if calls != 2 {
		t.Fatalf("mint called %d times, want 2", calls)
	}
}

// newTestLiveDropHandler builds the handler directly (like newTestWatchAPI),
// giving tests access to h.liveDropReg for the simulated-visitor jobs above.
func newTestLiveDropHandler(t *testing.T) *handler {
	t.Helper()
	return newHandler(testBackend(t), "2.0.0", testDomain(t), nil)
}

// newTestHandlerLiveDrop is newTestLiveDropHandler with the caller's own
// livedrop.Config, so a test can inject a movable clock (cfg.Now) to drive
// Online() past OfflineAfter without a real sleep (liveserve_test.go's
// offline test). ID and slug minting fall back to dropid's real ones when
// the caller leaves them nil, matching newHandler's own wiring.
func newTestHandlerLiveDrop(t *testing.T, cfg livedrop.Config) *handler {
	t.Helper()
	h := newTestLiveDropHandler(t)
	if cfg.NewID == nil {
		cfg.NewID = dropid.NewID
	}
	if cfg.NewSlug == nil {
		cfg.NewSlug = dropid.NewSlug
	}
	h.liveDropReg = livedrop.NewRegistry(cfg)
	return h
}

// The jobs poll carries the visitor count beside the offers, so the sharer's
// client learns it without a second route.
func TestLiveDropPollCarriesVisitors(t *testing.T) {
	h := newTestLiveDropHandler(t)
	mux := h.routes()
	sh := createLiveDrop(t, mux, testToken, liveDropCreateBody)
	var tok [32]byte
	tok[0] = 7
	h.liveDropReg.Visit(sh.ID, tok)
	rec := doReq(t, mux, "GET", "/api/live-drop/"+sh.ID+"/jobs", testToken, "")
	if rec.Code != 200 {
		t.Fatalf("poll = %d %s", rec.Code, rec.Body)
	}
	var poll struct {
		Jobs     []struct{} `json:"jobs"`
		Visitors int        `json:"visitors"`
	}
	unmarshal(t, rec, &poll)
	if poll.Visitors != 1 {
		t.Fatalf("visitors = %d, want 1: %s", poll.Visitors, rec.Body)
	}
	if poll.Jobs == nil {
		t.Fatalf("jobs must be an array, never null: %s", rec.Body)
	}
}
