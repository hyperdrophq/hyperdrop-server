package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/stream"
	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
)

// serveStreamBody plays the sharer side of the job rendezvous for shareID, in
// the background, for as long as the test runs: poll the registry for
// offers and answer each one with the slice of content its start/end names
// (end < 0 means "to EOF"). It talks to h.streamReg directly rather than
// through the /api/stream routes: those routes and their poll/claim/send
// wiring are Task 3's territory and are pinned there, and everything new in
// this file is on the VISITOR side (serveStreamFile/serveStreamZip), which every
// test below reaches through a real GET /view, /download or /zip. A wrong start/end
// would still show up here, in the bytes the visitor actually receives.
//
// Talking to h.streamReg directly rather than through the authenticated
// /api/stream routes also means this helper never touches users.Manager, which
// matters to TestAStreamShareNeverWritesToTheVolume below: it is not what
// could trip that test's assertion either way.
func serveStreamBody(t *testing.T, h *handler, shareID, owner, content string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		for {
			offers, err := h.streamReg.Poll(ctx, shareID, owner, time.Second)
			if err != nil {
				return
			}
			for _, o := range offers {
				c, ok := h.streamReg.Claim(owner, o.Job)
				if !ok {
					continue
				}
				chunk := content[o.Start:]
				if o.End >= 0 {
					chunk = content[o.Start : o.End+1]
				}
				io.WriteString(c, chunk)
				c.Close()
			}
			if ctx.Err() != nil {
				return
			}
		}
	}()
}

// doStreamGet issues a request that may block on a live job's rendezvous, so
// it runs the request in its own goroutine and times out rather than
// hanging the suite when something above is broken.
func doStreamGet(t *testing.T, h http.Handler, path string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(rec, req)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a live response")
	}
	return rec
}

func TestStreamRangeRequest(t *testing.T) {
	h := newTestStreamHandler(t)
	mux := h.routes()
	body := `{"name":"demo","files":[` +
		`{"path":"f.txt","size":26,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}]}`
	sh := createStreamShare(t, mux, testToken, body)
	slug := sh.Files[0].Slug
	content := "abcdefghijklmnopqrstuvwxyz"

	serveStreamBody(t, h, sh.ID, users.AdminName, content)

	rec := doStreamGet(t, mux, "/download/"+sh.ID+"/"+slug, map[string]string{"Range": "bytes=10-19"})
	if rec.Code != http.StatusPartialContent {
		t.Fatalf("status = %d, want 206: %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Content-Range"); got != "bytes 10-19/26" {
		t.Fatalf("Content-Range = %q, want %q", got, "bytes 10-19/26")
	}
	if got := rec.Header().Get("Content-Length"); got != "10" {
		t.Fatalf("Content-Length = %q, want 10", got)
	}
	// This is what proves the job the sharer saw actually carried start=10
	// end=19: serveStreamBody slices its content by exactly those fields, so a
	// wrong offer would deliver the wrong substring here.
	if got := rec.Body.String(); got != "klmnopqrst" {
		t.Fatalf("body = %q, want %q", got, "klmnopqrst")
	}
}

func TestStreamETagIsStrongAndStable(t *testing.T) {
	h := newTestStreamHandler(t)
	mux := h.routes()
	body := `{"name":"demo","files":[` +
		`{"path":"f.txt","size":26,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}]}`
	sh := createStreamShare(t, mux, testToken, body)
	slug := sh.Files[0].Slug
	content := "abcdefghijklmnopqrstuvwxyz"

	serveStreamBody(t, h, sh.ID, users.AdminName, content)

	rec1 := doStreamGet(t, mux, "/download/"+sh.ID+"/"+slug, nil)
	etag1 := rec1.Header().Get("ETag")
	if etag1 == "" {
		t.Fatal("no ETag on the first response")
	}

	rec2 := doStreamGet(t, mux, "/download/"+sh.ID+"/"+slug, nil)
	if etag2 := rec2.Header().Get("ETag"); etag2 != etag1 {
		t.Fatalf("ETag changed across requests: %q then %q", etag1, etag2)
	}

	rec3 := doStreamGet(t, mux, "/download/"+sh.ID+"/"+slug, map[string]string{
		"Range": "bytes=0-4", "If-Range": etag1,
	})
	if rec3.Code != http.StatusPartialContent {
		t.Fatalf("If-Range matching the ETag: status = %d, want 206: %s", rec3.Code, rec3.Body)
	}

	rec4 := doStreamGet(t, mux, "/download/"+sh.ID+"/"+slug, map[string]string{
		"Range": "bytes=0-4", "If-Range": `"bogus-999"`,
	})
	if rec4.Code != http.StatusOK {
		t.Fatalf("If-Range not matching the ETag: status = %d, want 200: %s", rec4.Code, rec4.Body)
	}
	if rec4.Body.String() != content {
		t.Fatalf("If-Range mismatch body = %q, want the whole file %q", rec4.Body.String(), content)
	}
}

func TestStreamNeverNegotiatesEncoding(t *testing.T) {
	h := newTestStreamHandler(t)
	mux := h.routes()
	body := `{"name":"demo","files":[` +
		`{"path":"f.txt","size":5,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}]}`
	sh := createStreamShare(t, mux, testToken, body)
	slug := sh.Files[0].Slug

	serveStreamBody(t, h, sh.ID, users.AdminName, "hello")

	rec := doStreamGet(t, mux, "/view/"+sh.ID+"/"+slug, map[string]string{"Accept-Encoding": "zstd, gzip"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, want none", got)
	}
	if rec.Body.String() != "hello" {
		t.Fatalf("body = %q, want identity bytes %q", rec.Body.String(), "hello")
	}
}

func TestOfflineIs503AndListingBanner(t *testing.T) {
	now := time.Now()
	h := newTestHandlerStream(t, stream.Config{
		OfflineAfter: 10 * time.Second,
		Now:          func() time.Time { return now },
	})
	mux := h.routes()

	sh := createStreamShare(t, mux, testToken, streamCreateBody) // two files, so /share renders instead of redirecting
	slug := sh.Files[0].Slug

	// Nothing ever polls this share, so once OfflineAfter passes it reads as
	// offline with no sleep required.
	now = now.Add(15 * time.Second)

	rec := doReq(t, mux, "GET", "/download/"+sh.ID+"/"+slug, "", "")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503: %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Retry-After"); got != "30" {
		t.Fatalf("Retry-After = %q, want 30", got)
	}

	rec = doReq(t, mux, "GET", "/share/"+sh.ID, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("listing status = %d, want 200: %s", rec.Code, rec.Body)
	}
	if !strings.Contains(strings.ToLower(rec.Body.String()), "offline") {
		t.Fatalf("listing page has no offline note: %s", rec.Body)
	}
}

// TestSharerFailureTruncatesTheDownload needs a real network round trip: an
// httptest.ResponseRecorder just accumulates whatever bytes a handler wrote
// into a buffer, so it has no way to notice "fewer bytes than the declared
// Content-Length" the way a real client does. Only a genuine
// httptest.Server, talked to with a real http.Client, can observe the
// truncation this test is about.
func TestSharerFailureTruncatesTheDownload(t *testing.T) {
	h := newTestStreamHandler(t)
	mux := h.routes()
	body := `{"name":"demo","files":[` +
		`{"path":"f.txt","size":10,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}]}`
	sh := createStreamShare(t, mux, testToken, body)
	slug := sh.Files[0].Slug

	srv := httptest.NewUnstartedServer(mux)
	// The short write below is deliberate; keep the server's own log of it
	// out of the test's output.
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.Start()
	defer srv.Close()

	// The sharer claims the job, writes 4 of the 10 declared bytes, and then
	// fails outright (a source read error, a dropped connection): exactly
	// what a real hyperdrop CLI does when its own upload breaks mid-file.
	// This goes straight through h.streamReg rather than the /api/stream/jobs
	// HTTP route, so the failure is exact and not at the mercy of how Go's
	// http.Client happens to buffer a request body that errors mid-stream.
	go func() {
		offers, err := h.streamReg.Poll(context.Background(), sh.ID, users.AdminName, 5*time.Second)
		if err != nil || len(offers) != 1 {
			return
		}
		c, ok := h.streamReg.Claim(users.AdminName, offers[0].Job)
		if !ok {
			return
		}
		io.WriteString(c, "abcd")
		c.CloseWithError(errors.New("source read failed"))
	}()

	resp, err := srv.Client().Get(srv.URL + "/download/" + sh.ID + "/" + slug)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.ContentLength != 10 {
		t.Fatalf("Content-Length = %d, want 10 (the declared size, not what actually arrived)", resp.ContentLength)
	}
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("visitor read a clean body despite the sharer's failure; truncation must surface as an error")
	}
}

func TestStreamZipHasExactLength(t *testing.T) {
	h := newTestStreamHandler(t)
	mux := h.routes()
	body := `{"name":"demo","zipSize":12,"files":[` +
		`{"path":"a.txt","size":5,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"},` +
		`{"path":"b.txt","size":7,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}` +
		`]}`
	sh := createStreamShare(t, mux, testToken, body)
	zipContent := "zippedbytes!"
	if len(zipContent) != 12 {
		t.Fatalf("fixture bug: %q is %d bytes, want 12", zipContent, len(zipContent))
	}

	serveStreamBody(t, h, sh.ID, users.AdminName, zipContent)

	rec := doStreamGet(t, mux, "/zip/"+sh.ID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Content-Length"); got != "12" {
		t.Fatalf("Content-Length = %q, want 12", got)
	}
	if got := rec.Header().Get("Accept-Ranges"); got != "" {
		t.Fatalf("Accept-Ranges = %q, want none for /zip", got)
	}
	if rec.Body.String() != zipContent {
		t.Fatalf("body = %q, want %q", rec.Body.String(), zipContent)
	}
}

// TestUnfurlerNeverCreatesAJob covers the original claim (a bot GET of an
// ordinary file never creates a job) plus FINDING 2's extension: a live
// MP4's card must never advertise a playable video (og:video), since
// og:video is fetched by an anonymous bot with no cookies and no way to be
// gated, and unlike a stored file's, a live file's bytes come off the
// sharer's own uplink. A stray or adversarial request that names the
// ?ogmedia=1 escape hatch explicitly must still get the card, never bytes,
// and must never create a job either.
func TestUnfurlerNeverCreatesAJob(t *testing.T) {
	h := newTestStreamHandler(t)
	h.streamPollPark = 30 * time.Millisecond
	mux := h.routes()
	body := `{"name":"demo","files":[` +
		`{"path":"f.txt","size":5,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}]}`
	sh := createStreamShare(t, mux, testToken, body)
	slug := sh.Files[0].Slug

	req := httptest.NewRequest("GET", "/view/"+sh.ID+"/"+slug, nil)
	req.Header.Set("User-Agent", "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)")
	rec := httptest.NewRecorder()
	// No goroutine and no timeout needed: an unfurler must never reach the
	// job rendezvous at all, so this call must return immediately on its
	// own.
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unfurler status = %d, want 200: %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("unfurler content-type = %q, want an HTML card", ct)
	}

	offers, err := h.streamReg.Poll(context.Background(), sh.ID, users.AdminName, h.streamPark())
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if len(offers) != 0 {
		t.Fatalf("the unfurler request created a job: %+v (the sharer's uplink must never be touched)", offers)
	}

	// FINDING 2: a live, otherwise-playable MP4.
	videoBody := `{"name":"clip","files":[` +
		`{"path":"clip.mp4","size":1000000,"mime":"video/mp4","mtime":"2026-08-06T10:00:00Z"}]}`
	videoSh := createStreamShare(t, mux, testToken, videoBody)
	videoSlug := videoSh.Files[0].Slug

	req = httptest.NewRequest("GET", "/view/"+videoSh.ID+"/"+videoSlug, nil)
	req.Header.Set("User-Agent", "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("video card status = %d, want 200: %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "og:video") {
		t.Fatalf("a stream share's card advertised og:video, which a bot can fetch with no gate: %s", rec.Body)
	}

	// The escape hatch named explicitly, with a bot UA: still the card, not
	// bytes, and still zero jobs.
	req = httptest.NewRequest("GET", "/view/"+videoSh.ID+"/"+videoSlug+"?ogmedia=1", nil)
	req.Header.Set("User-Agent", "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ogmedia=1 status = %d, want 200: %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("ogmedia=1 content-type = %q, want an HTML card (bytes must never be served)", ct)
	}

	offers, err = h.streamReg.Poll(context.Background(), videoSh.ID, users.AdminName, h.streamPark())
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if len(offers) != 0 {
		t.Fatalf("a bot GET with ?ogmedia=1 created a job: %+v", offers)
	}
}

// TestHeadNeverCreatesAJob is FINDING 1's regression test. Go's ServeMux
// answers a HEAD request from a registered GET pattern, and http.ServeContent
// already short-circuits HEAD for a stored file, but serveStreamFile's own
// Range/job logic did not: a HEAD used to mint a job, pull the WHOLE file
// over the sharer's uplink, and (with nobody polling) park the visitor for
// the full claim wait. Every header a HEAD needs (type, length, ETag,
// Accept-Ranges, disposition) is pure manifest data, so it must be answered
// without ever reaching NewJob.
func TestHeadNeverCreatesAJob(t *testing.T) {
	h := newTestStreamHandler(t)
	h.streamPollPark = 30 * time.Millisecond
	mux := h.routes()
	body := `{"name":"demo","files":[` +
		`{"path":"f.txt","size":26,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}]}`
	sh := createStreamShare(t, mux, testToken, body)
	slug := sh.Files[0].Slug

	req := httptest.NewRequest(http.MethodHead, "/download/"+sh.ID+"/"+slug, nil)
	rec := httptest.NewRecorder()
	// No goroutine, no timeout: a HEAD must answer entirely from the
	// manifest, with no job and no wait on the sharer at all.
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HEAD status = %d, want 200: %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Content-Length"); got != "26" {
		t.Fatalf("Content-Length = %q, want 26", got)
	}
	if rec.Header().Get("ETag") == "" {
		t.Fatal("HEAD response carries no ETag")
	}
	if rec.Header().Get("Accept-Ranges") != "bytes" {
		t.Fatalf("Accept-Ranges = %q, want bytes", rec.Header().Get("Accept-Ranges"))
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("HEAD response has a body: %q", rec.Body.String())
	}

	offers, err := h.streamReg.Poll(context.Background(), sh.ID, users.AdminName, h.streamPark())
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if len(offers) != 0 {
		t.Fatalf("the HEAD request created a job: %+v", offers)
	}
}

// TestRangedHeadAnswersWithContentRange checks the ranged HEAD case
// specifically named in FINDING 1: Content-Range must be present and
// correct on a 206 HEAD, exactly as it would be on the GET, still with no
// job ever created.
func TestRangedHeadAnswersWithContentRange(t *testing.T) {
	h := newTestStreamHandler(t)
	h.streamPollPark = 30 * time.Millisecond
	mux := h.routes()
	body := `{"name":"demo","files":[` +
		`{"path":"f.txt","size":26,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}]}`
	sh := createStreamShare(t, mux, testToken, body)
	slug := sh.Files[0].Slug

	req := httptest.NewRequest(http.MethodHead, "/download/"+sh.ID+"/"+slug, nil)
	req.Header.Set("Range", "bytes=10-19")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusPartialContent {
		t.Fatalf("HEAD status = %d, want 206: %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Content-Range"); got != "bytes 10-19/26" {
		t.Fatalf("Content-Range = %q, want %q", got, "bytes 10-19/26")
	}
	if got := rec.Header().Get("Content-Length"); got != "10" {
		t.Fatalf("Content-Length = %q, want 10", got)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("HEAD response has a body: %q", rec.Body.String())
	}

	offers, err := h.streamReg.Poll(context.Background(), sh.ID, users.AdminName, h.streamPark())
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if len(offers) != 0 {
		t.Fatalf("the ranged HEAD request created a job: %+v", offers)
	}
}

// TestHeadOnZipNeverCreatesAJob is TestHeadNeverCreatesAJob's /zip sibling.
func TestHeadOnZipNeverCreatesAJob(t *testing.T) {
	h := newTestStreamHandler(t)
	h.streamPollPark = 30 * time.Millisecond
	mux := h.routes()
	body := `{"name":"demo","zipSize":12,"files":[` +
		`{"path":"a.txt","size":5,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"},` +
		`{"path":"b.txt","size":7,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}` +
		`]}`
	sh := createStreamShare(t, mux, testToken, body)

	req := httptest.NewRequest(http.MethodHead, "/zip/"+sh.ID, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HEAD status = %d, want 200: %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Content-Length"); got != "12" {
		t.Fatalf("Content-Length = %q, want 12", got)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/zip" {
		t.Fatalf("Content-Type = %q, want application/zip", got)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("HEAD response has a body: %q", rec.Body.String())
	}

	offers, err := h.streamReg.Poll(context.Background(), sh.ID, users.AdminName, h.streamPark())
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if len(offers) != 0 {
		t.Fatalf("the HEAD request created a job: %+v", offers)
	}
}

// TestStreamJobFailureCodeMapsToStatus is FINDING 4's regression test: a
// sharer-reported failure used to always surface to the visitor as the
// generic offline 503, even when the code named something the recipient
// could actually be told. stream.FailedError's Code now drives the status and
// wording, exercised through the real /download route end to end.
func TestStreamJobFailureCodeMapsToStatus(t *testing.T) {
	cases := []struct {
		name       string
		code       string
		wantStatus int
		wantBody   string
	}{
		{"the share itself is gone", "stream-share-ended", http.StatusNotFound, ""},
		{"the source changed mid-send", "source-changed", http.StatusConflict, "changed on the sharer's Mac"},
		{"the source is gone", "source-gone", http.StatusConflict, "no longer on the sharer's Mac"},
		{"an unrecognized code reads as offline", "some-future-code", http.StatusServiceUnavailable, "offline"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newTestStreamHandler(t)
			mux := h.routes()
			body := `{"name":"demo","files":[` +
				`{"path":"f.txt","size":10,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}]}`
			sh := createStreamShare(t, mux, testToken, body)
			slug := sh.Files[0].Slug

			go func() {
				offers, err := h.streamReg.Poll(context.Background(), sh.ID, users.AdminName, 5*time.Second)
				if err != nil || len(offers) != 1 {
					return
				}
				h.streamReg.Fail(users.AdminName, offers[0].Job, c.code)
			}()

			rec := doStreamGet(t, mux, "/download/"+sh.ID+"/"+slug, nil)
			if rec.Code != c.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rec.Code, c.wantStatus, rec.Body)
			}
			if c.wantBody != "" && !strings.Contains(rec.Body.String(), c.wantBody) {
				t.Fatalf("body = %q, want it to contain %q", rec.Body, c.wantBody)
			}
		})
	}
}

// dirEntrySnapshot is one path's recorded state under snapshotDir: a
// directory records only that it exists (IsDir), and a file records its
// size AND a SHA-256 of its content, so a same-size rewrite is caught and
// not just a resize.
type dirEntrySnapshot struct {
	IsDir  bool
	Size   int64
	SHA256 string
}

// snapshotDir walks dir and records every entry, files AND directories,
// under it. Two snapshots that compare equal mean nothing was created,
// removed, or rewritten anywhere under dir: not a file's bytes, not its
// size, and not an empty directory a file-only snapshot would miss
// entirely. Follows TestAnIdlePassNeverTouchesTheVolume's shape (two states
// proven equal) without its chmod-sealing mechanism, since the calls this
// test makes legitimately need to READ the volume (an authenticated lookup,
// an index check): only a CREATE, DELETE or REWRITE is what must be caught
// here.
func snapshotDir(t *testing.T, dir string) map[string]dirEntrySnapshot {
	t.Helper()
	snap := map[string]dirEntrySnapshot{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == dir {
			return nil // the root itself carries no state worth recording
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			snap[rel] = dirEntrySnapshot{IsDir: true}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		hasher := sha256.New()
		if _, err := io.Copy(hasher, f); err != nil {
			return err
		}
		snap[rel] = dirEntrySnapshot{Size: info.Size(), SHA256: hex.EncodeToString(hasher.Sum(nil))}
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", dir, err)
	}
	return snap
}

// TestAStreamShareNeverWritesToTheVolume is the headline claim, proven in two
// parts because the two halves of a share's lifecycle are not the same
// claim.
//
// The relay itself (an ANONYMOUS visitor's GET /share, /download and /zip, plus the
// poll/claim that answers them) is what this test snapshots around: a live
// share stores nothing, so nothing it serves may leave so much as one
// changed byte, changed directory, or new empty directory on the volume.
// users/ is co-located under the same data dir a real deployment uses
// (<dataDir>/users), not a separate temp dir, so the snapshot actually
// covers it and the claim is not vacuous.
//
// Creating and deleting the share are AUTHENTICATED calls, and
// users.Manager.UserByToken bumps a token's LastUsedAt on disk (at most
// once an hour) on every one of those, like any other authenticated
// request anywhere in this server, not a property of stream shares. That
// write is real and expected, and it is NOT what this test is about, so
// create and delete happen OUTSIDE the snapshotted window.
func TestAStreamShareNeverWritesToTheVolume(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	um := testUsersAt(t, filepath.Join(dir, "users"))
	h := newHandler(st, um, "2.0.0", testDomain(t), nil)
	h.streamPollPark = 50 * time.Millisecond
	mux := h.routes()

	body := `{"name":"vol-test","zipSize":8,"files":[` +
		`{"path":"a.txt","size":5,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"},` +
		`{"path":"b.txt","size":7,"mime":"text/plain","mtime":"2026-08-06T10:00:00Z"}` +
		`]}`
	// Authenticated, outside the window: this is the call expected to touch
	// users/admin.json (LastUsedAt, first use of this token).
	sh := createStreamShare(t, mux, testToken, body)

	// One content string covers every job created below: the a.txt download
	// (5 bytes) and the zip (8 bytes) each take a prefix of it. Correctness
	// of the bytes themselves is pinned by the other tests above; this one
	// only cares whether the volume moved.
	serveStreamBody(t, h, sh.ID, users.AdminName, "abcdefgh")

	before := snapshotDir(t, dir)

	if rec := doStreamGet(t, mux, "/download/"+sh.ID+"/"+sh.Files[0].Slug, nil); rec.Code != http.StatusOK {
		t.Fatalf("/download = %d, want 200: %s", rec.Code, rec.Body)
	}
	if rec := doStreamGet(t, mux, "/zip/"+sh.ID, nil); rec.Code != http.StatusOK {
		t.Fatalf("/zip = %d, want 200: %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, mux, "GET", "/share/"+sh.ID, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("/share = %d, want 200: %s", rec.Code, rec.Body)
	}

	after := snapshotDir(t, dir)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("the anonymous relay path touched the volume:\nbefore: %+v\nafter:  %+v", before, after)
	}

	// Authenticated again, outside the window.
	if rec := doReq(t, mux, "DELETE", "/api/stream/"+sh.ID, testToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("DELETE = %d, want 200: %s", rec.Code, rec.Body)
	}
}

// TestSiteRouteRefusesAStreamShare pins the design spec's exclusion ("no /site
// site route and no Entry page selection") for a stream share: a stream share's
// public scope is password and name only, so /site must 404 outright rather
// than relay index.html the way it would for a stored share holding one.
// /view and /download, the ordinary slug routes, must still serve the identical bytes.
func TestSiteRouteRefusesAStreamShare(t *testing.T) {
	h := newTestStreamHandler(t)
	mux := h.routes()
	body := `{"name":"demo","files":[` +
		`{"path":"index.html","size":5,"mime":"text/html","mtime":"2026-08-06T10:00:00Z"}]}`
	sh := createStreamShare(t, mux, testToken, body)
	slug := sh.Files[0].Slug

	serveStreamBody(t, h, sh.ID, users.AdminName, "hello")

	for _, path := range []string{"/site/" + sh.ID + "/", "/site/" + sh.ID + "/index.html"} {
		rec := doReq(t, mux, "GET", path, "", "")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404 (a stream share must never reach the site route): %s", path, rec.Code, rec.Body)
		}
	}

	rec := doStreamGet(t, mux, "/view/"+sh.ID+"/"+slug, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/view status = %d, want 200: %s", rec.Code, rec.Body)
	}
	if rec.Body.String() != "hello" {
		t.Fatalf("/view body = %q, want %q", rec.Body.String(), "hello")
	}

	rec = doStreamGet(t, mux, "/download/"+sh.ID+"/"+slug, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/download status = %d, want 200: %s", rec.Code, rec.Body)
	}
	if rec.Body.String() != "hello" {
		t.Fatalf("/download body = %q, want %q", rec.Body.String(), "hello")
	}
}
