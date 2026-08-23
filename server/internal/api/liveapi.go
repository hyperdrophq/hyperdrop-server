// Package api: the owner-facing routes for live shares (server/internal/live),
// created, watched with a job long-poll, and relayed byte-for-byte through
// the owner's own connected client. Nothing here touches the disk: the
// registry is in-memory and the bytes never land on this server at all.
package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"golang.org/x/crypto/bcrypt"

	"hyperdrop/server/internal/live"
	"hyperdrop/server/internal/store"
)

// livePark is how long a job poll holds before answering "nothing yet".
// Shorter than the watch route's 50 s: a live share is latency-sensitive in a
// way the mount is not, and 180 requests/hour per share is nothing.
const livePark = 20 * time.Second

// liveFailBodyLimit bounds the /error body: a JSON object holding one short
// code string ("network-lost", "file-vanished", ...), never anything bigger.
// Every other JSON handler in this package caps its body one way or another;
// this one is capped last because it was missed the first time around.
const liveFailBodyLimit = 4 << 10

// newLiveID wraps a raw id minter so it never hands out an id the on-disk
// store already holds (see newHandler in api.go for why that collision would
// make the live share permanently unreachable). Factored out as a function
// of mint/exists, rather than inlined as a closure over *store.Store, purely
// so the loop itself is unit-testable without forcing a real store.NewID
// collision, which crypto/rand gives no hook to do.
func newLiveID(mint func() string, exists func(string) bool) func() string {
	return func() string {
		for {
			id := mint()
			if !exists(id) {
				return id
			}
		}
	}
}

// liveGraceFor parses the HYPERDROP_LIVE_GRACE override (the e2e suite sets
// it so death-after-grace checks do not cost five real minutes). A bad or
// empty value falls back to the default rather than to no grace, following
// HYPERDROP_MAX_SHARES.
func liveGraceFor(v string) time.Duration {
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 5 * time.Minute
	}
	return d
}

func liveGraceFromEnv() time.Duration {
	return liveGraceFor(os.Getenv("HYPERDROP_LIVE_GRACE"))
}

// liveShareOf converts a live record into the store.Share every public route
// consumes. CommittedAt carries the manifest mtime: it is what the strong
// ETag is built from (liveserve.go), and "when the bytes landed" is
// honestly the source file's own mtime for a share that stores nothing.
func liveShareOf(rec live.Record) store.Share {
	sh := store.Share{
		ID: rec.ID, Name: rec.Name, Owner: rec.Owner, Folder: rec.Folder,
		CreatedAt: rec.CreatedAt, PasswordHash: rec.PasswordHash,
		PasswordGen: 1, Live: true,
	}
	for _, f := range rec.Files {
		mt := f.MTime
		sh.Files = append(sh.Files, store.FileEntry{
			Path: f.Path, Size: f.Size, Slug: f.Slug, Mime: f.Mime,
			CommittedAt: &mt,
		})
	}
	return sh
}

// createLiveShare mints a relay-only share: nothing is written to disk, and
// the registry mints the ID and every file's public slug the same way a
// stored share's manifest does.
func (h *handler) createLiveShare(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		Folder   bool   `json:"folder"`
		Password string `json:"password"`
		ZipSize  int64  `json:"zipSize"`
		Files    []struct {
			Path  string    `json:"path"`
			Size  int64     `json:"size"`
			Mime  string    `json:"mime"`
			MTime time.Time `json:"mtime"`
		} `json:"files"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, createBodyLimit))
	if err != nil {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "body-too-large", "live share request too large")
		return
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	if len(req.Files) == 0 {
		writeError(w, http.StatusBadRequest, "a live share needs at least one file")
		return
	}
	if len(req.Files) > maxManifestFiles {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "manifest-too-big", "too many files for one live share")
		return
	}
	if req.Name != "" {
		clean, err := cleanShareName(req.Name)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		req.Name = clean
	}
	// Mirrors store.CreateShare's own manifest checks (store.go) exactly: a
	// negative size or a duplicate path is nonsense a client should never
	// send, and for a live share it would otherwise feed straight into Task
	// 4's Range and ETag math with nothing upstream having caught it.
	seen := make(map[string]bool, len(req.Files))
	for _, f := range req.Files {
		if !store.ValidRelPath(f.Path) {
			writeError(w, http.StatusBadRequest, "bad file path "+f.Path)
			return
		}
		if f.Size < 0 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("negative size for %q", f.Path))
			return
		}
		if seen[f.Path] {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("duplicate manifest path %q", f.Path))
			return
		}
		seen[f.Path] = true
	}
	u := reqUser(r)
	rec := live.Record{Name: req.Name, Owner: u.Username, Folder: req.Folder, ZipSize: req.ZipSize}
	if req.Password != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "hashing password")
			return
		}
		rec.PasswordHash = string(hash)
	}
	for _, f := range req.Files {
		rec.Files = append(rec.Files, live.File{Path: f.Path, Size: f.Size, Mime: f.Mime, MTime: f.MTime})
	}
	rec, err = h.liveReg.Create(rec)
	if err == live.ErrTooMany {
		writeErrorCode(w, http.StatusTooManyRequests, "too-many-live-shares",
			"this account already has 3 live shares open, stop one first")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, toShareOut(liveShareOf(rec), u.IsAdmin()))
}

// livePark is overridable in tests, like watchTimeout.
func (h *handler) livePark() time.Duration {
	if h.livePollPark > 0 {
		return h.livePollPark
	}
	return livePark
}

// livePollJobs is the sharer's long-poll for work: it parks until a visitor's
// request has minted a job (Task 4) or the park elapses, then hands back
// every unclaimed offer at once.
func (h *handler) livePollJobs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !store.ValidID(id) {
		http.NotFound(w, r)
		return
	}
	offers, err := h.liveReg.Poll(r.Context(), id, reqUser(r).Username, h.livePark())
	if err == live.ErrNoShare {
		http.NotFound(w, r)
		return
	}
	if err != nil { // context ended; the client is gone, any answer is unread
		return
	}
	if offers == nil {
		offers = []live.Offer{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": offers})
}

// liveSendJob streams the sharer's PUT/POST body straight into the waiting
// visitor's pipe: relay, not storage, nothing here ever touches disk.
func (h *handler) liveSendJob(w http.ResponseWriter, r *http.Request) {
	c, ok := h.liveReg.Claim(reqUser(r).Username, r.PathValue("job"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if _, err := io.Copy(c, r.Body); err != nil {
		// The sharer's upload broke; the visitor sees the truncation.
		c.CloseWithError(err)
		writeError(w, http.StatusBadRequest, "transfer interrupted")
		return
	}
	c.Close()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// liveFailJob lets the sharer report a job it cannot fulfil (the local file
// vanished, went unreadable, and so on) so the parked visitor gets a real
// error instead of hanging until the claim timeout.
func (h *handler) liveFailJob(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if !decodeJSONBody(w, r, liveFailBodyLimit, &req) {
		return // decodeJSONBody already answered (bad JSON or over the limit)
	}
	if req.Code == "" {
		writeError(w, http.StatusBadRequest, "a failure needs a code")
		return
	}
	if !h.liveReg.Fail(reqUser(r).Username, r.PathValue("job"), req.Code) {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// deleteLiveShare ends the share and fails every job still waiting on it,
// the registry-side equivalent of store.Delete.
func (h *handler) deleteLiveShare(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !store.ValidID(id) || !h.liveReg.Delete(id, reqUser(r).Username) {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// addLiveFiles hands more files to a relay that is already running. PATCH
// rather than a nested POST because `POST /api/live/jobs/{job}` already owns a
// path of the same shape, and the two would be ambiguous for "/api/live/jobs". The share
// keeps its id, so every link already sent stays valid, and each new file gets
// a slug of its own; a path the relay already serves is replaced in place and
// keeps its slug, exactly as `add` does for a stored share.
//
// The manifest checks are the ones createLiveShare applies, for the same
// reason: a bad relpath or a negative size would otherwise reach the Range and
// ETag math with nothing upstream having caught it.
func (h *handler) addLiveFiles(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AddFiles []struct {
			Path  string    `json:"path"`
			Size  int64     `json:"size"`
			Mime  string    `json:"mime"`
			MTime time.Time `json:"mtime"`
		} `json:"addFiles"`
		ZipSize int64 `json:"zipSize"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, createBodyLimit))
	if err != nil {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "body-too-large", "live share request too large")
		return
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.AddFiles) == 0 {
		writeError(w, http.StatusBadRequest, "no files to add")
		return
	}
	if len(req.AddFiles) > maxManifestFiles {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "manifest-too-big", "too many files for one live share")
		return
	}
	seen := make(map[string]bool, len(req.AddFiles))
	for _, f := range req.AddFiles {
		if !store.ValidRelPath(f.Path) {
			writeError(w, http.StatusBadRequest, "bad file path "+f.Path)
			return
		}
		if f.Size < 0 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("negative size for %q", f.Path))
			return
		}
		if seen[f.Path] {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("duplicate manifest path %q", f.Path))
			return
		}
		seen[f.Path] = true
	}
	u := reqUser(r)
	files := make([]live.File, 0, len(req.AddFiles))
	for _, f := range req.AddFiles {
		files = append(files, live.File{Path: f.Path, Size: f.Size, Mime: f.Mime, MTime: f.MTime})
	}
	rec, err := h.liveReg.AddFiles(r.PathValue("id"), u.Username, files, req.ZipSize)
	if err != nil {
		// One answer for a wrong id and someone else's share, so neither is
		// probeable, matching DELETE /api/live/{id}.
		writeError(w, http.StatusNotFound, "no such live share")
		return
	}
	writeJSON(w, http.StatusOK, toShareOut(liveShareOf(rec), u.IsAdmin()))
}
