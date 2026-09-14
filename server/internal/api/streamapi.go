// Package api: the owner-facing routes for stream shares (server/internal/stream),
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

	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/stream"
)

// streamPark is how long a job poll holds before answering "nothing yet".
// Shorter than the watch route's 50 s: a stream share is latency-sensitive in a
// way the mount is not, and 180 requests/hour per share is nothing.
const streamPark = 20 * time.Second

// streamFailBodyLimit bounds the /error body: a JSON object holding one short
// code string ("network-lost", "file-vanished", ...), never anything bigger.
// Every other JSON handler in this package caps its body one way or another;
// this one is capped last because it was missed the first time around.
const streamFailBodyLimit = 4 << 10

// newStreamID wraps a raw id minter so it never hands out an id the on-disk
// store already holds (see newHandler in api.go for why that collision would
// make the stream share permanently unreachable). Factored out as a function
// of mint/exists, rather than inlined as a closure over *store.Store, purely
// so the loop itself is unit-testable without forcing a real store.NewID
// collision, which crypto/rand gives no hook to do.
func newStreamID(mint func() string, exists func(string) bool) func() string {
	return func() string {
		for {
			id := mint()
			if !exists(id) {
				return id
			}
		}
	}
}

// streamGraceFor parses the HYPERDROP_STREAM_GRACE override (the e2e suite sets
// it so death-after-grace checks do not cost five real minutes). A bad or
// empty value falls back to the default rather than to no grace, following
// HYPERDROP_MAX_SHARES.
func streamGraceFor(v string) time.Duration {
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 5 * time.Minute
	}
	return d
}

func streamGraceFromEnv() time.Duration {
	return streamGraceFor(os.Getenv("HYPERDROP_STREAM_GRACE"))
}

// streamShareOf converts a live record into the store.Share every public route
// consumes. CommittedAt carries the manifest mtime: it is what the strong
// ETag is built from (streamserve.go), and "when the bytes landed" is
// honestly the source file's own mtime for a share that stores nothing.
func streamShareOf(rec stream.Record) store.Share {
	sh := store.Share{
		ID: rec.ID, Name: rec.Name, Owner: rec.Owner, Folder: rec.Folder,
		CreatedAt: rec.CreatedAt, PasswordHash: rec.PasswordHash,
		PasswordGen: 1, Stream: true, Listing: rec.Listing, Media: rec.Media,
		Entry: rec.Entry, ExpiresAt: rec.ExpiresAt,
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

// createStreamShare mints a relay-only share: nothing is written to disk, and
// the registry mints the ID and every file's public slug the same way a
// stored share's manifest does.
func (h *handler) createStreamShare(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Resume   string `json:"resume"`
		Name     string `json:"name"`
		Folder   bool   `json:"folder"`
		Password string `json:"password"`
		ZipSize  int64  `json:"zipSize"`
		Listing  bool   `json:"listing"`
		// Entry: the relpath /share/{id} opens as a website, one of the
		// manifest's files. The manifest is complete at creation, so an
		// entry naming no file is refused here rather than resolved later.
		Entry string `json:"entry"`
		Files []struct {
			Path  string    `json:"path"`
			Size  int64     `json:"size"`
			Mime  string    `json:"mime"`
			MTime time.Time `json:"mtime"`
		} `json:"files"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, streamBodyLimit))
	if err != nil {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "body-too-large",
			fmt.Sprintf("stream share request over %d bytes; a stream share describes at most %d files",
				streamBodyLimit, streamManifestMaxFiles))
		return
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	if len(req.Files) == 0 {
		writeError(w, http.StatusBadRequest, "a stream share needs at least one file")
		return
	}
	if len(req.Files) > streamManifestMaxFiles {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "manifest-too-big",
			fmt.Sprintf("%d files; a stream share describes at most %d", len(req.Files), streamManifestMaxFiles))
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
	// send, and for a stream share it would otherwise feed straight into Task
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
	if req.Entry != "" && (!store.ValidRelPath(req.Entry) || !seen[req.Entry]) {
		writeError(w, http.StatusBadRequest, "entry must name a file of the share")
		return
	}
	if refuseOpens(w, linkOpens{Listing: req.Listing, Entry: req.Entry != ""}) {
		return
	}
	u := reqUser(r)
	rec := stream.Record{Name: req.Name, Owner: u.Username, Folder: req.Folder, ZipSize: req.ZipSize,
		Listing: req.Listing, Entry: req.Entry}
	for _, f := range req.Files {
		rec.Files = append(rec.Files, stream.File{Path: f.Path, Size: f.Size, Mime: f.Mime, MTime: f.MTime})
	}
	if req.Resume != "" {
		if !store.ValidID(req.Resume) {
			writeError(w, http.StatusBadRequest, "invalid stream share id")
			return
		}
		resumed, err := h.streamReg.Resume(req.Resume, rec)
		switch err {
		case nil:
			writeJSON(w, http.StatusOK, toShareOut(streamShareOf(resumed), u.IsAdmin()))
		case stream.ErrResumeMismatch:
			writeErrorCode(w, http.StatusConflict, "stream-resume-mismatch",
				"the local files changed since this stream share stopped")
		default:
			writeErrorCode(w, http.StatusNotFound, "stream-share-ended",
				"this stream share can no longer be resumed")
		}
		return
	}
	hash, ok := hashPassword(w, req.Password)
	if !ok {
		return
	}
	rec.PasswordHash = hash
	rec, err = h.streamReg.Create(rec)
	if err == stream.ErrTooMany {
		writeErrorCode(w, http.StatusTooManyRequests, "too-many-stream-shares",
			"this account already has 3 stream shares open, stop one first")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, toShareOut(streamShareOf(rec), u.IsAdmin()))
}

// streamPark is overridable in tests, like watchTimeout.
func (h *handler) streamPark() time.Duration {
	if h.streamPollPark > 0 {
		return h.streamPollPark
	}
	return streamPark
}

// streamPollJobs is the sharer's long-poll for work: it parks until a visitor's
// request has minted a job (Task 4) or the park elapses, then hands back
// every unclaimed offer at once.
func (h *handler) streamPollJobs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !store.ValidID(id) {
		http.NotFound(w, r)
		return
	}
	offers, err := h.streamReg.Poll(r.Context(), id, reqUser(r).Username, h.streamPark())
	if err == stream.ErrNoShare {
		http.NotFound(w, r)
		return
	}
	if err != nil { // context ended; the client is gone, any answer is unread
		return
	}
	if offers == nil {
		offers = []stream.Offer{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": offers})
}

// streamSendJob streams the sharer's PUT/POST body straight into the waiting
// visitor's pipe: relay, not storage, nothing here ever touches disk.
func (h *handler) streamSendJob(w http.ResponseWriter, r *http.Request) {
	c, ok := h.streamReg.Claim(reqUser(r).Username, r.PathValue("job"))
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

// streamFailJob lets the sharer report a job it cannot fulfil (the local file
// vanished, went unreadable, and so on) so the parked visitor gets a real
// error instead of hanging until the claim timeout.
func (h *handler) streamFailJob(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if !decodeJSONBody(w, r, streamFailBodyLimit, &req) {
		return // decodeJSONBody already answered (bad JSON or over the limit)
	}
	if req.Code == "" {
		writeError(w, http.StatusBadRequest, "a failure needs a code")
		return
	}
	if !h.streamReg.Fail(reqUser(r).Username, r.PathValue("job"), req.Code) {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// deleteStreamShare ends the share and fails every job still waiting on it,
// the registry-side equivalent of store.Delete.
func (h *handler) deleteStreamShare(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !store.ValidID(id) || !h.streamReg.Delete(id, reqUser(r).Username) {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// patchStreamShare updates a relay that is already running: more files, and/or
// whether /share/{id} opens the file listing. PATCH rather than a nested POST
// because `POST /api/stream/jobs/{job}` already owns a path of the same shape,
// and the two would be ambiguous for "/api/stream/jobs". The share keeps its id,
// so every link already sent stays valid, and each new file gets a slug of its
// own; a path the relay already serves is replaced in place and keeps its
// slug, exactly as `add` does for a stored share.
//
// The manifest checks are the ones createStreamShare applies, for the same
// reason: a bad relpath or a negative size would otherwise reach the Range and
// ETag math with nothing upstream having caught it.
func (h *handler) patchStreamShare(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AddFiles []struct {
			Path  string    `json:"path"`
			Size  int64     `json:"size"`
			Mime  string    `json:"mime"`
			MTime time.Time `json:"mtime"`
		} `json:"addFiles"`
		ReplaceFiles []struct {
			Path  string    `json:"path"`
			Size  int64     `json:"size"`
			Mime  string    `json:"mime"`
			MTime time.Time `json:"mtime"`
		} `json:"replaceFiles"`
		ZipSize int64 `json:"zipSize"`
		Listing *bool `json:"listing"`
		Media   *bool `json:"media"`
		// Entry: absent = unchanged, "" = no website, a relpath = the page
		// the link opens, which must be a file the relay serves once the
		// files of this same request are in.
		Entry            *string `json:"entry"`
		Name             *string `json:"name"`
		Password         *string `json:"password"`
		ExpiresInSeconds *int64  `json:"expiresInSeconds"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, streamBodyLimit))
	if err != nil {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "body-too-large",
			fmt.Sprintf("stream share request over %d bytes; a stream share describes at most %d files",
				streamBodyLimit, streamManifestMaxFiles))
		return
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.AddFiles) == 0 && len(req.ReplaceFiles) == 0 && req.Listing == nil &&
		req.Media == nil && req.Entry == nil && req.Name == nil && req.Password == nil &&
		req.ExpiresInSeconds == nil {
		writeError(w, http.StatusBadRequest, "nothing to change")
		return
	}
	if len(req.AddFiles) > 0 && len(req.ReplaceFiles) > 0 {
		writeError(w, http.StatusBadRequest, "add and replace are one question: pass one")
		return
	}
	fileSrc := req.AddFiles
	if len(req.ReplaceFiles) > 0 {
		fileSrc = req.ReplaceFiles
	}
	if len(fileSrc) > streamManifestMaxFiles {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "manifest-too-big",
			fmt.Sprintf("%d files; a stream share takes at most %d at once", len(fileSrc), streamManifestMaxFiles))
		return
	}
	seen := make(map[string]bool, len(fileSrc))
	for _, f := range fileSrc {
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
	if req.Name != nil {
		clean, err := cleanShareName(*req.Name)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		*req.Name = clean
	}
	if req.ExpiresInSeconds != nil && *req.ExpiresInSeconds < 0 {
		writeError(w, http.StatusBadRequest, "negative duration")
		return
	}
	u := reqUser(r)
	id := r.PathValue("id")
	// The share as it stands. Read BEFORE anything is changed, because the
	// opens rule is asked of the RESULTING state and because a refusal has to
	// come before the files are added, not after.
	current, ok := h.streamReg.Get(id)
	if !ok || current.Owner != u.Username {
		writeError(w, http.StatusNotFound, "no such stream share")
		return
	}
	// The opens rule is asked of the RESULTING state, the way a stored
	// share's edit asks it.
	opens := linkOpens{Listing: current.Listing, Gallery: current.Media, Entry: current.Entry != ""}
	if req.Listing != nil {
		opens.Listing = *req.Listing
	}
	if req.Media != nil {
		opens.Gallery = *req.Media
	}
	if req.Entry != nil {
		opens.Entry = *req.Entry != ""
	}
	if refuseOpens(w, opens) {
		return
	}
	if req.Entry != nil && *req.Entry != "" {
		// The page must be a file the relay will serve: one it holds, or
		// one this same request adds.
		if !store.ValidRelPath(*req.Entry) {
			writeError(w, http.StatusBadRequest, "entry must name a file of the share")
			return
		}
		if _, ok := fileByPath(streamShareOf(current), *req.Entry); !ok && !seen[*req.Entry] {
			writeError(w, http.StatusBadRequest, "entry must name a file of the share")
			return
		}
	}
	rec := current
	files := make([]stream.File, 0, len(fileSrc))
	for _, f := range fileSrc {
		files = append(files, stream.File{Path: f.Path, Size: f.Size, Mime: f.Mime, MTime: f.MTime})
	}
	switch {
	case len(req.ReplaceFiles) > 0:
		rec, err = h.streamReg.ReplaceFiles(id, u.Username, files, req.ZipSize)
	case len(req.AddFiles) > 0:
		rec, err = h.streamReg.AddFiles(id, u.Username, files, req.ZipSize)
	}
	if err != nil {
		writeError(w, http.StatusNotFound, "no such stream share")
		return
	}
	if req.Media != nil && *req.Media {
		if code, msg := galleryRefusal(streamShareOf(rec)); code != "" {
			writeErrorCode(w, http.StatusBadRequest, code, msg)
			return
		}
	}
	var hash *string
	if req.Password != nil {
		h, ok := hashPassword(w, *req.Password)
		if !ok {
			return
		}
		hash = &h
	}
	meta := stream.Meta{Listing: req.Listing, Media: req.Media, Entry: req.Entry, Name: req.Name, PasswordHash: hash}
	if req.ExpiresInSeconds != nil {
		meta.SetExpiry = true
		if *req.ExpiresInSeconds > 0 {
			now := time.Now()
			exp := now.Add(time.Duration(*req.ExpiresInSeconds) * time.Second)
			meta.ExpiresAt = clampExpiry(u.MaxShareTTLSeconds, &exp, now)
		}
	}
	if req.Listing != nil || req.Media != nil || req.Entry != nil || req.Name != nil || req.Password != nil || req.ExpiresInSeconds != nil {
		rec, err = h.streamReg.PatchMeta(id, u.Username, meta)
		if err != nil {
			writeError(w, http.StatusNotFound, "no such stream share")
			return
		}
	}
	writeJSON(w, http.StatusOK, toShareOut(streamShareOf(rec), u.IsAdmin()))
}
