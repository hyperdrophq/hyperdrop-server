// Package api: the owner-facing routes for live shares (server/internal/liveshare),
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

	"hyperdrop/server/internal/liveshare"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

// liveSharePark is how long a job poll holds before answering "nothing yet".
// Shorter than the watch route's 50 s: a live share is latency-sensitive in a
// way the mount is not, and 180 requests/hour per share is nothing.
const liveSharePark = 20 * time.Second

// liveShareFailBodyLimit bounds the /error body: a JSON object holding one short
// code string ("network-lost", "file-vanished", ...), never anything bigger.
// Every other JSON handler in this package caps its body one way or another;
// this one is capped last because it was missed the first time around.
const liveShareFailBodyLimit = 4 << 10

// newLiveShareID wraps a raw id minter so it never hands out an id the
// database already holds (see newHandler in api.go for why that collision
// would make the live share permanently unreachable). Factored out as a
// function of mint/exists, rather than inlined as a closure over *metadb.DB,
// purely so the loop itself is unit-testable without forcing a real
// shareid.NewID collision, which crypto/rand gives no hook to do.
func newLiveShareID(mint func() string, exists func(string) bool) func() string {
	return func() string {
		for {
			id := mint()
			if !exists(id) {
				return id
			}
		}
	}
}

// liveShareGraceFor parses the HYPERDROP_LIVE_SHARE_GRACE override (the e2e suite sets
// it so death-after-grace checks do not cost five real minutes). A bad or
// empty value falls back to the default rather than to no grace, following
// HYPERDROP_MAX_SHARES.
func liveShareGraceFor(v string) time.Duration {
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 5 * time.Minute
	}
	return d
}

func liveShareGraceFromEnv() time.Duration {
	return liveShareGraceFor(os.Getenv("HYPERDROP_LIVE_SHARE_GRACE"))
}

// liveShareView converts a live record into the view every public route
// consumes. CommittedAt carries the manifest mtime: the strong ETag is built
// from it, and "when the bytes landed" is the source file's own mtime for a
// share that stores nothing.
func liveShareView(rec liveshare.Record) shareView {
	v := shareView{Share: metadb.Share{
		ID: rec.ID, Name: rec.Name, Owner: rec.Owner, Folder: rec.Folder,
		CreatedAt: rec.CreatedAt, PasswordHash: rec.PasswordHash,
		PasswordGen: 1, Listing: rec.Listing, Media: rec.Media,
		Entry: rec.Entry, ExpiresAt: rec.ExpiresAt, Visitors: rec.Visitors,
	}, LiveShare: true}
	for _, f := range rec.Files {
		mt := f.MTime
		v.Files = append(v.Files, fileView{File: metadb.File{
			Path: f.Path, Size: f.Size, Slug: f.Slug, Mime: f.Mime, CommittedAt: &mt}})
		v.TotalBytes += f.Size
	}
	v.FileCount = len(v.Files)
	return v
}

// createLiveShare mints a relay-only share: nothing is written to disk, and
// the registry mints the ID and every file's public slug the same way a
// stored share's manifest does.
func (h *handler) createLiveShare(w http.ResponseWriter, r *http.Request) {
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
		Entry string               `json:"entry"`
		Files []liveShareFileInput `json:"files"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, liveShareBodyLimit))
	if err != nil {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "body-too-large",
			fmt.Sprintf("live share request over %d bytes; a live share describes at most %d files",
				liveShareBodyLimit, liveShareManifestMaxFiles))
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
	if len(req.Files) > liveShareManifestMaxFiles {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "manifest-too-big",
			fmt.Sprintf("%d files; a live share describes at most %d", len(req.Files), liveShareManifestMaxFiles))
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
	// Mirrors metadb.CreateShare's own manifest checks exactly: a negative
	// size or a duplicate path is nonsense a client should never send, and
	// for a live share it would otherwise feed straight into the Range and
	// ETag math with nothing upstream having caught it.
	seen, err := validateLiveShareFiles(req.Files)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Entry != "" && (!shareid.ValidRelPath(req.Entry) || !seen[req.Entry]) {
		writeError(w, http.StatusBadRequest, "entry must name a file of the share")
		return
	}
	if refuseOpens(w, linkOpens{Listing: req.Listing, Entry: req.Entry != ""}) {
		return
	}
	u := reqUser(r)
	rec := liveshare.Record{Name: req.Name, Owner: u.Username, Folder: req.Folder, ZipSize: req.ZipSize,
		Listing: req.Listing, Entry: req.Entry}
	for _, f := range req.Files {
		rec.Files = append(rec.Files, liveshare.File{Path: f.Path, Size: f.Size, Mime: f.Mime, MTime: f.MTime})
	}
	if req.Resume != "" {
		if !shareid.ValidID(req.Resume) {
			writeError(w, http.StatusBadRequest, "invalid live share id")
			return
		}
		resumed, err := h.liveShareReg.Resume(req.Resume, rec)
		switch err {
		case nil:
			writeJSON(w, http.StatusOK, toShareOut(liveShareView(resumed)))
		case liveshare.ErrResumeMismatch:
			writeErrorCode(w, http.StatusConflict, "live-share-resume-mismatch",
				"the local files changed since this live share stopped")
		default:
			writeErrorCode(w, http.StatusNotFound, "live-share-ended",
				"this live share can no longer be resumed")
		}
		return
	}
	hash, ok := hashPassword(w, req.Password)
	if !ok {
		return
	}
	rec.PasswordHash = hash
	rec, err = h.liveShareReg.Create(rec)
	if err == liveshare.ErrTooMany {
		writeErrorCode(w, http.StatusTooManyRequests, "too-many-live-shares",
			"this account already has 3 live shares open, stop one first")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, toShareOut(liveShareView(rec)))
}

// liveSharePark is overridable in tests, like watchTimeout.
func (h *handler) liveSharePark() time.Duration {
	if h.liveSharePollPark > 0 {
		return h.liveSharePollPark
	}
	return liveSharePark
}

// liveSharePollJobs is the sharer's long-poll for work: it parks until a visitor's
// request has minted a job or the park elapses, then hands back every
// unclaimed offer at once.
func (h *handler) liveSharePollJobs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !shareid.ValidID(id) {
		http.NotFound(w, r)
		return
	}
	offers, err := h.liveShareReg.Poll(r.Context(), id, reqUser(r).Username, h.liveSharePark())
	if err == liveshare.ErrNoShare {
		http.NotFound(w, r)
		return
	}
	if err != nil { // context ended; the client is gone, any answer is unread
		return
	}
	if offers == nil {
		offers = []liveshare.Offer{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": offers, "visitors": h.liveShareReg.Visitors(id)})
}

// liveShareSendJob streams the sharer's PUT/POST body straight into the waiting
// visitor's pipe: relay, not storage, nothing here ever touches disk.
func (h *handler) liveShareSendJob(w http.ResponseWriter, r *http.Request) {
	c, ok := h.liveShareReg.Claim(reqUser(r).Username, r.PathValue("job"))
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

// liveShareFailJob lets the sharer report a job it cannot fulfil (the local file
// vanished, went unreadable, and so on) so the parked visitor gets a real
// error instead of hanging until the claim timeout.
func (h *handler) liveShareFailJob(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if !decodeJSONBody(w, r, liveShareFailBodyLimit, &req) {
		return // decodeJSONBody already answered (bad JSON or over the limit)
	}
	if req.Code == "" {
		writeError(w, http.StatusBadRequest, "a failure needs a code")
		return
	}
	if !h.liveShareReg.Fail(reqUser(r).Username, r.PathValue("job"), req.Code) {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// deleteLiveShare ends the share and fails every job still waiting on it,
// the registry-side equivalent of metadb.DeleteShare.
func (h *handler) deleteLiveShare(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !shareid.ValidID(id) || !h.liveShareReg.Delete(id, reqUser(r).Username) {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// liveShareFileInput is the client-supplied manifest, without server-minted slugs.
type liveShareFileInput struct {
	Path  string    `json:"path"`
	Size  int64     `json:"size"`
	Mime  string    `json:"mime"`
	MTime time.Time `json:"mtime"`
}

func validateLiveShareFiles(files []liveShareFileInput) (map[string]bool, error) {
	seen := make(map[string]bool, len(files))
	for _, f := range files {
		if !shareid.ValidRelPath(f.Path) {
			return nil, fmt.Errorf("bad file path %s", f.Path)
		}
		if f.Size < 0 {
			return nil, fmt.Errorf("negative size for %q", f.Path)
		}
		if seen[f.Path] {
			return nil, fmt.Errorf("duplicate manifest path %q", f.Path)
		}
		seen[f.Path] = true
	}
	return seen, nil
}

// patchLiveShare updates a relay that is already running: more files, and/or
// whether /share/{id} opens the file listing. PATCH rather than a nested POST
// because `POST /api/live-share/jobs/{job}` already owns a path of the same shape,
// and the two would be ambiguous for "/api/live-share/jobs". The share keeps its id,
// so every link already sent stays valid, and each new file gets a slug of its
// own; a path the relay already serves is replaced in place and keeps its
// slug, exactly as `add` does for a stored share.
//
// The manifest checks are the ones createLiveShare applies, for the same
// reason: a bad relpath or a negative size would otherwise reach the Range and
// ETag math with nothing upstream having caught it.
func (h *handler) patchLiveShare(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AddFiles     []liveShareFileInput `json:"addFiles"`
		ReplaceFiles []liveShareFileInput `json:"replaceFiles"`
		ZipSize      int64                `json:"zipSize"`
		Listing      *bool                `json:"listing"`
		Media        *bool                `json:"media"`
		// Entry: absent = unchanged, "" = no website, a relpath = the page
		// the link opens, which must be a file the relay serves once the
		// files of this same request are in.
		Entry            *string `json:"entry"`
		Name             *string `json:"name"`
		Password         *string `json:"password"`
		ExpiresInSeconds *int64  `json:"expiresInSeconds"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, liveShareBodyLimit))
	if err != nil {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "body-too-large",
			fmt.Sprintf("live share request over %d bytes; a live share describes at most %d files",
				liveShareBodyLimit, liveShareManifestMaxFiles))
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
	if len(fileSrc) > liveShareManifestMaxFiles {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "manifest-too-big",
			fmt.Sprintf("%d files; a live share takes at most %d at once", len(fileSrc), liveShareManifestMaxFiles))
		return
	}
	seen, err := validateLiveShareFiles(fileSrc)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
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
	current, ok := h.liveShareReg.Get(id)
	if !ok || current.Owner != u.Username {
		writeError(w, http.StatusNotFound, "no such live share")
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
		if !shareid.ValidRelPath(*req.Entry) {
			writeError(w, http.StatusBadRequest, "entry must name a file of the share")
			return
		}
		if _, ok := fileByPath(liveShareView(current), *req.Entry); !ok && !seen[*req.Entry] {
			writeError(w, http.StatusBadRequest, "entry must name a file of the share")
			return
		}
	}
	rec := current
	files := make([]liveshare.File, 0, len(fileSrc))
	for _, f := range fileSrc {
		files = append(files, liveshare.File{Path: f.Path, Size: f.Size, Mime: f.Mime, MTime: f.MTime})
	}
	switch {
	case len(req.ReplaceFiles) > 0:
		rec, err = h.liveShareReg.ReplaceFiles(id, u.Username, files, req.ZipSize)
	case len(req.AddFiles) > 0:
		rec, err = h.liveShareReg.AddFiles(id, u.Username, files, req.ZipSize)
	}
	if err != nil {
		writeError(w, http.StatusNotFound, "no such live share")
		return
	}
	if req.Media != nil && *req.Media {
		if code, msg := galleryRefusal(liveShareView(rec)); code != "" {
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
	meta := liveshare.Meta{Listing: req.Listing, Media: req.Media, Entry: req.Entry, Name: req.Name, PasswordHash: hash}
	if req.ExpiresInSeconds != nil {
		meta.SetExpiry = true
		if *req.ExpiresInSeconds > 0 {
			exp := time.Now().Add(time.Duration(*req.ExpiresInSeconds) * time.Second)
			meta.ExpiresAt = &exp
		}
	}
	if req.Listing != nil || req.Media != nil || req.Entry != nil || req.Name != nil || req.Password != nil || req.ExpiresInSeconds != nil {
		rec, err = h.liveShareReg.PatchMeta(id, u.Username, meta)
		if err != nil {
			writeError(w, http.StatusNotFound, "no such live share")
			return
		}
	}
	writeJSON(w, http.StatusOK, toShareOut(liveShareView(rec)))
}
