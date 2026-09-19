// Package api: the owner-facing routes for live drops (server/internal/livedrop),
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

	"hyperdrop/server/internal/livedrop"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/store"
)

// liveDropPark is how long a job poll holds before answering "nothing yet".
// Shorter than the watch route's 50 s: a live drop is latency-sensitive in a
// way the mount is not, and 180 requests/hour per drop is nothing.
const liveDropPark = 20 * time.Second

// liveDropFailBodyLimit bounds the /error body: a JSON object holding one short
// code string ("network-lost", "file-vanished", ...), never anything bigger.
// Every other JSON handler in this package caps its body one way or another;
// this one is capped last because it was missed the first time around.
const liveDropFailBodyLimit = 4 << 10

// newLiveDropID wraps a raw id minter so it never hands out an id the on-disk
// store already holds (see newHandler in api.go for why that collision would
// make the live drop permanently unreachable). Factored out as a function
// of mint/exists, rather than inlined as a closure over *store.Store, purely
// so the loop itself is unit-testable without forcing a real store.NewID
// collision, which crypto/rand gives no hook to do.
func newLiveDropID(mint func() string, exists func(string) bool) func() string {
	return func() string {
		for {
			id := mint()
			if !exists(id) {
				return id
			}
		}
	}
}

// liveDropGraceFor parses the HYPERDROP_LIVE_DROP_GRACE override (the e2e suite sets
// it so death-after-grace checks do not cost five real minutes). A bad or
// empty value falls back to the default rather than to no grace, following
// HYPERDROP_MAX_DROPS.
func liveDropGraceFor(v string) time.Duration {
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 5 * time.Minute
	}
	return d
}

func liveDropGraceFromEnv() time.Duration {
	return liveDropGraceFor(os.Getenv("HYPERDROP_LIVE_DROP_GRACE"))
}

// liveDropOf converts a live record into the store.Drop every public route
// consumes. CommittedAt carries the manifest mtime: it is what the strong
// ETag is built from (livedropserve.go), and "when the bytes landed" is
// honestly the source file's own mtime for a drop that stores nothing.
func liveDropOf(rec livedrop.Record) store.Drop {
	sh := store.Drop{
		ID: rec.ID, Name: rec.Name, Owner: rec.Owner, Folder: rec.Folder,
		CreatedAt: rec.CreatedAt, PasswordHash: rec.PasswordHash,
		PasswordGen: 1, LiveDrop: true, Listing: rec.Listing, Media: rec.Media,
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

// liveDropView converts a live record into the view every public route
// consumes. CommittedAt carries the manifest mtime: the strong ETag is built
// from it, and "when the bytes landed" is the source file's own mtime for a
// drop that stores nothing.
func liveDropView(rec livedrop.Record) dropView {
	v := dropView{Drop: metadb.Drop{
		ID: rec.ID, Name: rec.Name, Owner: rec.Owner, Folder: rec.Folder,
		CreatedAt: rec.CreatedAt, PasswordHash: rec.PasswordHash,
		PasswordGen: 1, Listing: rec.Listing, Media: rec.Media,
		Entry: rec.Entry, ExpiresAt: rec.ExpiresAt,
	}, LiveDrop: true}
	for _, f := range rec.Files {
		mt := f.MTime
		v.Files = append(v.Files, fileView{File: metadb.File{
			Path: f.Path, Size: f.Size, Slug: f.Slug, Mime: f.Mime, CommittedAt: &mt}})
		v.TotalBytes += f.Size
	}
	v.FileCount = len(v.Files)
	return v
}

// createLiveDrop mints a relay-only drop: nothing is written to disk, and
// the registry mints the ID and every file's public slug the same way a
// stored drop's manifest does.
func (h *handler) createLiveDrop(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Resume   string `json:"resume"`
		Name     string `json:"name"`
		Folder   bool   `json:"folder"`
		Password string `json:"password"`
		ZipSize  int64  `json:"zipSize"`
		Listing  bool   `json:"listing"`
		// Entry: the relpath /drop/{id} opens as a website, one of the
		// manifest's files. The manifest is complete at creation, so an
		// entry naming no file is refused here rather than resolved later.
		Entry string              `json:"entry"`
		Files []liveDropFileInput `json:"files"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, liveDropBodyLimit))
	if err != nil {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "body-too-large",
			fmt.Sprintf("live drop request over %d bytes; a live drop describes at most %d files",
				liveDropBodyLimit, liveDropManifestMaxFiles))
		return
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	if len(req.Files) == 0 {
		writeError(w, http.StatusBadRequest, "a live drop needs at least one file")
		return
	}
	if len(req.Files) > liveDropManifestMaxFiles {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "manifest-too-big",
			fmt.Sprintf("%d files; a live drop describes at most %d", len(req.Files), liveDropManifestMaxFiles))
		return
	}
	if req.Name != "" {
		clean, err := cleanDropName(req.Name)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		req.Name = clean
	}
	// Mirrors store.CreateDrop's own manifest checks (store.go) exactly: a
	// negative size or a duplicate path is nonsense a client should never
	// send, and for a live drop it would otherwise feed straight into Task
	// 4's Range and ETag math with nothing upstream having caught it.
	seen, err := validateLiveDropFiles(req.Files)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Entry != "" && (!store.ValidRelPath(req.Entry) || !seen[req.Entry]) {
		writeError(w, http.StatusBadRequest, "entry must name a file of the drop")
		return
	}
	if refuseOpens(w, linkOpens{Listing: req.Listing, Entry: req.Entry != ""}) {
		return
	}
	u := reqUser(r)
	rec := livedrop.Record{Name: req.Name, Owner: u.Username, Folder: req.Folder, ZipSize: req.ZipSize,
		Listing: req.Listing, Entry: req.Entry}
	for _, f := range req.Files {
		rec.Files = append(rec.Files, livedrop.File{Path: f.Path, Size: f.Size, Mime: f.Mime, MTime: f.MTime})
	}
	if req.Resume != "" {
		if !store.ValidID(req.Resume) {
			writeError(w, http.StatusBadRequest, "invalid live drop id")
			return
		}
		resumed, err := h.liveDropReg.Resume(req.Resume, rec)
		switch err {
		case nil:
			writeJSON(w, http.StatusOK, legacyDropOut(liveDropOf(resumed), u.IsAdmin()))
		case livedrop.ErrResumeMismatch:
			writeErrorCode(w, http.StatusConflict, "live-drop-resume-mismatch",
				"the local files changed since this live drop stopped")
		default:
			writeErrorCode(w, http.StatusNotFound, "live-drop-ended",
				"this live drop can no longer be resumed")
		}
		return
	}
	hash, ok := hashPassword(w, req.Password)
	if !ok {
		return
	}
	rec.PasswordHash = hash
	rec, err = h.liveDropReg.Create(rec)
	if err == livedrop.ErrTooMany {
		writeErrorCode(w, http.StatusTooManyRequests, "too-many-live-drops",
			"this account already has 3 live drops open, stop one first")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, legacyDropOut(liveDropOf(rec), u.IsAdmin()))
}

// liveDropPark is overridable in tests, like watchTimeout.
func (h *handler) liveDropPark() time.Duration {
	if h.liveDropPollPark > 0 {
		return h.liveDropPollPark
	}
	return liveDropPark
}

// liveDropPollJobs is the sharer's long-poll for work: it parks until a visitor's
// request has minted a job (Task 4) or the park elapses, then hands back
// every unclaimed offer at once.
func (h *handler) liveDropPollJobs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !store.ValidID(id) {
		http.NotFound(w, r)
		return
	}
	offers, err := h.liveDropReg.Poll(r.Context(), id, reqUser(r).Username, h.liveDropPark())
	if err == livedrop.ErrNoDrop {
		http.NotFound(w, r)
		return
	}
	if err != nil { // context ended; the client is gone, any answer is unread
		return
	}
	if offers == nil {
		offers = []livedrop.Offer{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": offers})
}

// liveDropSendJob streams the sharer's PUT/POST body straight into the waiting
// visitor's pipe: relay, not storage, nothing here ever touches disk.
func (h *handler) liveDropSendJob(w http.ResponseWriter, r *http.Request) {
	c, ok := h.liveDropReg.Claim(reqUser(r).Username, r.PathValue("job"))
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

// liveDropFailJob lets the sharer report a job it cannot fulfil (the local file
// vanished, went unreadable, and so on) so the parked visitor gets a real
// error instead of hanging until the claim timeout.
func (h *handler) liveDropFailJob(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if !decodeJSONBody(w, r, liveDropFailBodyLimit, &req) {
		return // decodeJSONBody already answered (bad JSON or over the limit)
	}
	if req.Code == "" {
		writeError(w, http.StatusBadRequest, "a failure needs a code")
		return
	}
	if !h.liveDropReg.Fail(reqUser(r).Username, r.PathValue("job"), req.Code) {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// deleteLiveDrop ends the drop and fails every job still waiting on it,
// the registry-side equivalent of store.Delete.
func (h *handler) deleteLiveDrop(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !store.ValidID(id) || !h.liveDropReg.Delete(id, reqUser(r).Username) {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// liveDropFileInput is the client-supplied manifest, without server-minted slugs.
type liveDropFileInput struct {
	Path  string    `json:"path"`
	Size  int64     `json:"size"`
	Mime  string    `json:"mime"`
	MTime time.Time `json:"mtime"`
}

func validateLiveDropFiles(files []liveDropFileInput) (map[string]bool, error) {
	seen := make(map[string]bool, len(files))
	for _, f := range files {
		if !store.ValidRelPath(f.Path) {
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

// patchLiveDrop updates a relay that is already running: more files, and/or
// whether /drop/{id} opens the file listing. PATCH rather than a nested POST
// because `POST /api/live-drop/jobs/{job}` already owns a path of the same shape,
// and the two would be ambiguous for "/api/live-drop/jobs". The drop keeps its id,
// so every link already sent stays valid, and each new file gets a slug of its
// own; a path the relay already serves is replaced in place and keeps its
// slug, exactly as `add` does for a stored drop.
//
// The manifest checks are the ones createLiveDrop applies, for the same
// reason: a bad relpath or a negative size would otherwise reach the Range and
// ETag math with nothing upstream having caught it.
func (h *handler) patchLiveDrop(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AddFiles     []liveDropFileInput `json:"addFiles"`
		ReplaceFiles []liveDropFileInput `json:"replaceFiles"`
		ZipSize      int64               `json:"zipSize"`
		Listing      *bool               `json:"listing"`
		Media        *bool               `json:"media"`
		// Entry: absent = unchanged, "" = no website, a relpath = the page
		// the link opens, which must be a file the relay serves once the
		// files of this same request are in.
		Entry            *string `json:"entry"`
		Name             *string `json:"name"`
		Password         *string `json:"password"`
		ExpiresInSeconds *int64  `json:"expiresInSeconds"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, liveDropBodyLimit))
	if err != nil {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "body-too-large",
			fmt.Sprintf("live drop request over %d bytes; a live drop describes at most %d files",
				liveDropBodyLimit, liveDropManifestMaxFiles))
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
	if len(fileSrc) > liveDropManifestMaxFiles {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "manifest-too-big",
			fmt.Sprintf("%d files; a live drop takes at most %d at once", len(fileSrc), liveDropManifestMaxFiles))
		return
	}
	seen, err := validateLiveDropFiles(fileSrc)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Name != nil {
		clean, err := cleanDropName(*req.Name)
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
	// The drop as it stands. Read BEFORE anything is changed, because the
	// opens rule is asked of the RESULTING state and because a refusal has to
	// come before the files are added, not after.
	current, ok := h.liveDropReg.Get(id)
	if !ok || current.Owner != u.Username {
		writeError(w, http.StatusNotFound, "no such live drop")
		return
	}
	// The opens rule is asked of the RESULTING state, the way a stored
	// drop's edit asks it.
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
			writeError(w, http.StatusBadRequest, "entry must name a file of the drop")
			return
		}
		if _, ok := fileByPath(liveDropView(current), *req.Entry); !ok && !seen[*req.Entry] {
			writeError(w, http.StatusBadRequest, "entry must name a file of the drop")
			return
		}
	}
	rec := current
	files := make([]livedrop.File, 0, len(fileSrc))
	for _, f := range fileSrc {
		files = append(files, livedrop.File{Path: f.Path, Size: f.Size, Mime: f.Mime, MTime: f.MTime})
	}
	switch {
	case len(req.ReplaceFiles) > 0:
		rec, err = h.liveDropReg.ReplaceFiles(id, u.Username, files, req.ZipSize)
	case len(req.AddFiles) > 0:
		rec, err = h.liveDropReg.AddFiles(id, u.Username, files, req.ZipSize)
	}
	if err != nil {
		writeError(w, http.StatusNotFound, "no such live drop")
		return
	}
	if req.Media != nil && *req.Media {
		if code, msg := legacyGalleryRefusal(liveDropOf(rec)); code != "" {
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
	meta := livedrop.Meta{Listing: req.Listing, Media: req.Media, Entry: req.Entry, Name: req.Name, PasswordHash: hash}
	if req.ExpiresInSeconds != nil {
		meta.SetExpiry = true
		if *req.ExpiresInSeconds > 0 {
			now := time.Now()
			exp := now.Add(time.Duration(*req.ExpiresInSeconds) * time.Second)
			meta.ExpiresAt = clampExpiry(u.MaxDropTTLSeconds, &exp, now)
		}
	}
	if req.Listing != nil || req.Media != nil || req.Entry != nil || req.Name != nil || req.Password != nil || req.ExpiresInSeconds != nil {
		rec, err = h.liveDropReg.PatchMeta(id, u.Username, meta)
		if err != nil {
			writeError(w, http.StatusNotFound, "no such live drop")
			return
		}
	}
	writeJSON(w, http.StatusOK, legacyDropOut(liveDropOf(rec), u.IsAdmin()))
}
