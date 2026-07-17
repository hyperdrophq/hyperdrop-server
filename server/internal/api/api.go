// Package api wires the HyperDrop server's HTTP routes: the bearer-token
// /api surface used by client apps and the public share routes. Self-hosted
// VPS only — one token, filesystem store.
package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/bcrypt"

	"hyperdrop/server/internal/mimetype"
	"hyperdrop/server/internal/store"
)

type handler struct {
	st      *store.Store
	token   string
	version string
}

// New returns the HTTP handler. token guards /api/* (except /api/health).
func New(st *store.Store, token, version string) http.Handler {
	h := &handler{st: st, token: token, version: version}
	return h.routes()
}

func (h *handler) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", h.health)
	mux.Handle("POST /api/shares", h.auth(h.createShare))
	mux.Handle("GET /api/shares", h.auth(h.listShares))
	mux.Handle("PUT /api/shares/{id}/files/{path...}", h.auth(h.uploadFile))
	mux.Handle("POST /api/shares/{id}/link", h.auth(h.linkFile))
	mux.Handle("GET /api/shares/{id}/uploads/{path...}", h.auth(h.uploadStatus))
	mux.Handle("DELETE /api/shares/{id}", h.auth(h.deleteShare))
	mux.Handle("GET /api/usage", h.auth(h.usage))
	mux.HandleFunc("GET /s/{id}", h.sharePage)
	mux.HandleFunc("GET /v/{id}/{path...}", h.viewFile)
	mux.HandleFunc("GET /d/{id}/{path...}", h.downloadFile)
	mux.HandleFunc("GET /z/{id}", h.zipShare)
	mux.HandleFunc("POST /p/{id}", h.passwordSubmit)
	return mux
}

// auth guards an /api route with the single bearer token.
func (h *handler) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		want := "Bearer " + h.token
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			writeError(w, http.StatusUnauthorized, "invalid or missing token")
			return
		}
		next(w, r)
	})
}

func (h *handler) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": h.version})
}

func (h *handler) usage(w http.ResponseWriter, r *http.Request) {
	du, err := h.st.Usage()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{
		"mode": "vps", "totalBytes": du.TotalBytes, "usedBytes": du.UsedBytes,
		"freeBytes": du.FreeBytes, "hyperdropBytes": du.HyperdropBytes,
		"reservePercent": du.ReservePercent, "reserveBytes": du.ReserveBytes,
	}
	// Server health beyond disk (2.9.1+): clients turn these into "your
	// server needs attention" warnings instead of looking broken.
	if memTotal, memAvail, load1 := readSysinfo(); memTotal > 0 {
		out["memTotalBytes"] = memTotal
		out["memAvailableBytes"] = memAvail
		out["load1"] = load1
	}
	writeJSON(w, http.StatusOK, out)
}

// shareOut is the sanitized share view for API responses — passwordHash
// never appears here; hasPassword is the only signal a client gets.
type shareOut struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Folder      bool       `json:"folder,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	ExpiresAt   *time.Time `json:"expiresAt,omitempty"`
	HasPassword bool       `json:"hasPassword,omitempty"`
	Files       []fileOut  `json:"files"`
	TotalSize   int64      `json:"totalSize"`
}

// fileOut is a FileEntry as API responses show it — the stored mime stays
// internal; clients get the derived viewable verdict instead.
type fileOut struct {
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	Slug     string `json:"slug"`
	SHA256   string `json:"sha256,omitempty"`
	Viewable bool   `json:"viewable"`
}

func toFileOut(f store.FileEntry) fileOut {
	return fileOut{Path: f.Path, Size: f.Size, Slug: f.Slug, SHA256: f.SHA256,
		Viewable: mimetype.Viewable(f.Mime)}
}

func toShareOut(sh store.Share) shareOut {
	var total int64
	files := make([]fileOut, 0, len(sh.Files))
	for _, f := range sh.Files {
		total += f.Size
		files = append(files, toFileOut(f))
	}
	return shareOut{
		ID: sh.ID, Name: sh.Name, Folder: sh.Folder, CreatedAt: sh.CreatedAt,
		ExpiresAt: sh.ExpiresAt, HasPassword: sh.PasswordHash != "",
		Files: files, TotalSize: total,
	}
}

func (h *handler) createShare(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name             string `json:"name"`
		Folder           bool   `json:"folder"`
		Password         string `json:"password"`
		ExpiresInSeconds int64  `json:"expiresInSeconds"`
		// ReserveBytes: the client's total upload size — admission-checked
		// against free space minus other uploads' live reservations, so two
		// clients can't both start into space that fits only one.
		ReserveBytes int64 `json:"reserveBytes"`
	}
	if body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)); err == nil && len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	opts := store.CreateOptions{Name: req.Name, Folder: req.Folder}
	if req.Password != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "hashing password")
			return
		}
		opts.PasswordHash = string(hash)
	}
	if req.ExpiresInSeconds > 0 {
		exp := time.Now().Add(time.Duration(req.ExpiresInSeconds) * time.Second).UTC().Truncate(time.Second)
		opts.ExpiresAt = &exp
	}
	sh, err := h.st.CreateShare(opts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.ReserveBytes > 0 {
		if err := h.st.Reserve(sh.ID, req.ReserveBytes); err != nil {
			_ = h.st.Delete(sh.ID)
			writeError(w, http.StatusInsufficientStorage, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusCreated, toShareOut(sh))
}

func (h *handler) listShares(w http.ResponseWriter, r *http.Request) {
	shares, err := h.st.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]shareOut, 0, len(shares))
	for _, sh := range shares {
		out = append(out, toShareOut(sh))
	}
	writeJSON(w, http.StatusOK, map[string]any{"shares": out})
}

func (h *handler) uploadFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rel := r.PathValue("path")

	// Optional transport compression: the body is decompressed while being
	// received, so everything downstream (offsets, sizes, hashes) stays in
	// original bytes.
	body := io.Reader(r.Body)
	expected := r.ContentLength
	switch enc := r.Header.Get("Content-Encoding"); enc {
	case "", "identity":
	case "zstd":
		zr, err := zstd.NewReader(r.Body, zstd.WithDecoderConcurrency(1))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid zstd stream")
			return
		}
		defer zr.Close()
		body = zstdBody{zr}
		expected = -1 // wire length says nothing about the stored (original) size
	default:
		writeError(w, http.StatusUnsupportedMediaType, "unsupported Content-Encoding "+enc)
		return
	}

	// Offset mode (resumable): Upload-Offset + Upload-Total headers append to
	// the pending .part; header-less PUT keeps legacy full-replace semantics.
	offH, totH := r.Header.Get("Upload-Offset"), r.Header.Get("Upload-Total")
	if (offH == "") != (totH == "") {
		writeError(w, http.StatusBadRequest, "Upload-Offset and Upload-Total must be sent together")
		return
	}
	if offH != "" {
		offset, err1 := strconv.ParseInt(offH, 10, 64)
		total, err2 := strconv.ParseInt(totH, 10, 64)
		if err1 != nil || err2 != nil || offset < 0 || total <= 0 || offset > total {
			writeError(w, http.StatusBadRequest, "invalid Upload-Offset/Upload-Total")
			return
		}
		size, committed, err := h.st.AddFileAt(id, rel, body, offset, total)
		var oe *store.OffsetError
		switch {
		case errors.As(err, &oe):
			writeJSON(w, http.StatusConflict, map[string]any{"error": "offset mismatch", "offset": oe.Offset})
		case err != nil:
			h.writeUploadError(w, err)
		case !committed:
			writeJSON(w, http.StatusAccepted, map[string]any{"offset": size})
		default:
			h.writeUploadDone(w, id, rel, size)
		}
		return
	}

	size, err := h.st.AddFile(id, rel, body, expected)
	if err != nil {
		h.writeUploadError(w, err)
		return
	}
	h.writeUploadDone(w, id, rel, size)
}

// linkFile is the dedup skip-upload: if the server already holds content
// with the client's hash, it links it into the share — 201 like a completed
// upload. 404 "no blob" tells the client to PUT the bytes normally.
func (h *handler) linkFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || json.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	err = h.st.LinkExisting(r.PathValue("id"), req.Path, req.SHA256, req.Size)
	switch {
	case errors.Is(err, store.ErrNoBlob):
		writeError(w, http.StatusNotFound, "no blob")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "share not found")
	case errors.Is(err, store.ErrBadPath):
		writeError(w, http.StatusBadRequest, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		h.writeUploadDone(w, r.PathValue("id"), req.Path, req.Size)
	}
}

// writeUploadError maps store errors to upload HTTP statuses.
func (h *handler) writeUploadError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "share not found")
	case errors.Is(err, store.ErrBadPath):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, store.ErrDiskFull):
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

// writeUploadDone sends the 201 upload response, echoing the stored size (the
// client hard-fails on mismatch) and the file's public slug.
func (h *handler) writeUploadDone(w http.ResponseWriter, id, rel string, size int64) {
	slug, sha, viewable := "", "", false
	if sh, err := h.st.Get(id); err == nil {
		for _, f := range sh.Files {
			if f.Path == rel {
				slug, sha, viewable = f.Slug, f.SHA256, mimetype.Viewable(f.Mime)
				break
			}
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"path": rel, "size": size, "slug": slug, "sha256": sha, "viewable": viewable})
}

// uploadStatus tells a resuming client where an upload stands: pending bytes
// on disk, or complete with the committed size + slug (covers "the final PUT
// succeeded but the response was lost").
func (h *handler) uploadStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rel := r.PathValue("path")
	sh, err := h.st.Get(id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "share not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	pending, err := h.st.PendingSize(id, rel)
	if errors.Is(err, store.ErrBadPath) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if pending > 0 {
		writeJSON(w, http.StatusOK, map[string]any{"offset": pending, "complete": false})
		return
	}
	for _, f := range sh.Files {
		if f.Path == rel {
			writeJSON(w, http.StatusOK, map[string]any{
				"offset": f.Size, "complete": true, "size": f.Size, "slug": f.Slug,
				"viewable": mimetype.Viewable(f.Mime)})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"offset": 0, "complete": false})
}

func (h *handler) deleteShare(w http.ResponseWriter, r *http.Request) {
	err := h.st.Delete(r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "share not found")
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// zstdBody tags zstd corruption errors as ErrBadPath so they surface as 400
// (client bug), while genuine transport errors keep flowing through as-is
// (truncation → retried by the client).
type zstdBody struct{ zr *zstd.Decoder }

func (z zstdBody) Read(p []byte) (int, error) {
	n, err := z.zr.Read(p)
	if err != nil && err != io.EOF {
		if errors.Is(err, zstd.ErrMagicMismatch) || errors.Is(err, zstd.ErrCRCMismatch) ||
			errors.Is(err, zstd.ErrReservedBlockType) || errors.Is(err, zstd.ErrWindowSizeExceeded) {
			err = fmt.Errorf("%w: corrupt zstd body: %v", store.ErrBadPath, err)
		}
	}
	return n, err
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
