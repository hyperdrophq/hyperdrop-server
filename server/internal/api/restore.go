// The /api/restore/* routes: the destination half of backup-and-restore
// (docs/api.md). They mirror the migrate import's mechanics (verbatim record
// PUT preserving IDs and slugs, resumable blob PUT, missing-blobs set
// difference) behind ORDINARY bearer auth on a WORKING server: per-account,
// non-destructive, quota-enforced, with the sweepers left running (the
// staging discipline that allows that lives in store/restore.go).
package api

import (
	"archive/tar"
	"errors"
	"io"
	"net/http"
	"strconv"

	"hyperdrop/server/internal/migrate"
	"hyperdrop/server/internal/store"
)

// restoreBodyLimit caps the JSON bodies (share records, hash lists). Blob
// bodies are streamed and not subject to it.
const restoreBodyLimit = 32 << 20

// restorePreflight answers whether an archive could land at all BEFORE its
// gigabytes upload: schema, share ceiling and quota headroom in one round
// trip. Advisory; the blob and record routes stay authoritative.
func (h *handler) restorePreflight(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	var in struct {
		Schema     int   `json:"schema"`
		Shares     int64 `json:"shares"`
		TotalBytes int64 `json:"totalBytes"`
	}
	if !decodeJSONBody(w, r, restoreBodyLimit, &in) {
		return
	}
	cur, err := h.st.SchemaVersion()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// The record format is versioned by the data schema, exactly as the
	// migrate handshake versions it: no cross-schema reading, ever.
	if in.Schema != cur {
		writeErrorCode(w, http.StatusConflict, "schema-mismatch",
			"this server stores schema "+strconv.Itoa(cur)+", the backup carries schema "+strconv.Itoa(in.Schema))
		return
	}
	// No capacity check here: only the record route knows whether an id adds
	// a share or overwrites one, and an idempotent re-run adds none.
	// totalBytes is the bytes the caller is ABOUT TO UPLOAD (their missing
	// set), so a re-run whose blobs all landed asks about zero.
	if err := h.st.CheckRestoreAdmission(u.Username, in.TotalBytes); err != nil {
		status, code, msg := storeErrStatus(err)
		writeErrorCode(w, status, code, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// restoreBlobsMissing reports which of the archive's blobs this server still
// needs: the set difference that makes a re-run a cheap delta. Discloses
// nothing POST /api/shares/{id}/link does not already.
func (h *handler) restoreBlobsMissing(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	var in struct {
		Hashes []string `json:"hashes"`
	}
	if !decodeJSONBody(w, r, restoreBodyLimit, &in) {
		return
	}
	have := make(map[string]bool, len(in.Hashes))
	for _, hash := range in.Hashes {
		if h.st.RestoreHasBlob(u.Username, hash) {
			have[hash] = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"missing": migrate.MissingHashes(in.Hashes, have)})
}

func (h *handler) restorePutBlob(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	hash := r.PathValue("hash")
	offset, ok := headerInt(w, r, "Upload-Offset")
	if !ok {
		return
	}
	total, ok := headerInt(w, r, "Upload-Total")
	if !ok {
		return
	}
	// Admission BEFORE the bytes: staging holds data no share record owns
	// yet, so without this an account could fill the disk through staging.
	add := total - h.st.RestoreBlobOffset(u.Username, hash)
	if err := h.st.CheckRestoreAdmission(u.Username, add); err != nil {
		status, code, msg := storeErrStatus(err)
		writeErrorCode(w, status, code, msg)
		return
	}
	body, cleanup, _, err := decodeBody(w, r)
	if err != nil {
		return // decodeBody already wrote the response
	}
	defer cleanup()

	switch err := h.st.RestoreBlobAt(u.Username, hash, body, offset, total); {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{
			"hash": hash, "complete": h.st.RestoreHasBlob(u.Username, hash)})
	case errors.Is(err, store.ErrBlobOffset):
		// Report the offset this server actually has, so the client re-syncs
		// in one round trip instead of guessing.
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": err.Error(), "code": "offset",
			"offset": h.st.RestoreBlobOffset(u.Username, hash)})
	case errors.Is(err, store.ErrBlobCorrupt):
		writeErrorCode(w, http.StatusBadRequest, "corrupt", err.Error())
	case errors.Is(err, store.ErrBadRequest):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

func (h *handler) restorePutShare(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	var sh store.Share
	if !decodeJSONBody(w, r, restoreBodyLimit, &sh) {
		return
	}
	if sh.ID != r.PathValue("id") {
		writeError(w, http.StatusBadRequest, "share id in the body does not match the path")
		return
	}
	// A record that expired since the backup was taken would be sweep food
	// the moment it landed; refusing names the reason instead.
	if sh.Expired() {
		writeErrorCode(w, http.StatusConflict, "expired",
			"this share's expiry has passed since the backup was taken")
		return
	}
	// The ceiling counts SHARES, so only a record that would add one is
	// refused at capacity; overwriting an existing id adds none.
	if h.st.AtCapacity() {
		if _, err := h.st.GetMeta(sh.ID); errors.Is(err, store.ErrNotFound) {
			writeErrorCode(w, http.StatusInsufficientStorage, capacityCode, capacityMessage(h.st))
			return
		}
	}
	restored, err := h.st.RestoreShare(u.Username, sh)
	var mb *store.MissingBlobsError
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{"id": restored.ID, "files": len(restored.Files)})
	case errors.As(err, &mb):
		// Naming the hashes lets the client fix it in one round trip.
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": mb.Error(), "code": "missing-blobs", "missing": mb.Hashes})
	case errors.Is(err, store.ErrOwnedElsewhere):
		writeErrorCode(w, http.StatusConflict, "owned-elsewhere",
			"a different account already holds this share id on this server")
	default:
		status, code, msg := storeErrStatus(err)
		writeErrorCode(w, status, code, msg)
	}
}

// restorePutSidecars puts back one share's derived files: its poster, and a
// gallery's tiles and dates. Body is a tar of sidecar names
// (`poster.jpg`, `gallery.json`, `thumbs/<slug>.jpg`).
//
// A separate route from the share record rather than a field on it, for the
// reason the sidecars are separate in the first place: they are bytes, not
// metadata, and a 2,000-photo gallery's tiles are 80 MB that has no business
// inside a JSON record. One tar per share keeps it to one request and one
// pass, exactly as the thumbnail batch does.
//
// The share must already exist: this runs after PUT /api/restore/shares/{id}.
// An entry whose name is not one of the three shapes is SKIPPED and named,
// never fatal: everything here can be derived again from files the archive
// already carried, so losing the restore over one bad entry would be the
// wrong trade.
func (h *handler) restorePutSidecars(w http.ResponseWriter, r *http.Request) {
	sh, _, ok := h.ownedShareMeta(w, r)
	if !ok {
		return
	}
	h.writeSidecarTar(w, r, sh.ID)
}

// writeSidecarTar unpacks a sidecar tar into one share. Shared by the restore
// route above and the migration import, which differ only in how the caller
// proved it may write here: an owner's bearer token, or the migration
// session's.
func (h *handler) writeSidecarTar(w http.ResponseWriter, r *http.Request, shareID string) {
	body, cleanup, _, err := decodeBody(w, r)
	if err != nil {
		return // decodeBody has already answered
	}
	defer cleanup()

	var res struct {
		Stored  int      `json:"stored"`
		Skipped []string `json:"skipped,omitempty"`
		Error   string   `json:"error,omitempty"`
	}
	tr := tar.NewReader(io.LimitReader(body, sidecarBatchMaxBytes+1))
	seen := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			res.Error = "sidecar stream ended early: " + err.Error()
			writeJSON(w, http.StatusBadRequest, res)
			return
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		seen++
		if seen > sidecarBatchMaxFiles {
			res.Error = "more sidecars than the per-request limit"
			writeJSON(w, http.StatusRequestEntityTooLarge, res)
			return
		}
		if err := h.st.WriteSidecar(shareID, hdr.Name,
			io.LimitReader(tr, store.SidecarMaxBytes+1), store.SidecarMaxBytes); err != nil {
			res.Skipped = append(res.Skipped, hdr.Name)
			continue
		}
		res.Stored++
	}
	writeJSON(w, http.StatusOK, res)
}

// Bounds on one sidecar request, matching the thumbnail batch's.
const (
	sidecarBatchMaxFiles = 2000
	sidecarBatchMaxBytes = 256 << 20
)
