package api

import (
	"errors"
	"net/http"

	"golang.org/x/text/unicode/norm"

	"hyperdrop/server/internal/store"
)

// createFolder records one explicit folder in a share the caller owns:
// POST /api/shares/{id}/folders {"path"}. Responds with the updated
// sanitized share. A name the share's source lists is refused exactly as an
// upload there would be.
func (h *handler) createFolder(w http.ResponseWriter, r *http.Request) {
	sh, u, ok := h.ownedShareMeta(w, r)
	if !ok {
		return
	}
	var body struct {
		Path string `json:"path"`
	}
	if !decodeJSONBody(w, r, 64<<10, &body) {
		return
	}
	rel := norm.NFC.String(body.Path)
	if !store.ValidRelPath(rel) {
		writeError(w, http.StatusBadRequest, "path must be a clean relative path")
		return
	}
	if sh.Receive {
		writeErrorCode(w, http.StatusBadRequest, "receive", "a receive link holds no folders")
		return
	}
	if sh.Linked() {
		full, err := h.st.Get(sh.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if h.refuseSourceName(w, full, rel) {
			return
		}
	}
	out, err := h.st.AddFolder(sh.ID, rel)
	switch {
	case errors.Is(err, store.ErrTooManyFolders):
		writeErrorCode(w, http.StatusBadRequest, "too-many-folders", "this share holds as many folders as it can")
	case errors.Is(err, store.ErrPathTaken):
		writeErrorCode(w, http.StatusBadRequest, "path-taken", err.Error())
	case errors.Is(err, store.ErrNotFound):
		writeErrorCode(w, http.StatusNotFound, "not-found", "share not found")
	case errors.Is(err, store.ErrBadPath):
		writeError(w, http.StatusBadRequest, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		writeJSON(w, http.StatusOK, h.resolvedRow(out, u.IsAdmin()))
	}
}

// deleteFolder removes the explicit folder records at a path and beneath
// it: DELETE /api/shares/{id}/folders/{path...}. Refused while a stored
// file sits inside; nothing here deletes files.
func (h *handler) deleteFolder(w http.ResponseWriter, r *http.Request) {
	sh, u, ok := h.ownedShareMeta(w, r)
	if !ok {
		return
	}
	rel := norm.NFC.String(r.PathValue("path"))
	if !store.ValidRelPath(rel) {
		writeError(w, http.StatusBadRequest, "path must be a clean relative path")
		return
	}
	if sh.Receive {
		writeErrorCode(w, http.StatusBadRequest, "receive", "a receive link holds no folders")
		return
	}
	out, err := h.st.RemoveFolder(sh.ID, rel)
	switch {
	case errors.Is(err, store.ErrFolderNotEmpty):
		writeErrorCode(w, http.StatusConflict, "not-empty", "the folder still holds files")
	case errors.Is(err, store.ErrNotFound):
		writeErrorCode(w, http.StatusNotFound, "not-found", "folder not found")
	case errors.Is(err, store.ErrBadPath):
		writeError(w, http.StatusBadRequest, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		writeJSON(w, http.StatusOK, h.resolvedRow(out, u.IsAdmin()))
	}
}
