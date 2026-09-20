package api

import (
	"errors"
	"net/http"

	"golang.org/x/text/unicode/norm"

	"hyperdrop/server/internal/dropid"
	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
)

// createFolder records one explicit folder in a drop the caller owns:
// POST /api/drops/{id}/folders {"path"}. Responds with the updated
// sanitized drop. A name the drop's source lists is refused exactly as an
// upload there would be.
func (h *handler) createFolder(w http.ResponseWriter, r *http.Request) {
	v, u, ok := h.ownedDrop(w, r)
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
	if !dropid.ValidRelPath(rel) {
		writeError(w, http.StatusBadRequest, "path must be a clean relative path")
		return
	}
	if v.Catch {
		writeErrorCode(w, http.StatusBadRequest, "catch", "a catch holds no folders")
		return
	}
	if v.Text {
		writeErrorCode(w, http.StatusConflict, "text-drop", "a text drop holds one file and takes no folders")
		return
	}
	if h.refuseSourceName(w, v, rel) {
		return
	}
	if msg := folderTaken(v, rel); msg != "" {
		writeErrorCode(w, http.StatusBadRequest, "path-taken", msg)
		return
	}
	out, err := h.db.AddFolder(v.ID, rel)
	if err != nil {
		writeDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, h.resolvedRow(h.viewFrom(out), u.IsAdmin()))
}

// folderTaken answers why the drop cannot take a new folder at rel, or ""
// when it can: a file STANDS there, or the folder already exists through a
// record of its own or through an entry beneath it. The rows take a second
// record over an existing tree without complaint; the route does not,
// because a client creating a folder is asking for a NEW one and a silent
// success would leave it believing it made the name it typed. A file ABOVE
// rel is the rows' own refusal.
func folderTaken(v dropView, rel string) string {
	for _, f := range v.Files {
		if f.Path == rel {
			return rel + " is a file"
		}
	}
	for _, f := range v.Files {
		if linked.Under(f.Path, rel) {
			return "folder " + rel + " exists"
		}
	}
	for _, d := range v.Folders {
		if linked.Under(d, rel) {
			return "folder " + rel + " exists"
		}
	}
	return ""
}

// deleteFolder removes the explicit folder records at a path and beneath
// it: DELETE /api/drops/{id}/folders/{path...}. Refused while a stored
// file sits inside; nothing here deletes files.
func (h *handler) deleteFolder(w http.ResponseWriter, r *http.Request) {
	v, u, ok := h.ownedDropMeta(w, r)
	if !ok {
		return
	}
	rel := norm.NFC.String(r.PathValue("path"))
	if !dropid.ValidRelPath(rel) {
		writeError(w, http.StatusBadRequest, "path must be a clean relative path")
		return
	}
	if v.Catch {
		writeErrorCode(w, http.StatusBadRequest, "catch", "a catch holds no folders")
		return
	}
	out, err := h.db.RemoveFolder(v.ID, rel)
	switch {
	case errors.Is(err, metadb.ErrNotFound):
		writeErrorCode(w, http.StatusNotFound, "not-found", "folder not found")
	case err != nil:
		writeDBError(w, err)
	default:
		writeJSON(w, http.StatusOK, h.resolvedRow(h.viewFrom(out), u.IsAdmin()))
	}
}
