package api

import (
	"net/http"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

// createFolder records one explicit folder in a share: POST
// /api/shares/{id}/folders {"path"}, by the share's owner or a grantee
// holding Add. Responds with the updated sanitized share as the caller
// reads it (answeredRow). A name the share's source lists is refused exactly as
// an upload there would be.
func (h *handler) createFolder(w http.ResponseWriter, r *http.Request) {
	v, a, ok := h.shareForReq(w, r, rightAdd, h.viewCapped)
	if !ok {
		return
	}
	var body struct {
		Path string `json:"path"`
	}
	if !decodeJSONBody(w, r, 64<<10, &body) {
		return
	}
	rel := relPath(body.Path)
	if !shareid.ValidRelPath(rel) {
		writeError(w, http.StatusBadRequest, "path must be a clean relative path")
		return
	}
	if tooDeep(rel) {
		writeRefusal(w, errPathTooDeep)
		return
	}
	if err := v.contentEditRefusal(editAddFolder); err != nil {
		writeRefusal(w, err)
		return
	}
	// A name the source lists is the linked half of "the name is taken";
	// the rows answer for stored files and folder records.
	if err := h.sourceNameRefusal(v, rel); err != nil {
		writeRefusal(w, err)
		return
	}
	out, err := h.db.AddFolder(v.ID, rel)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	h.auditFile(r, auditlog.ActFileAdded, v, metadb.File{Path: rel})
	h.noteGranteeEvent(a, v.ID, metadb.ShareEventUpload, rel)
	writeJSON(w, http.StatusOK, h.answeredRow(h.viewFrom(out), a))
}

// deleteFolder removes the explicit folder records at a path and beneath
// it: DELETE /api/shares/{id}/folders/{path...}, by the share's owner or a
// grantee holding Edit. Refused while a stored file sits inside; nothing
// here deletes files. Responds with the updated sanitized share as the
// caller reads it (answeredRow).
func (h *handler) deleteFolder(w http.ResponseWriter, r *http.Request) {
	v, a, ok := h.shareForReq(w, r, rightEdit, h.viewCapped)
	if !ok {
		return
	}
	rel := relPathParam(r)
	if !shareid.ValidRelPath(rel) {
		writeError(w, http.StatusBadRequest, "path must be a clean relative path")
		return
	}
	if err := v.contentEditRefusal(editDeleteFolder); err != nil {
		writeRefusal(w, err)
		return
	}
	out, err := h.db.RemoveFolder(v.ID, rel)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	h.auditFile(r, auditlog.ActFileRemoved, v, metadb.File{Path: rel})
	h.noteGranteeEvent(a, v.ID, metadb.ShareEventDelete, rel)
	writeJSON(w, http.StatusOK, h.answeredRow(h.viewFrom(out), a))
}
