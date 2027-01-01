package api

import (
	"net/http"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

// deleteFile removes ONE file entry from a share, by its owner or a grantee
// holding Edit: DELETE /api/shares/{id}/files/{path...}. The file's slug
// dies with it (its links answer 404), the share's other links keep working,
// and when the removed entry was the share's entry page the link falls back
// to the file listing. Responds with the updated sanitized share as the
// caller reads it (answeredRow).
func (h *handler) deleteFile(w http.ResponseWriter, r *http.Request) {
	v, a, ok := h.shareForReq(w, r, rightEdit, h.viewCapped)
	if !ok {
		return
	}
	rel := relPathParam(r)
	if !shareid.ValidRelPath(rel) {
		writeError(w, http.StatusBadRequest, "path must be a clean relative path")
		return
	}
	if err := v.contentEditRefusal(editDeleteFile); err != nil {
		writeRefusal(w, err)
		return
	}
	if err := h.copyRefusal(v); err != nil {
		writeRefusal(w, err)
		return
	}
	// A linked entry lives on the server's own disk: the share can let go
	// of the source, never delete the file. A stored file beside it deletes as ever.
	if f, held := v.FileByPath(rel); held && f.Linked {
		writeRefusal(w, errShareLinked)
		return
	}
	out, err := h.removeFiles(v.ID, []string{rel})
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if h.auditOn() {
		gone, _ := v.FileByPath(rel)
		gone.Path = rel
		h.auditFile(r, auditlog.ActFileRemoved, v, gone.File)
	}
	h.noteGranteeEvent(a, v.ID, metadb.ShareEventDelete, rel)
	writeJSON(w, http.StatusOK, h.answeredRow(h.viewFrom(out), a))
}
