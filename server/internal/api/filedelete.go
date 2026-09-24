package api

import (
	"errors"
	"net/http"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

// deleteFile removes ONE file entry from a share the caller owns:
// DELETE /api/shares/{id}/files/{path...}. The file's slug dies with it
// (its links answer 404), the share's other links keep working, and when
// the removed entry was the share's entry page the link falls back to the
// file listing. Responds with the updated sanitized share.
func (h *handler) deleteFile(w http.ResponseWriter, r *http.Request) {
	v, _, ok := h.ownedShareMeta(w, r)
	if !ok {
		return
	}
	rel := r.PathValue("path")
	if !shareid.ValidRelPath(rel) {
		writeError(w, http.StatusBadRequest, "path must be a clean relative path")
		return
	}
	if v.Text {
		writeErrorCode(w, http.StatusConflict, "text-share", "a text share keeps its one file: replace it instead of removing it")
		return
	}
	// A linked entry lives on the server's own disk: the share can let go
	// of the source, never delete the file. A stored file beside it deletes as ever.
	if f, held := v.FileByPath(rel); held && f.Linked {
		h.refuseLinked(w, v)
		return
	}
	out, err := h.removeFiles(v.ID, []string{rel})
	switch {
	case errors.Is(err, metadb.ErrNotFound):
		writeErrorCode(w, http.StatusNotFound, "not-found", "file not found")
	case err != nil:
		writeDBError(w, err)
	default:
		writeJSON(w, http.StatusOK, h.resolvedRow(h.viewFrom(out)))
	}
}
