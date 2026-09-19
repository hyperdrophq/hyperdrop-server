package api

import (
	"errors"
	"net/http"

	"hyperdrop/server/internal/store"
)

// deleteFile removes ONE file entry from a drop the caller owns:
// DELETE /api/drops/{id}/files/{path...}. The file's slug dies with it
// (its links answer 404), the drop's other links keep working, and when
// the removed entry was the drop's entry page the link falls back to the
// file listing. Responds with the updated sanitized drop.
func (h *handler) deleteFile(w http.ResponseWriter, r *http.Request) {
	sh, u, ok := h.ownedDropMeta(w, r)
	if !ok {
		return
	}
	// A linked entry lives on the server's own disk: the drop can drop
	// the source, never the file. A stored file beside it deletes as ever.
	if sh.Linked() {
		if full, err := h.st.Get(sh.ID); err == nil {
			for _, f := range full.Files {
				if f.Path == r.PathValue("path") && f.Linked {
					h.legacyRefuseLinked(w, sh)
					return
				}
			}
		}
	}
	out, err := h.st.RemoveFiles(sh.ID, []string{r.PathValue("path")})
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErrorCode(w, http.StatusNotFound, "not-found", "file not found")
	case errors.Is(err, store.ErrBadPath):
		writeError(w, http.StatusBadRequest, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		writeJSON(w, http.StatusOK, h.legacyResolvedRow(out, u.IsAdmin()))
	}
}
