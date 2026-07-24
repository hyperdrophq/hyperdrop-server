package api

import "net/http"

// shareStatus is the JSON the waiting pages poll: per-file upload progress.
// Unlike the HTML routes it never renders the password form — a missing or
// stale access cookie is a 401 the page script reacts to by reloading
// (which then shows the form).
func (h *handler) shareStatus(w http.ResponseWriter, r *http.Request) {
	sh, err := h.st.Get(r.PathValue("id"))
	if err != nil || sh.Expired() {
		writeError(w, http.StatusNotFound, "share not found")
		return
	}
	if sh.PasswordHash != "" && !h.validAccess(r, sh.ID, sh.PasswordGen) {
		writeError(w, http.StatusUnauthorized, "password required")
		return
	}
	type fileStatus struct {
		Slug     string `json:"slug"`
		Path     string `json:"path"`
		Size     int64  `json:"size"`
		Bytes    int64  `json:"bytes"`
		Complete bool   `json:"complete"`
	}
	var uploaded, total int64
	complete := true
	files := make([]fileStatus, 0, len(sh.Files))
	for _, f := range sh.Files {
		st := fileStatus{Slug: f.Slug, Path: f.Path, Size: f.Size, Complete: !f.Pending}
		if f.Pending {
			complete = false
			// Best-effort: a racing commit or fs error reads as 0 — the
			// next poll corrects it.
			if n, err := h.st.PendingSize(sh.ID, f.Path); err == nil {
				st.Bytes = n
			}
		} else {
			st.Bytes = f.Size
		}
		uploaded += st.Bytes
		total += f.Size
		files = append(files, st)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"complete": complete, "uploadedBytes": uploaded, "totalBytes": total,
		"files": files,
	})
}
