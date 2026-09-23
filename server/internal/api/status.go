package api

import "net/http"

// dropStatus is the JSON the waiting pages poll: per-file upload progress.
// Unlike the HTML routes it never renders the password form or the
// unavailable page: a missing or stale access cookie is a 401 and a missing
// source is a 200 body of {"unavailable":true}, both left for the page
// script to react to, because res.json() runs unconditionally and an HTML
// answer would throw there.
func (h *handler) dropStatus(w http.ResponseWriter, r *http.Request) {
	sh, ok := h.visibleDrop(r)
	if !ok {
		writeError(w, http.StatusNotFound, "drop not found")
		return
	}
	if sh.PasswordHash != "" && !h.validAccess(r, sh.ID, sh.PasswordGen) {
		writeError(w, http.StatusUnauthorized, "password required")
		return
	}
	// A drop whose source cannot be read gets the same outcome as every
	// other public read, an unavailable answer, but stays JSON: the waiting
	// page's poll treats {"unavailable":true} like a completed upload and
	// reloads onto the drop page, which renders the HTML unavailable page.
	if sh.SourceMissing {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]bool{"unavailable": true})
		return
	}
	type fileStatus struct {
		Slug     string `json:"slug"`
		Path     string `json:"path"`
		Size     int64  `json:"size"`
		Bytes    int64  `json:"bytes"`
		Complete bool   `json:"complete"`
	}
	// A big drop must not turn a POLL LOOP into a per-file payload plus a
	// stat storm: 10k pending files meant ~1 MiB of JSON and 10k filesystem
	// stats on every tick, for the whole upload. The waiting page only ever
	// needs detail for the ONE file it's waiting on (it passes ?slug=), plus
	// the aggregate; everything else is counts.
	wantSlug := r.URL.Query().Get("slug")
	var uploaded, total int64
	var pending, completed int
	complete := true
	files := make([]fileStatus, 0, min(len(sh.Files), statusFileLimit))
	var wanted *fileStatus
	// In-flight partial sizes cost a stat each, worth it for a handful of
	// files (where a smooth bar matters), pointless for thousands.
	measurePartials := len(sh.Files) <= statusStatLimit
	for _, f := range sh.Files {
		st := fileStatus{Slug: f.Slug, Path: f.Path, Size: f.Size, Complete: !f.Pending}
		if f.Pending {
			complete = false
			pending++
			if measurePartials || f.Slug == wantSlug {
				// Best-effort: a racing commit or fs error reads as 0, and the
				// next poll corrects it.
				if n, err := h.fs.PartSize(sh.ID, f.Path); err == nil {
					st.Bytes = n
				}
			}
		} else {
			completed++
			st.Bytes = f.Size
		}
		uploaded += st.Bytes
		total += f.Size
		if f.Slug == wantSlug {
			e := st
			wanted = &e
		}
		if len(files) < statusFileLimit {
			files = append(files, st)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	out := map[string]any{
		"complete": complete, "uploadedBytes": uploaded, "totalBytes": total,
		"counts": map[string]int{"total": len(sh.Files), "completed": completed, "pending": pending},
	}
	// The per-file array stays for drops small enough that a client may want
	// it; past the cap it's truncated and callers use `file`/counts instead.
	out["files"] = files
	if len(sh.Files) > statusFileLimit {
		out["truncated"] = true
	}
	if wanted != nil {
		out["file"] = wanted
	}
	writeJSON(w, http.StatusOK, out)
}

// Bounds for the waiting page's poll: how many per-file entries a status
// response carries, and how many in-flight partial sizes it will stat.
const (
	statusFileLimit = 500
	statusStatLimit = 64
)
