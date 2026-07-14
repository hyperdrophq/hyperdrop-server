package api

import (
	"net/http"

	"hyperdrop/server/internal/store"
)

// resolveSlug maps a public URL slug to its file entry. Public links carry
// only the slug (UUIDv4) — never the original filename; the name comes back
// via Content-Disposition when the file is served.
func resolveSlug(sh store.Share, slug string) (store.FileEntry, bool) {
	if slug == "" {
		return store.FileEntry{}, false
	}
	for _, f := range sh.Files {
		if f.Slug == slug {
			return f, true
		}
	}
	return store.FileEntry{}, false
}

// serveFile resolves the slug against the share metadata, then streams the
// file from disk (with Range support). View (inline=true) lets the browser
// render what it can; anything it can't render falls back to a download —
// that's the intended UX.
func (h *handler) serveFile(w http.ResponseWriter, r *http.Request, inline bool) {
	sh, ok := h.loadPublicShare(w, r)
	if !ok {
		return
	}
	f, ok := resolveSlug(sh, r.PathValue("path"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	h.serveStoredFile(w, r, sh.ID, f.Path, inline)
}

func (h *handler) viewFile(w http.ResponseWriter, r *http.Request) {
	h.serveFile(w, r, true)
}

func (h *handler) downloadFile(w http.ResponseWriter, r *http.Request) {
	h.serveFile(w, r, false)
}
