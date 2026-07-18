package api

import (
	"archive/zip"
	"log"
	"mime"
	"net/http"
	"sort"
	"time"

	"hyperdrop/server/internal/store"
)

// zipShare streams the whole share as an uncompressed zip (Store method —
// no point recompressing arbitrary user files; streaming stays CPU-cheap).
func (h *handler) zipShare(w http.ResponseWriter, r *http.Request) {
	sh, ok := h.loadPublicShare(w, r)
	if !ok {
		return
	}
	if sh.Kind == "note" {
		http.NotFound(w, r) // a zip of one ciphertext envelope helps nobody
		return
	}
	id := sh.ID
	name := sh.Name
	if name == "" {
		name = sh.ID
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name + ".zip"}))

	entries := sh.Files
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })

	zw := zip.NewWriter(w)
	now := time.Now()
	for _, f := range entries {
		src, _, err := h.openStoredFile(id, f.Path)
		if err != nil {
			continue // half-deleted share; skip rather than corrupt the stream
		}
		dst, err := zw.CreateHeader(&zip.FileHeader{Name: f.Path, Method: zip.Store, Modified: now})
		if err == nil {
			_, err = store.CopyBuffer(dst, src) // pooled 1 MB buffer for multi-GB shares
		}
		src.Close()
		if err != nil {
			// Headers are already sent; all we can do is abort the stream.
			log.Printf("zip %s: %v", id, err)
			return
		}
	}
	zw.Close()
}
