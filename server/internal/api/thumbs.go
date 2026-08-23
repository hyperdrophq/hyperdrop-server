package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"image/jpeg"
	"io"
	"net/http"
	"time"

	"hyperdrop/server/internal/store"
)

// thumbMaxBytes caps one gallery thumbnail. A 512 px JPEG at q0.72 is around
// 40 KB, so this is roomy; it exists because a thumbnail is a sidecar, not a
// file entry, and is therefore invisible to the usage index that bounds
// everything else a client can write.
const thumbMaxBytes = 512 << 10

// galleryMetaMaxBytes caps the gallery sidecar body. Four small numbers per
// file over the manifest ceiling is well inside this.
const galleryMetaMaxBytes = 4 << 20

// setThumb stores one file's gallery thumbnail:
// PUT /api/shares/{id}/thumbs/{slug} with the raw JPEG as the body.
//
// The slug must name a file this share actually holds, which is what bounds
// the number of thumbnails a share can accumulate: without it a client could
// mint slugs forever and fill the directory with bytes no quota counts.
//
// The body must DECODE as a JPEG. The store is handed client-supplied bytes
// it will later serve to strangers, and "it is a JPEG because the route says
// so" is not a check.
func (h *handler) setThumb(w http.ResponseWriter, r *http.Request) {
	sh, _, ok := h.ownedShare(w, r)
	if !ok {
		return
	}
	slug := r.PathValue("slug")
	if !shareHoldsSlug(sh, slug) {
		writeErrorCode(w, http.StatusNotFound, "not-found", "no such file in this share")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, thumbMaxBytes+1))
	if err != nil || len(data) > thumbMaxBytes {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "thumb-too-large",
			"thumbnail too large (limit 512 KB)")
		return
	}
	if _, err := jpeg.DecodeConfig(bytes.NewReader(data)); err != nil {
		writeError(w, http.StatusBadRequest, "a thumbnail must be a JPEG")
		return
	}
	switch err := h.st.SetThumb(sh.ID, slug, bytes.NewReader(data), thumbMaxBytes); {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "share not found")
	case errors.Is(err, store.ErrBadRequest):
		writeError(w, http.StatusBadRequest, "thumbnail too large or empty")
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// shareHoldsSlug reports whether one of the share's files carries this slug.
// A pending entry counts: its slug is minted at creation precisely so the
// share's links exist before its bytes do, and a thumbnail is one of the
// things that can arrive early.
func shareHoldsSlug(sh store.Share, slug string) bool {
	if !store.ValidSlug(slug) {
		return false
	}
	for _, f := range sh.Files {
		if f.Slug == slug {
			return true
		}
	}
	return false
}

// galleryMetaIn is one item as a client sends it. Field names are spelled out
// here, unlike the short keys the page reads, because this is the API a
// client writes against.
type galleryMetaIn struct {
	Slug       string     `json:"slug"`
	Width      int        `json:"w"`
	Height     int        `json:"h"`
	DurationMS int        `json:"durationMs"`
	TakenAt    *time.Time `json:"takenAt"`
}

// setGallery replaces a share's gallery metadata: PUT /api/shares/{id}/gallery.
//
// Items naming a slug this share does not hold are DROPPED rather than
// refused, and the response reports how many: a client that uploads metadata
// for a file whose upload failed should not lose the metadata for every file
// that worked. Nothing the client sent is stored verbatim; the map is rebuilt
// from validated fields, because the gallery page renders it.
func (h *handler) setGallery(w http.ResponseWriter, r *http.Request) {
	sh, _, ok := h.ownedShare(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, galleryMetaMaxBytes+1))
	if err != nil || len(body) > galleryMetaMaxBytes {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "body-too-large",
			"gallery metadata too large (limit 4 MB)")
		return
	}
	var req struct {
		Items []galleryMetaIn `json:"items"`
	}
	if json.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	held := make(map[string]bool, len(sh.Files))
	for _, f := range sh.Files {
		held[f.Slug] = true
	}
	items := make(map[string]store.GalleryItem, len(req.Items))
	dropped := 0
	for _, in := range req.Items {
		if !store.ValidSlug(in.Slug) || !held[in.Slug] {
			dropped++
			continue
		}
		items[in.Slug] = store.GalleryItem{
			Width:      clampDimension(in.Width),
			Height:     clampDimension(in.Height),
			DurationMS: clampDuration(in.DurationMS),
			TakenAt:    in.TakenAt,
		}
	}
	if err := h.st.SetGallery(sh.ID, items); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "share not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"items": len(items), "dropped": dropped})
}

// Bounds on the two numbers that reach CSS. They only ever describe a real
// file's pixels and running time, and a nonsense value would be laid out as
// one, so out-of-range reads as "unknown" rather than as an error: the tile
// falls back to square, which is the same thing an absent value does.
const (
	maxPixelDimension = 1 << 17 // 131072, past any sensor or codec
	maxDurationMS     = 1000 * 60 * 60 * 24
)

func clampDimension(v int) int {
	if v <= 0 || v > maxPixelDimension {
		return 0
	}
	return v
}

func clampDuration(v int) int {
	if v <= 0 || v > maxDurationMS {
		return 0
	}
	return v
}

// thumbImage serves one gallery thumbnail: GET /thumb/{id}/{slug}.
//
// The gate is /view's, not /card's: a thumbnail is a view of the share's
// CONTENT, so a protected share's thumbnails are behind its password, and
// visibleShare keeps an expired share, a suspended owner and a receive link
// answering 404 here as everywhere else.
func (h *handler) thumbImage(w http.ResponseWriter, r *http.Request) {
	sh, ok := h.loadPublicShare(w, r)
	if !ok {
		return
	}
	slug := r.PathValue("slug")
	if !shareHoldsSlug(sh, slug) {
		http.NotFound(w, r)
		return
	}
	data, err := h.st.Thumb(sh.ID, slug)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	noIndex(w)
	// A protected share's picture must never sit in a shared cache, where the
	// next request for the same URL would be answered without the cookie.
	if sh.PasswordHash != "" {
		w.Header().Set("Cache-Control", "private, max-age=3600")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=3600")
	}
	w.Write(data)
}
