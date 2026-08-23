package api

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"image/jpeg"
	"io"
	"net/http"
	"path"
	"strings"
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

// Batched thumbnails: a whole gallery's tiles in ONE request, as a tar of
// <slug>.jpg entries.
//
// The single-slug PUT above validates its slug against the share's file list,
// which is a full entries replay, so one request per tile makes a gallery cost
// O(files squared): measured at 7.2 ms per tile on a 1,500-file share, 11
// seconds for that share and half an hour for a 20,000-file one, all of it
// after the share has already committed. Reading the list ONCE and writing N
// tiles takes that back to O(files).
//
// It is the same trade `/batch` makes for small files, and deliberately not a
// replacement for the per-slug PUT: adding one file to an existing gallery
// wants one request, not a tar of one.
const (
	// thumbBatchMaxFiles bounds entries per request so one caller cannot hold
	// a connection indefinitely, matching batchMaxFiles.
	thumbBatchMaxFiles = 2000
	// thumbBatchMaxBytes bounds the whole stream. thumbMaxBytes still bounds
	// each entry.
	thumbBatchMaxBytes = 256 << 20
)

// thumbBatchResult reports what landed. Entries naming a slug the share does
// not hold, or bytes that are not a JPEG, are SKIPPED rather than failing the
// request: a gallery's tiles are decoration, and losing every good one because
// of a single bad entry would be the wrong trade.
type thumbBatchResult struct {
	Stored  int      `json:"stored"`
	Skipped []string `json:"skipped,omitempty"`
	Error   string   `json:"error,omitempty"`
}

func (h *handler) setThumbBatch(w http.ResponseWriter, r *http.Request) {
	sh, _, ok := h.ownedShare(w, r)
	if !ok {
		return
	}
	held := make(map[string]bool, len(sh.Files))
	for _, f := range sh.Files {
		held[f.Slug] = true
	}

	body, cleanup, _, err := decodeBody(w, r)
	if err != nil {
		return // decodeBody has already answered
	}
	defer cleanup()

	// One meta read and one change notification for the whole gallery, rather
	// than one of each per tile: see store.ThumbBatch.
	batch, err := h.st.OpenThumbs(sh.ID)
	if err != nil {
		writeError(w, http.StatusNotFound, "share not found")
		return
	}
	defer batch.Close()

	var res thumbBatchResult
	tr := tar.NewReader(io.LimitReader(body, thumbBatchMaxBytes+1))
	seen, buf := 0, make([]byte, 0, 64<<10)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			res.Error = "thumbnail stream ended early: " + err.Error()
			writeJSON(w, http.StatusBadRequest, res)
			return
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		seen++
		if seen > thumbBatchMaxFiles {
			res.Error = "more thumbnails than the per-request limit"
			writeJSON(w, http.StatusRequestEntityTooLarge, res)
			return
		}
		slug := strings.TrimSuffix(path.Base(hdr.Name), ".jpg")
		if !store.ValidSlug(slug) || !held[slug] || hdr.Size > thumbMaxBytes {
			res.Skipped = append(res.Skipped, hdr.Name)
			continue
		}
		buf = buf[:0]
		data, rerr := readInto(buf, io.LimitReader(tr, thumbMaxBytes+1))
		if rerr != nil {
			res.Error = "thumbnail stream ended early: " + rerr.Error()
			writeJSON(w, http.StatusBadRequest, res)
			return
		}
		if len(data) == 0 || len(data) > thumbMaxBytes {
			res.Skipped = append(res.Skipped, hdr.Name)
			continue
		}
		if _, err := jpeg.DecodeConfig(bytes.NewReader(data)); err != nil {
			res.Skipped = append(res.Skipped, hdr.Name)
			continue
		}
		if err := batch.Put(slug, data); err != nil {
			res.Skipped = append(res.Skipped, hdr.Name)
			continue
		}
		res.Stored++
	}
	writeJSON(w, http.StatusOK, res)
}

// readInto reads r fully into buf's storage, growing it as needed. One buffer
// serves the whole stream, so a 2,000-tile batch does not allocate 2,000
// times.
func readInto(buf []byte, r io.Reader) ([]byte, error) {
	for {
		if len(buf) == cap(buf) {
			buf = append(buf, 0)[:len(buf)]
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
}
