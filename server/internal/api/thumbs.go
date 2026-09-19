package api

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"hyperdrop/server/internal/dropfs"
	"hyperdrop/server/internal/metadb"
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
// PUT /api/drops/{id}/thumbs/{slug} with the raw JPEG as the body.
//
// The slug must name a file this drop actually holds, which is what bounds
// the number of thumbnails a drop can accumulate: without it a client could
// mint slugs forever and fill the directory with bytes no quota counts.
//
// The body must DECODE as a JPEG. The file layer is handed client-supplied
// bytes it will later serve to strangers, and "it is a JPEG because the route
// says so" is not a check.
func (h *handler) setThumb(w http.ResponseWriter, r *http.Request) {
	v, _, ok := h.ownedViewMeta(w, r)
	if !ok {
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, thumbMaxBytes+1))
	if err != nil || len(data) > thumbMaxBytes {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "thumb-too-large",
			"thumbnail too large (limit 512 KB)")
		return
	}
	if !h.dropHoldsSlug(v, r.PathValue("slug")) {
		writeErrorCode(w, http.StatusNotFound, "not-found", "no such file in this drop")
		return
	}
	// The file layer checks the slug's shape and that the bytes decode as a
	// JPEG, because three writers reach the same file and a check in a route
	// body is a check the other two skip.
	switch err := h.fs.SetThumb(v.ID, r.PathValue("slug"), data); {
	case errors.Is(err, dropfs.ErrNotFound):
		writeErrorCode(w, http.StatusNotFound, "not-found", "no such file in this drop")
	case errors.Is(err, dropfs.ErrBadRequest):
		writeError(w, http.StatusBadRequest, "a thumbnail must be a non-empty JPEG")
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// dropHoldsSlug reports whether a slug names one of this drop's files. The
// file rows answer first and answer for a drop of any size, the view's own
// list second: a LINKED entry's slug is minted beside the walk rather than
// stored as a file row, so the walk is the only place that names it.
func (h *handler) dropHoldsSlug(v dropView, slug string) bool {
	if _, err := h.db.ResolveSlug(v.ID, slug); err == nil {
		return true
	}
	_, ok := v.FileBySlug(slug)
	return ok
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

// setGallery records a drop's gallery metadata: PUT /api/drops/{id}/gallery.
//
// The write MERGES by slug (metadb.SetGallery): files join a gallery a batch at
// a time, and a client knows only the batch it just measured, so a wholesale
// write would erase the dimensions and dates of everything already there. A
// row is pruned where its entry leaves the drop or hands its slug on, never
// here.
//
// Items naming a slug this drop does not hold are DROPPED rather than
// refused, and the response reports how many: a client that uploads metadata
// for a file whose upload failed should not lose the metadata for every file
// that worked. Nothing the client sent is stored verbatim; the map is rebuilt
// from validated fields, because the gallery page renders it.
func (h *handler) setGallery(w http.ResponseWriter, r *http.Request) {
	v, _, ok := h.ownedView(w, r)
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
	held := make(map[string]bool, len(v.Files))
	for _, f := range v.Files {
		held[f.Slug] = true
	}
	items := make(map[string]metadb.GalleryItem, len(req.Items))
	dropped := 0
	for _, in := range req.Items {
		if !dropfs.ValidSlug(in.Slug) || !held[in.Slug] {
			dropped++
			continue
		}
		items[in.Slug] = metadb.GalleryItem{
			Width:      clampDimension(in.Width),
			Height:     clampDimension(in.Height),
			DurationMS: clampDuration(in.DurationMS),
			TakenAt:    in.TakenAt,
		}
	}
	if err := h.db.SetGallery(v.ID, items); err != nil {
		if errors.Is(err, metadb.ErrNotFound) {
			writeError(w, http.StatusNotFound, "drop not found")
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
// The gate is /view's, not /card's: a thumbnail is a view of the drop's
// CONTENT, so a protected drop's thumbnails are behind its password, and
// visibleView keeps an expired drop, a suspended owner and a catch
// answering 404 here as everywhere else.
func (h *handler) thumbImage(w http.ResponseWriter, r *http.Request) {
	// The META read, not the whole drop: a gallery fires one of these per
	// file, and nothing here needs the file list or a linked drop's walk.
	// dropfs.ValidSlug (inside Thumb) is what bounds the path, and a tile
	// whose file was deleted is deleted with it, so the slug does not have to
	// be re-checked against the drop on every read.
	v, ok := h.loadPublicViewVia(w, r, h.viewMeta)
	if !ok {
		return
	}
	data, err := h.fs.Thumb(v.ID, r.PathValue("slug"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	noIndex(w)
	// A protected drop's picture must never sit in a shared cache, where the
	// next request for the same URL would be answered without the cookie.
	if v.PasswordHash != "" {
		w.Header().Set("Cache-Control", "private, max-age=3600")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=3600")
	}
	w.Write(data)
}

// Batched sidecars: a whole gallery's tiles, or a whole drop's derived
// files, in ONE request as a tar.
//
// The per-slug PUT above validates its slug against the drop's file list,
// which is a full entries replay, so one request per tile makes a gallery
// cost O(files squared): measured at 7.2 ms per tile on a 1,500-file drop,
// 11 seconds for that drop and half an hour for a 20,000-file one, all of it
// after the drop has already committed. Reading that list ONCE and writing N
// tiles takes it back to O(files), and 1,500 tiles to 0.19 s.
//
// It is the same trade `/batch` makes for small files, and deliberately not a
// replacement for the per-slug PUT: adding one file to an existing gallery
// wants one request, not a tar of one.
const (
	// sidecarBatchMaxFiles bounds entries per request so one caller cannot
	// hold a connection indefinitely, matching batchMaxFiles.
	sidecarBatchMaxFiles = 2000
	// sidecarBatchMaxBytes bounds the whole stream. store.SidecarMaxBytes
	// still bounds each entry.
	sidecarBatchMaxBytes = 256 << 20
)

// sidecarBatchResult reports what landed. Entries the store refused (a name
// that is not a sidecar, a tile naming no file in this drop, bytes that are
// not a JPEG) are SKIPPED and named rather than failing the request: a
// gallery's tiles are decoration, and losing every good one because of a
// single bad entry would be the wrong trade.
type sidecarBatchResult struct {
	Stored  int      `json:"stored"`
	Skipped []string `json:"skipped,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// readSidecarTar unpacks a tar of sidecars into one drop, naming each entry
// with `name`, which is what lets the thumbnail route speak slugs while the
// restore and migration routes speak archive names.
//
// Every writer goes through store.SidecarBatch, so the slug check, the JPEG
// check and the one-notification-per-batch rule are made once, in the store,
// rather than in whichever route happened to be written first.
// `maxEntry` bounds ONE entry. It is the caller's, not the store's ceiling:
// the tile routes cap a thumbnail far below what a poster may be, and the
// single-slug PUT and this batch must not disagree about what fits.
// A free function taking the store rather than a handler method: the three
// callers (thumbs, restore, migration import) live on different types now, and
// the store is all it ever needed.
func readSidecarTar(st *store.Store, w http.ResponseWriter, r *http.Request, dropID string,
	maxEntry int64, name func(hdr *tar.Header) string) {
	body, cleanup, _, err := decodeBody(w, r)
	if err != nil {
		return // decodeBody has already answered
	}
	defer cleanup()

	batch, err := st.OpenSidecars(dropID)
	if err != nil {
		writeError(w, http.StatusNotFound, "drop not found")
		return
	}
	defer batch.Close()

	var res sidecarBatchResult
	tr := tar.NewReader(io.LimitReader(body, sidecarBatchMaxBytes+1))
	seen := 0
	// One buffer for the whole stream, reassigned so the growth is kept:
	// a 2,000-tile batch must not allocate 2,000 times.
	var entry bytes.Buffer
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			res.Error = "sidecar stream ended early: " + err.Error()
			writeJSON(w, http.StatusBadRequest, res)
			return
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		seen++
		if seen > sidecarBatchMaxFiles {
			res.Error = "more entries than the per-request limit"
			writeJSON(w, http.StatusRequestEntityTooLarge, res)
			return
		}
		// The header's size is checked BEFORE the body is read, so an
		// oversized entry is skipped without ever being buffered.
		if hdr.Size > maxEntry {
			res.Skipped = append(res.Skipped, hdr.Name)
			if _, derr := io.Copy(io.Discard, tr); derr != nil {
				res.Error = "sidecar stream ended early: " + derr.Error()
				writeJSON(w, http.StatusBadRequest, res)
				return
			}
			continue
		}
		entry.Reset()
		if _, rerr := entry.ReadFrom(io.LimitReader(tr, maxEntry+1)); rerr != nil {
			res.Error = "sidecar stream ended early: " + rerr.Error()
			writeJSON(w, http.StatusBadRequest, res)
			return
		}
		if int64(entry.Len()) > maxEntry || batch.Put(name(hdr), entry.Bytes()) != nil {
			res.Skipped = append(res.Skipped, hdr.Name)
			continue
		}
		res.Stored++
	}
	writeJSON(w, http.StatusOK, res)
}

// setThumbBatch takes a tar of <slug>.jpg entries.
func (h *handler) setThumbBatch(w http.ResponseWriter, r *http.Request) {
	sh, _, ok := h.ownedDropMeta(w, r)
	if !ok {
		return
	}
	readSidecarTar(h.st, w, r, sh.ID, thumbMaxBytes, func(hdr *tar.Header) string {
		return store.ThumbSidecarName(strings.TrimSuffix(path.Base(hdr.Name), ".jpg"))
	})
}
