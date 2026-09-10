package api

import (
	"archive/zip"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"time"

	"hyperdrop/server/internal/store"
)

// zipSem caps concurrent zip streams — each one is a full-share disk read,
// and a burst of them saturates a small VPS's disk and starves uploads.
// Waiters hold no resources and give up when their client disconnects.
// The per-owner sub-cap of 1 keeps one account's shares (however popular, or
// however deliberately hammered) from holding every slot: two different owners
// can still stream at once.
var zipSem = newFairSem(2, 1)

// zipNoZip64 is the boundary above which the zip needs zip64 records (whose
// lengths the size predictor doesn't model): any single file, or the whole
// archive, at or past 4 GiB.
const zipNoZip64 = 1<<32 - 1

// zipTotalSize predicts the exact byte length of the store-mode zip stream
// for entries by dry-running the very writer zipShare uses with empty
// bodies (headers, descriptors and central directory have data-independent
// lengths) and adding the raw data lengths. ok=false when the archive
// would need zip64 records or 65k+ entries — callers fall back to a
// chunked stream with no declared length there.
func zipTotalSize(entries []store.FileEntry, modified time.Time) (int64, bool) {
	if len(entries) >= 0xFFFF {
		return 0, false
	}
	var data int64
	for _, f := range entries {
		if f.Size >= zipNoZip64 {
			return 0, false
		}
		data += f.Size
	}
	cw := &countingWriter{}
	zw := zip.NewWriter(cw)
	for _, f := range entries {
		if _, err := zw.CreateHeader(&zip.FileHeader{Name: f.Path, Method: zip.Store, Modified: modified}); err != nil {
			return 0, false
		}
	}
	if err := zw.Close(); err != nil {
		return 0, false
	}
	total := cw.n + data
	if total >= zipNoZip64 {
		return 0, false
	}
	return total, true
}

type countingWriter struct{ n int64 }

func (c *countingWriter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

var _ io.Writer = (*countingWriter)(nil)

// zipDownloadName is the archive's basename before the .zip suffix: the
// share's name, or its ID when it has none. Shared by stored and live /zip so
// the same share never downloads under two different names depending on
// which path happened to serve it.
func zipDownloadName(sh store.Share) string {
	if sh.Name != "" {
		return sh.Name
	}
	return sh.ID
}

// zipShare streams the whole share as an uncompressed zip (Store method —
// no point recompressing arbitrary user files; streaming stays CPU-cheap).
// When the archive fits without zip64 records the response carries an exact
// Content-Length, so recipients get a real progress bar.
func (h *handler) zipShare(w http.ResponseWriter, r *http.Request) {
	noIndex(w)
	sh, ok := h.loadPublicShare(w, r)
	if !ok {
		return
	}
	// Building a whole archive for a link preview costs a full disk read and
	// a stream slot, and the bot discards it. Hand over the card instead.
	if isUnfurler(r.UserAgent()) {
		h.renderCard(w, h.shareCard(r, sh))
		return
	}
	// The whole share is about to stream: count it for the same reason
	// serveFile does, and skip the owner's own pull for the same reason
	// (see downloads).
	if !h.ownersOwnRead(r, sh) {
		defer h.dl.begin(sh.ID, sh.Owner)()
	}
	if sh.Stream {
		h.serveStreamZip(w, r, sh)
		return
	}
	if sh.AnyPending() {
		// Can't zip what hasn't arrived: the waiting page reloads into the
		// real zip once every file has committed.
		h.renderWaiting(w, sh, nil, false)
		return
	}
	if !zipSem.acquire(r.Context(), sh.Owner) {
		return // client gave up while waiting for a stream slot
	}
	defer zipSem.release(sh.Owner)
	id := sh.ID
	name := zipDownloadName(sh)

	entries := sh.Files
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	now := time.Now()

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", dispositionHeader(false, name+".zip"))
	if !sh.Linked() {
		if size, ok := zipTotalSize(entries, now); ok {
			w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		}
	}

	zw := zip.NewWriter(w)
	for _, f := range entries {
		src, _, err := h.openShareFile(sh, f.Path)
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
