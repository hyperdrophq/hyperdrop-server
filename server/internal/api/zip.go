package api

import (
	"archive/zip"
	"io"
	"log"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"hyperdrop/server/internal/dropfs"
	"hyperdrop/server/internal/dropid"
)

// zipSem caps concurrent zip streams: each one is a full-drop disk read,
// and a burst of them saturates a small VPS's disk and starves uploads.
// Waiters hold no resources and give up when their client disconnects.
// The per-owner sub-cap of 1 keeps one account's drops (however popular, or
// however deliberately hammered) from holding every slot: two different owners
// can still stream at once.
var zipSem = newFairSem(2, 1)

// zipNoZip64 is the boundary above which the zip needs zip64 records (whose
// lengths the size predictor doesn't model): any single file, or the whole
// archive, at or past 4 GiB.
const zipNoZip64 = 1<<32 - 1

// zipTotalSize predicts the exact byte length of the store-mode zip stream
// for entries by dry-running the very writer zipDrop uses with empty
// bodies (headers, descriptors and central directory have data-independent
// lengths) and adding the raw data lengths. ok=false when the archive
// would need zip64 records or 65k+ entries; callers fall back to a
// chunked stream with no declared length there.
func zipTotalSize(entries []fileView, modified time.Time) (int64, bool) {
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
// drop's name, or its ID when it has none. Shared by stored and live /zip so
// the same drop never downloads under two different names depending on
// which path happened to serve it.
func zipDownloadName(v dropView) string {
	if v.Name != "" {
		return v.Name
	}
	return v.ID
}

// zipFolderName is the archive's basename for a folder zip: the folder's own
// name, which is what the visitor clicked. Never the drop's, or every folder
// of a drop would download under one name.
func zipFolderName(dir string) string { return path.Base(dir) }

// zipFolderEntries narrows a drop's manifest to one folder and rebases the
// names inside the archive onto it, so evidence.zip holds what is IN evidence
// at its root, the same relation the whole-drop zip has to the drop, whose
// name is not a folder inside it either.
//
// ok is false when dir names no folder holding files: the same answer an
// unknown slug gets, rather than an empty archive that looks like a download
// which worked.
func zipFolderEntries(files []fileView, dir string) ([]fileView, bool) {
	prefix := dir + "/"
	out := make([]fileView, 0, len(files))
	for _, f := range files {
		rest, ok := strings.CutPrefix(f.Path, prefix)
		if !ok {
			continue
		}
		f.Path = rest
		out = append(out, f)
	}
	return out, len(out) > 0
}

// zipDrop streams the whole drop as an uncompressed zip (Store method: no
// point recompressing arbitrary user files; streaming stays CPU-cheap).
// When the archive fits without zip64 records the response carries an exact
// Content-Length, so recipients get a real progress bar.
func (h *handler) zipDrop(w http.ResponseWriter, r *http.Request) {
	noIndex(w)
	v, ok := h.loadPublicDrop(w, r)
	if !ok {
		return
	}
	// One folder of the drop instead of all of it, named the way the listing
	// page's own folder links name it. Validated exactly as /drop validates
	// the same parameter: ServeMux hands over a decoded value, so a path that
	// is not a clean relpath never reaches the manifest.
	dir := r.URL.Query().Get("dir")
	if dir != "" && !dropid.ValidRelPath(dir) {
		h.notFoundPage(w, r)
		return
	}
	// Building a whole archive for a link preview costs a full disk read and
	// a stream slot, and the bot discards it. Hand over the card instead.
	if isUnfurler(r.UserAgent()) {
		h.renderCard(w, h.dropCard(r, v))
		return
	}
	// The whole drop is about to stream: count it for the same reason
	// serveFile does, and skip the owner's own pull for the same reason
	// (see downloads).
	if !h.ownersOwnRead(r, v) {
		defer h.dl.begin(v.ID, v.Owner)()
	}
	if v.LiveDrop {
		if !h.ownersOwnRead(r, v) && h.liveDropReg.Online(v.ID) {
			h.recordVisit(v, h.visitorToken(r))
		}
		h.serveLiveDropZip(w, r, v, dir)
		return
	}
	if v.AnyPending() {
		// Can't zip what hasn't arrived: the waiting page reloads into the
		// real zip once every file has committed.
		h.renderWaiting(w, v, nil, false)
		return
	}
	if !h.ownersOwnRead(r, v) {
		h.recordVisit(v, h.visitorToken(r))
	}
	if !zipSem.acquire(r.Context(), v.Owner) {
		return // client gave up while waiting for a stream slot
	}
	defer zipSem.release(v.Owner)
	id := v.ID
	name := zipDownloadName(v)

	entries := v.Files
	if dir != "" {
		entries, ok = zipFolderEntries(entries, dir)
		if !ok {
			h.notFoundPage(w, r)
			return
		}
		name = zipFolderName(dir)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	now := time.Now()

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", dispositionHeader(false, name+".zip"))
	if !v.Linked() {
		if size, ok := zipTotalSize(entries, now); ok {
			w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		}
	}

	zw := zip.NewWriter(w)
	for _, f := range entries {
		// The entry's Path is the name INSIDE the archive, which a folder zip
		// has rebased; the bytes are always opened at the drop-relative path.
		entry := f
		entry.Path = path.Join(dir, f.Path)
		src, _, err := h.openEntry(v, entry)
		if err != nil {
			continue // half-deleted drop; skip rather than corrupt the stream
		}
		dst, err := zw.CreateHeader(&zip.FileHeader{Name: f.Path, Method: zip.Store, Modified: now})
		if err == nil {
			_, err = dropfs.CopyBuffer(dst, src) // pooled 1 MB buffer for multi-GB drops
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
