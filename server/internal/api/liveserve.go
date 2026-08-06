// Package api: relaying live bytes on /v, /d and /z (server/internal/live).
// A stored share reads from a file on this box; a live share reads from a
// pipe fed by the sharer's own connected client, so the same three routes
// need a second body source with no disk underneath it at all.
package api

import (
	"fmt"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"hyperdrop/server/internal/mimetype"
	"hyperdrop/server/internal/store"
)

// liveClaimWait bounds how long a visitor's request waits for the sharer's
// client to start sending. Past it the honest answer is "not available right
// now", not a longer hang.
const liveClaimWait = 30 * time.Second

// liveETag is strong despite being built from size and mtime, which would
// normally only justify a weak tag: the sharer's own client refuses to keep
// sending when either value no longer matches what it started with (the same
// source-changed rule the zip and staging paths enforce), so two different
// bodies can never answer under one tag. That enforced rule is what makes
// If-Range resume safe with no content hash to tag with, since a live file
// is never hashed.
func liveETag(f store.FileEntry) string {
	var ns int64
	if f.CommittedAt != nil {
		ns = f.CommittedAt.UnixNano()
	}
	return `"` + strconv.FormatInt(f.Size, 10) + "-" + strconv.FormatInt(ns, 10) + `"`
}

// parseLiveRange handles the single-range form only: "bytes=a-b", "bytes=a-",
// "bytes=-n". Anything else (multi-range, unparseable) reports ok=false and
// the caller serves the whole file with 200, which RFC 7233 permits: a
// server that cannot honor a Range request is always allowed to ignore it.
func parseLiveRange(header string, size int64) (start, end int64, partial, ok bool) {
	if header == "" {
		return 0, size - 1, false, true
	}
	spec, found := strings.CutPrefix(header, "bytes=")
	if !found || strings.Contains(spec, ",") {
		return 0, size - 1, false, false
	}
	a, b, found := strings.Cut(spec, "-")
	if !found {
		return 0, size - 1, false, false
	}
	if a == "" { // suffix form: last n bytes
		n, err := strconv.ParseInt(b, 10, 64)
		if err != nil || n <= 0 {
			return 0, size - 1, false, false
		}
		if n > size {
			n = size
		}
		return size - n, size - 1, true, true
	}
	s, err := strconv.ParseInt(a, 10, 64)
	if err != nil || s < 0 || s >= size {
		return 0, size - 1, false, false
	}
	e := size - 1
	if b != "" {
		e, err = strconv.ParseInt(b, 10, 64)
		if err != nil || e < s {
			return 0, size - 1, false, false
		}
		if e > size-1 {
			e = size - 1
		}
	}
	return s, e, true, true
}

// liveOffline answers for a share whose owner's client is not connected
// right now. Retry-After names a real number so a client can back off
// sensibly instead of hammering a share that just went quiet.
func liveOffline(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "30")
	http.Error(w, "the person sharing this is offline right now, try again in a moment", http.StatusServiceUnavailable)
}

// serveLiveFile is serveStoredFile's relay twin: same headers, same
// disposition rule, but the bytes come from the sharer's client through a
// job instead of from disk. Two differences follow from that: there is
// never a negotiated content encoding (there is no stored representation to
// compress, and http.ServeContent's Range handling needs a ReadSeeker a
// pipe cannot be, so Range is parsed and applied here instead).
func (h *handler) serveLiveFile(w http.ResponseWriter, r *http.Request, sh store.Share, f store.FileEntry, inline bool) {
	if !h.liveReg.Online(sh.ID) {
		liveOffline(w)
		return
	}
	if inline && !mimetype.Viewable(f.Mime) {
		inline = false
	}
	etag := liveETag(f)
	start, end, partial, ok := parseLiveRange(r.Header.Get("Range"), f.Size)
	// If-Range: a validator that no longer matches downgrades a resume
	// attempt to the full file, exactly as it would for a stored file.
	ifRange := r.Header.Get("If-Range")
	if !ok || (partial && ifRange != "" && ifRange != etag) {
		start, end, partial = 0, f.Size-1, false
	}
	jEnd := end
	if end == f.Size-1 {
		jEnd = -1 // "to EOF" keeps the wire shape the same for a whole file
	}
	job, err := h.liveReg.NewJob(sh.ID, "file", f.Path, start, jEnd)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	body, err := job.Body(r.Context(), liveClaimWait)
	if err != nil {
		liveOffline(w)
		return
	}
	defer body.Close()
	mt := f.Mime
	if mt == "" {
		mt = "application/octet-stream"
	}
	sandboxDocument(w, mt)
	w.Header().Set("Content-Type", mt)
	w.Header().Set("Content-Disposition", dispositionHeader(inline, path.Base(f.Path)))
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("ETag", etag)
	length := end - start + 1
	w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
	if partial {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, f.Size))
		w.WriteHeader(http.StatusPartialContent)
	}
	// A short copy here is the sharer aborting (its own source changed mid
	// read, or its connection dropped). The declared Content-Length is what
	// turns that into a visible truncation on the visitor's end in every
	// client: abort rather than let a partial file look complete.
	io.Copy(w, io.LimitReader(body, length))
}

// serveLiveZip relays the whole share as one archive: exact Content-Length
// from the sharer client's own zipStreamSize prediction (the same predictor
// the CLI already trusts to declare Upload-Total for a stored zip share),
// and no ranges, matching stored /z.
func (h *handler) serveLiveZip(w http.ResponseWriter, r *http.Request, sh store.Share) {
	rec, ok := h.liveReg.Get(sh.ID)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if !h.liveReg.Online(sh.ID) {
		liveOffline(w)
		return
	}
	job, err := h.liveReg.NewJob(sh.ID, "zip", "", 0, -1)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	body, err := job.Body(r.Context(), liveClaimWait)
	if err != nil {
		liveOffline(w)
		return
	}
	defer body.Close()
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", dispositionHeader(false, zipDownloadName(sh)+".zip"))
	if rec.ZipSize > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(rec.ZipSize, 10))
	}
	io.Copy(w, body)
}
