package api

import (
	"archive/tar"
	"errors"
	"io"
	"log"
	"net/http"

	"github.com/klauspost/compress/zstd"

	"hyperdrop/server/internal/store"
)

// Batched upload: many small files in ONE request, as a tar stream.
//
// The per-file PUT is bandwidth-bound for a big file and latency-bound for a
// small one — and on a distant server latency wins by a mile. Measured against
// a VPS ~0.5 s away, 765k files through a 4-worker pool is ~26 hours of pure
// round-trips no matter how fast the link is. One stream carrying 500 files
// costs one round-trip instead of 500.
//
// Deliberately NOT a replacement for the per-file PUT: a large file still goes
// on its own, because that path is resumable (offset mode) and a tar stream is
// not. Resume granularity here is the batch — a client that loses one re-reads
// the share's entries and re-sends only what's missing, which is cheap because
// a batch is bounded.
const (
	// batchMaxFiles bounds entries per request, so one caller can't hold a
	// connection (and a store lock cadence) indefinitely.
	batchMaxFiles = 2000
	// batchMaxBytes bounds the ORIGINAL (post-decompression) bytes a single
	// batch may carry. Quotas still apply per file as it commits.
	batchMaxBytes = 512 << 20
)

// uploadBatch unpacks a tar stream into the share, committing each entry
// exactly as a single-file PUT would (same store path → same hashing, dedup,
// slug minting, quota re-check).
func (h *handler) uploadBatch(w http.ResponseWriter, r *http.Request) {
	sh, _, ok := h.ownedShare(w, r)
	if !ok {
		return
	}

	body := io.Reader(r.Body)
	switch enc := r.Header.Get("Content-Encoding"); enc {
	case "", "identity":
	case "zstd":
		zr := zstdDecoders.Get().(*zstd.Decoder)
		if err := zr.Reset(r.Body); err != nil {
			zstdDecoders.Put(zr)
			writeError(w, http.StatusBadRequest, "invalid zstd stream")
			return
		}
		defer func() {
			zr.Reset(nil) // drop the request-body reference before pooling
			zstdDecoders.Put(zr)
		}()
		body = zstdBody{zr}
	default:
		writeError(w, http.StatusUnsupportedMediaType, "unsupported Content-Encoding "+enc)
		return
	}

	tr := tar.NewReader(body)
	committed := make([]fileOut, 0, 16)
	var total int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// A truncated stream (client died mid-batch) — report what landed
			// so the caller knows what not to resend.
			h.writeBatchResult(w, http.StatusBadRequest, committed,
				"batch stream ended early: "+err.Error())
			return
		}
		if hdr.Typeflag == tar.TypeDir {
			continue // directories are implied by the file paths
		}
		if hdr.Typeflag != tar.TypeReg {
			h.writeBatchResult(w, http.StatusBadRequest, committed,
				"batch may only contain regular files (got type "+string(rune(hdr.Typeflag))+" for "+hdr.Name+")")
			return
		}
		if len(committed) >= batchMaxFiles {
			h.writeBatchResult(w, http.StatusRequestEntityTooLarge, committed,
				"batch holds more than the limit of files")
			return
		}
		if total+hdr.Size > batchMaxBytes {
			h.writeBatchResult(w, http.StatusRequestEntityTooLarge, committed,
				"batch exceeds the per-request byte limit")
			return
		}
		// Path validation, hashing, dedup, quota re-check and the entry record
		// all live in the store — the same call the single-file PUT makes, so
		// a batched file is indistinguishable from an individually uploaded one.
		entry, err := h.st.AddFile(sh.ID, hdr.Name, tr, hdr.Size)
		if err != nil {
			code, msg := batchErrorStatus(err)
			h.writeBatchResult(w, code, committed, hdr.Name+": "+msg)
			return
		}
		total += entry.Size
		committed = append(committed, toFileOut(entry))
	}
	// One line per batch (not per file): low volume, and it's the only way an
	// operator can tell batched uploads from per-file ones in the logs.
	log.Printf("batch: share %s committed %d files, %d bytes", sh.ID, len(committed), total)
	h.writeBatchResult(w, http.StatusOK, committed, "")
}

// writeBatchResult always reports the files that DID commit — a partial batch
// must not look like nothing happened, or a retry would re-send everything.
func (h *handler) writeBatchResult(w http.ResponseWriter, code int, files []fileOut, errMsg string) {
	out := map[string]any{"files": files, "committed": len(files)}
	if errMsg != "" {
		out["error"] = errMsg
	}
	writeJSON(w, code, out)
}

// batchErrorStatus maps a store error to the status a batch reports, matching
// what the single-file upload path would answer.
func batchErrorStatus(err error) (int, string) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, "share not found"
	case errors.Is(err, store.ErrBadRequest):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, store.ErrQuota):
		return http.StatusInsufficientStorage, err.Error()
	case errors.Is(err, store.ErrShareTooBig):
		return http.StatusRequestEntityTooLarge, err.Error()
	case errors.Is(err, store.ErrDiskFull):
		return http.StatusRequestEntityTooLarge, err.Error()
	default:
		return http.StatusInternalServerError, err.Error()
	}
}
