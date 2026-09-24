package api

import (
	"archive/tar"
	"errors"
	"io"
	"log"
	"net/http"

	"hyperdrop/server/internal/metadb"
)

// Batched upload: many small files in ONE request, as a tar stream.
//
// The per-file PUT is bandwidth-bound for a big file and latency-bound for a
// small one, and on a distant server latency wins by a mile. Measured against
// a VPS ~0.5 s away, 765k files through a 4-worker pool is ~26 hours of pure
// round-trips no matter how fast the link is. One stream carrying 500 files
// costs one round-trip instead of 500.
//
// Deliberately NOT a replacement for the per-file PUT: a large file still goes
// on its own, because that path is resumable (offset mode) and a tar stream is
// not. Resume granularity here is the batch: a client that loses one re-reads
// the share's entries and re-sends only what's missing, which is cheap because
// a batch is bounded.
const (
	// batchMaxFiles bounds entries per request, so one caller can't hold a
	// connection (and a write-lock cadence) indefinitely.
	batchMaxFiles = 2000
	// batchMaxBytes bounds the ORIGINAL (post-decompression) bytes a single
	// batch may carry. Quotas still apply per file as it commits.
	batchMaxBytes = 512 << 20
)

// uploadBatch unpacks a tar stream into the share, committing each entry
// exactly as a single-file PUT would (same staging and commit path → same
// hashing, dedup, slug minting, quota re-check).
func (h *handler) uploadBatch(w http.ResponseWriter, r *http.Request) {
	v, u, ok := h.ownedShareMeta(w, r)
	if !ok {
		return
	}
	body, cleanup, _, err := decodeBody(w, r)
	if err != nil {
		return // decodeBody has already answered
	}
	defer cleanup()

	tr := tar.NewReader(body)
	committed := make([]fileOut, 0, 16)
	var total int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// A truncated stream (client died mid-batch): report what landed
			// so the caller knows what not to resend.
			h.writeBatchResult(w, http.StatusBadRequest, committed, "",
				"batch stream ended early: "+err.Error())
			return
		}
		if hdr.Typeflag == tar.TypeDir {
			continue // directories are implied by the file paths
		}
		if hdr.Typeflag != tar.TypeReg {
			h.writeBatchResult(w, http.StatusBadRequest, committed, "",
				"batch may only contain regular files (got type "+string(rune(hdr.Typeflag))+" for "+hdr.Name+")")
			return
		}
		if len(committed) >= batchMaxFiles {
			h.writeBatchResult(w, http.StatusRequestEntityTooLarge, committed, "",
				"batch holds more than the limit of files")
			return
		}
		if total+hdr.Size > batchMaxBytes {
			h.writeBatchResult(w, http.StatusRequestEntityTooLarge, committed, "",
				"batch exceeds the per-request byte limit")
			return
		}
		// A batched file takes the source's name rule exactly as a single
		// PUT does: a name the source already serves is refused, and the
		// files before it stay committed.
		if h.sourceCollides(v, hdr.Name) {
			h.writeBatchResult(w, http.StatusBadRequest, committed, "path-taken",
				hdr.Name+": a source already lists under the name "+hdr.Name)
			return
		}
		if code, msg := textShareRefusal(v, hdr.Name, false); code != "" {
			h.writeBatchResult(w, http.StatusConflict, committed, code, hdr.Name+": "+msg)
			return
		}
		// The same admission, staging and commit the single-file PUT makes,
		// so a batched file is indistinguishable from an individually
		// uploaded one. The entry is not resumable: one body, one part, one
		// commit.
		if err := h.admitBytes(u, v.ID, hdr.Name, hdr.Size); err != nil {
			status, code, msg := dbErrStatus(err)
			h.writeBatchResult(w, status, committed, code, hdr.Name+": "+msg)
			return
		}
		// A row this entry declares is this entry's to withdraw if its
		// bytes never land: a stream that dies must leave no entry nothing
		// will ever fill. A row the creation manifest declared stays.
		_, heldErr := h.db.File(v.ID, hdr.Name)
		ours := errors.Is(heldErr, metadb.ErrNotFound)
		withdraw := func() {
			if ours {
				_ = h.db.RemovePending(v.ID, hdr.Name)
			}
		}
		if _, err := h.db.DeclareFile(v.ID, hdr.Name, hdr.Size); err != nil {
			status, code, msg := dbErrStatus(err)
			h.writeBatchResult(w, status, committed, code, hdr.Name+": "+msg)
			return
		}
		n, err := h.fs.Write(v.ID, hdr.Name, io.LimitReader(tr, hdr.Size))
		if err == nil && n != hdr.Size {
			withdraw()
			h.writeBatchResult(w, http.StatusBadRequest, committed, "",
				hdr.Name+": batch entry shorter than its header")
			return
		}
		if err != nil {
			withdraw()
			status, code, msg := dbErrStatus(err)
			h.writeBatchResult(w, status, committed, code, hdr.Name+": "+msg)
			return
		}
		f, err := h.commitUpload(v.ID, hdr.Name, hdr.Size, "", false)
		if err != nil {
			withdraw()
			status, code, msg := dbErrStatus(err)
			h.writeBatchResult(w, status, committed, code, hdr.Name+": "+msg)
			return
		}
		total += f.Size
		committed = append(committed, toFileOut(fileView{File: f}))
		// v.Files is a snapshot taken before the loop started: a text share
		// holding no file yet would otherwise pass textShareRefusal on every
		// entry, this batch's own earlier commits never being reflected in
		// it. Folding each commit back in is what makes a second, distinct
		// path in the SAME batch refuse against the one this batch already
		// gave the share.
		if v.Text {
			v.Files = []fileView{{File: f}}
		}
	}
	// One line per batch (not per file): low volume, and it's the only way an
	// operator can tell batched uploads from per-file ones in the logs.
	log.Printf("batch: share %s committed %d files, %d bytes", v.ID, len(committed), total)
	h.writeBatchResult(w, http.StatusOK, committed, "", "")
}

// writeBatchResult always reports the files that DID commit, because a partial batch
// must not look like nothing happened, or a retry would re-send everything.
// code is the same machine-readable code the single-file route sends ("" when
// the failure has none): without it a quota stop on the batch path arrived as
// prose, and a client matching on prose could never work.
func (h *handler) writeBatchResult(w http.ResponseWriter, status int, files []fileOut, code, errMsg string) {
	out := map[string]any{"files": files, "committed": len(files)}
	if errMsg != "" {
		out["error"] = errMsg
	}
	if code != "" {
		out["code"] = code
	}
	writeJSON(w, status, out)
}
