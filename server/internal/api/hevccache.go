package api

import (
	"io"
	"os"
	"strconv"
	"sync"

	"hyperdrop/server/internal/hevctag"
	"hyperdrop/server/internal/store"
)

// The answer is a handful of offsets per file and the scan that finds them
// reads the movie header, which is megabytes on a long recording. /view is a
// public route, so the answer is remembered rather than found again for every
// visitor and every Range window a player asks for.
//
// Bounded and dropped whole when it fills: the entries are tiny, the cost of
// a miss is one header read, and an eviction policy worth tuning would be
// more state than the thing it protects.
const hevcCacheMax = 2048

type hevcCache struct {
	mu   sync.Mutex
	offs map[string][]int64
}

// hevcOffsets answers where this file's `hev1` sample entries are, nil when
// it holds none. Keyed by CONTENT where the file has a content hash, so every
// drop hardlinking the same blob asks once; a linked file (no hash of its
// own) is keyed by where it lives and what the filesystem last said about it,
// so editing the file on the server re-scans it.
func (h *handler) hevcOffsets(sh store.Drop, rel, sha256 string, fi os.FileInfo, rs io.ReadSeeker) []int64 {
	key := sha256
	if key == "" {
		key = sh.ID + "\x00" + rel + "\x00" +
			strconv.FormatInt(fi.Size(), 10) + "\x00" +
			strconv.FormatInt(fi.ModTime().UnixNano(), 10)
	}
	h.hevc.mu.Lock()
	if offs, ok := h.hevc.offs[key]; ok {
		h.hevc.mu.Unlock()
		return offs
	}
	h.hevc.mu.Unlock()

	// Scanned outside the lock: it reads the file, and holding the one lock
	// across that would serialise every viewer of every movie.
	offs := hevctag.Offsets(rs)

	h.hevc.mu.Lock()
	defer h.hevc.mu.Unlock()
	if h.hevc.offs == nil || len(h.hevc.offs) >= hevcCacheMax {
		h.hevc.offs = make(map[string][]int64, 64)
	}
	h.hevc.offs[key] = offs
	return offs
}
