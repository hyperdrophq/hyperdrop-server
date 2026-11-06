package api

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/shareid"
)

// zipSlots decides when a zip starts: a full-share disk read that holds the share's
// file list in memory. How many run is the machine's load to decide (zipGate).
var zipSlots = newZipGate(newZipMachine().hasRoom)

// zipListBytes is what v's file list will cost a stream, known before it is read:
// its stored files, and for each linked source the most its walk can find.
func zipListBytes(v shareView) int64 {
	return int64(v.FileCount+len(v.Sources)*linked.MaxWalk) * zipListBytesPerFile
}

// zipWaiting bounds who waits for a stream: behind their own address's stream or for
// zipSlots.
var zipWaiting = newZipLine(sync.OnceValue(func() int { return zipLineLimit(ReadMemory().Limit) }))

// zipAddrs runs one zip stream per client address (addrKey: an IPv4
// address, or an IPv6 address's /64) at a time, taken before zipSlots: a
// second stream from one address waits behind its own first and holds
// nothing another address needs, so one address cannot take every place.
var zipAddrs = newKeyedLock()

// zipStallTimeout is how long one chunk of a zip stream may wait on its
// client. A stream holds its place for as long as it runs, so a
// client that stops reading (a zero TCP window, a byte a second) would
// otherwise hold the slot for good and queue every other zip behind it.
// When a chunk misses the deadline the write fails, the stream ends and the
// slot is free again.
var zipStallTimeout = 60 * time.Second

// zipStallChunk is the most one write deadline covers, so the slowest client
// a stream keeps is zipStallChunk per zipStallTimeout: about 4 KiB/s.
const zipStallChunk = 256 << 10

// zipMinRate is the slowest a zip stream may be read on average, in bytes a
// second over each zipRateWindow. A client reading just fast enough to beat
// each chunk's deadline would otherwise hold its place for hours, so
// a stream that averages less over a window ends there.
const (
	zipMinRate    = 16 << 10
	zipRateWindow = 30 * time.Second
)

// A stream old and slow enough to be holding others up gives its place to one
// waiting: it has run for zipYieldAfter, its client has taken under zipUsefulRate
// bytes a second of the time spent waiting on it, and the gate started a request
// the line was holding in its place (zipGate.handOver). No stream at a working
// connection's speed ever meets this, and none meets it unless a waiter moves
// because of it. A waiter's own speed is not known before it starts, so any waiter
// counts.
const (
	zipYieldAfter = 10 * time.Minute
)

// errZipYielded ends a stream that gave its slot to one waiting.
var errZipYielded = errors.New("zip stream gave its slot to one waiting")

// errZipTooSlow ends a stream its client read below its minimum rate.
var errZipTooSlow = errors.New("the client read the stream below its minimum rate")

// stallWriter is a stream's writer: every chunk of at most zipStallChunk
// gets a fresh write deadline, so a stream that keeps moving keeps going and
// one that stops is cut off. The deadline is armed only while a chunk is
// being written and cleared once it is, because over HTTP/2 a deadline
// that fires resets the stream even with no write pending, which would cut
// off a visitor while the source (a live share's sharer) is silent. Where
// the connection cannot take a deadline (a test recorder) the writes go
// through unbounded. With a minRate, a window of zipRateWindow or more that
// averaged less than minRate bytes a second ends the stream with
// errZipTooSlow, judged before each chunk.
type stallWriter struct {
	w       io.Writer
	rc      *http.ResponseController
	stall   time.Duration    // how long one chunk may wait on the client
	minRate float64          // bytes a second; 0 judges no rate
	now     func() time.Time // the rate's clock
	since   time.Time        // when the window began
	sent    int64            // bytes written in the window
	// yield, when set, reports whether someone took this stream's slot, which then
	// ends.
	yield   func() bool
	counted *zipStreamCounts // when set, adds every write, for zipGate's speed
	started time.Time        // when the stream began
	total   int64            // bytes written since it began
	waited  time.Duration    // time in writes since it began: what the client cost
	blocked time.Duration    // time in writes in the window
}

func newStallWriter(w io.Writer, rc *http.ResponseController, stall time.Duration, minRate int) *stallWriter {
	return &stallWriter{w: w, rc: rc, stall: stall, minRate: float64(minRate), now: time.Now, since: time.Now(), started: time.Now()}
}

func (s *stallWriter) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		if err := s.judgeRate(); err != nil {
			return n, err
		}
		if s.shouldYield() {
			return n, errZipYielded
		}
		chunk := p[:min(len(p), zipStallChunk)]
		_ = s.rc.SetWriteDeadline(time.Now().Add(s.stall))
		began := s.now()
		m, err := s.w.Write(chunk)
		spent := s.now().Sub(began)
		s.waited += spent
		s.blocked += spent
		_ = s.rc.SetWriteDeadline(time.Time{})
		n += m
		s.sent += int64(m)
		s.total += int64(m)
		if s.counted != nil {
			s.counted.sent.Add(int64(m))
			s.counted.inClientWrites.Add(int64(spent))
		}
		if err != nil {
			return n, err
		}
		p = p[m:]
	}
	return n, nil
}

// shouldYield reports whether this stream should give up its slot (zipYieldAfter).
func (s *stallWriter) shouldYield() bool {
	if s.yield == nil {
		return false
	}
	if s.now().Sub(s.started) < zipYieldAfter {
		return false
	}
	return float64(s.total) < zipUsefulRate*s.waited.Seconds() && s.yield()
}

// judgeRate closes a window once zipRateWindow has passed: errZipTooSlow
// when it averaged below minRate, otherwise a new window starts.
func (s *stallWriter) judgeRate() error {
	if s.minRate == 0 {
		return nil
	}
	now := s.now()
	elapsed := now.Sub(s.since)
	if elapsed < zipRateWindow {
		return nil
	}
	// Only the time spent waiting on the client counts: a share on a slow disk, or
	// many zips sharing one, are not a slow reader.
	if float64(s.sent) < s.minRate*s.blocked.Seconds() {
		return errZipTooSlow
	}
	s.since, s.sent, s.blocked = now, 0, 0
	return nil
}

// zipNoZip64 is the boundary above which the zip needs zip64 records (whose
// lengths the size predictor doesn't model): any single file, or the whole
// archive, at or past 4 GiB.
const zipNoZip64 = 1<<32 - 1

// zipTotalSize predicts the exact byte length of the store-mode zip stream
// for entries by dry-running the very writer zipShare uses with empty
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
// share's name, or its ID when it has none. Shared by stored and live /zip so
// the same share never downloads under two different names depending on
// which path happened to serve it.
func zipDownloadName(v shareView) string {
	if v.Name != "" {
		return v.Name
	}
	return v.ID
}

// zipFolderName is the archive's basename for a folder zip: the folder's own
// name, which is what the visitor clicked. Never the share's, or every folder
// of a share would download under one name.
func zipFolderName(dir string) string { return path.Base(dir) }

// zipFolderEntries narrows a share's manifest to one folder and rebases the
// names inside the archive onto it, so evidence.zip holds what is IN evidence
// at its root, the same relation the whole-share zip has to the share, whose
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

// zipShare streams the whole share as an uncompressed zip (Store method: no
// point recompressing arbitrary user files; streaming stays CPU-cheap).
// When the archive fits without zip64 records the response carries an exact
// Content-Length, so recipients get a real progress bar.
//
// The gate reads the row alone and the file list waits for both stream slots,
// so a request the password refuses, and every request queued for a slot, holds
// no file list however large the share: at most the slots' worth of lists are
// ever in memory at once. A request past the line's size, or past zipWaitLimit in
// it, is told the server is busy.
func (h *handler) zipShare(w http.ResponseWriter, r *http.Request) {
	noIndex(w)
	v, ok := h.loadPublicShareVia(w, r, h.viewMeta)
	if !ok {
		return
	}
	// One folder of the share instead of all of it, named the way the listing
	// page's own folder links name it. Validated exactly as /share validates
	// the same parameter: ServeMux hands over a decoded value, so a path that
	// is not a clean relpath never reaches the manifest.
	dir := r.URL.Query().Get("dir")
	if dir != "" && !shareid.ValidRelPath(dir) {
		h.notFoundPage(w, r)
		return
	}
	// Building a whole archive for a link preview costs a full disk read and
	// a stream slot, and the bot discards it. Hand over the card instead.
	if isUnfurler(r.UserAgent()) {
		card, ok := h.visibleShareVia(r, h.publicViewCapped)
		if !ok {
			h.notFoundPage(w, r)
			return
		}
		h.renderCard(w, h.shareCard(r, card))
		return
	}
	revalidate(w)
	// The whole share is about to stream: count it for the same reason
	// serveFile does, and skip the owner's own pull for the same reason
	// (see downloads).
	owned := h.bearerOwns(r, v)
	if !owned {
		defer h.dl.begin(v.ID, v.Owner)()
	}
	if v.LiveShare {
		if !owned && h.liveShareReg.Online(v.ID) {
			h.recordVisit(v, h.visitorToken(r))
		}
		h.serveLiveShareZip(w, r, v, dir)
		return
	}
	// Can't zip what hasn't arrived: the waiting page reloads into the real zip
	// once every file has committed. The row's counters answer for its stored
	// files without reading them.
	if v.FileCount > v.Committed {
		h.renderWaiting(w, v, nil, false)
		return
	}
	addr := addrKey(clientIP(r))
	leaveLine, ok := zipWaiting.enter(addr)
	if !ok {
		writeBusy(w, r)
		return
	}
	defer leaveLine()
	if !zipAddrs.acquire(r.Context(), addr) {
		return
	}
	defer zipAddrs.release(addr)
	waiting, stopWaiting := context.WithTimeout(r.Context(), zipWaitLimit)
	defer stopWaiting()
	listBytes := zipListBytes(v)
	if !zipSlots.acquire(waiting, v.Owner, listBytes) {
		busyUnlessGone(w, r)
		return
	}
	defer zipSlots.release(v.Owner, listBytes)
	leaveLine()
	// The wait can be long, so this read also answers for what changed during it.
	v, ok = h.visibleShareVia(r, h.publicView)
	if !ok {
		h.notFoundPage(w, r)
		return
	}
	if v.SourceMissing {
		h.renderUnavailable(w, r, v)
		return
	}
	if v.AnyPending() {
		h.renderWaiting(w, v, nil, false)
		return
	}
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
	if !owned {
		h.recordVisit(v, h.visitorToken(r))
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	now := time.Now()

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", dispositionHeader(false, name+".zip"))
	declared := false
	if !v.Linked() {
		if size, ok := zipTotalSize(entries, now); ok {
			w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
			declared = true
		}
	}

	rc := http.NewResponseController(w)
	// The connection outlives this response (keep-alive), so the deadline
	// the stream set must not outlive it too.
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	sw := newStallWriter(w, rc, zipStallTimeout, zipMinRate)
	sw.yield = func() bool { return zipSlots.handOver(listBytes) }
	counts, untrack := zipSlots.track()
	defer untrack()
	sw.counted = counts
	zw := zip.NewWriter(sw)
	open := h.entryOpener(v)
	defer open.Close()
	for _, f := range entries {
		// The entry's Path is the name INSIDE the archive, which a folder zip
		// has rebased; the bytes are always opened at the share-relative path.
		entry := f
		entry.Path = path.Join(dir, f.Path)
		// Each entry opens under the share's swap lock (openStored), so it
		// is one version of that file; entries opened on either side of a
		// publish's commit carry their own side's bytes.
		src, _, opened, err := open.open(entry)
		if err == nil && declared && opened.Size != f.Size {
			src.Close()
			err = fmt.Errorf("%s changed size while the stream ran", entry.Path)
		}
		if err != nil {
			// A file deleted, or committed at another size, while the stream
			// runs. Without a declared length the archive simply goes on
			// without a deleted file and carries a resized one; with one,
			// either would end the body off its Content-Length, so the stream
			// is abandoned instead and the client sees a failed download
			// rather than a damaged archive.
			if declared {
				log.Printf("zip %s: %v", id, err)
				return
			}
			continue
		}
		dst, err := zw.CreateHeader(&zip.FileHeader{Name: f.Path, Method: zip.Store, Modified: now})
		if err == nil {
			_, err = zipCopy(dst, src)
		}
		src.Close()
		if err != nil {
			// Headers are already sent; all we can do is abort the stream.
			log.Printf("zip %s: %v", id, err)
			abortSlowStream(err)
			return
		}
	}
	if err := zw.Close(); err != nil {
		log.Printf("zip %s: %v", id, err)
		abortSlowStream(err)
	}
}

// zipCopyBufs pools what a stream copies through, one chunk each: a client that stops
// reading pins its stream's buffer until the stall cuts it off, so this is the memory
// a crowd of them holds.
var zipCopyBufs = sync.Pool{New: func() any { b := make([]byte, zipStallChunk); return &b }}

// zipCopy copies src into dst through a pooled buffer. The wrappers hide WriterTo and
// ReaderFrom so io.CopyBuffer uses it.
func zipCopy(dst io.Writer, src io.Reader) (int64, error) {
	bp := zipCopyBufs.Get().(*[]byte)
	defer zipCopyBufs.Put(bp)
	return io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, *bp)
}

// abortSlowStream drops the connection of a stream ended by errZipTooSlow or
// errZipYielded. The connection itself still works, so returning would end a
// stream with no declared length as if it were complete.
func abortSlowStream(err error) {
	if errors.Is(err, errZipTooSlow) || errors.Is(err, errZipYielded) {
		panic(http.ErrAbortHandler)
	}
}
