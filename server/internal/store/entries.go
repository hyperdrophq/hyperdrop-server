package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// A share's file entries live in an append-only log, `entries.jsonl`, instead
// of inside meta.json.
//
// Why: meta.json is rewritten WHOLE (marshal + fsync) on every change, so with
// the entries inside it, committing N files cost O(N²) — measured at ~7 minutes
// of pure churn and ~94 GiB of writes for a 20k-file share, and days for a
// 765k-file one. Appending one line per commit makes that O(N).
//
// Why a log rather than one file per entry: reads stay a single sequential file
// (a listing, zip or status poll needs every entry, and 10k `open()` calls per
// request is its own problem), and a share never grows a 10k-inode directory.
//
// Format: one JSON object per line, `{"op":"put"|"del", …FileEntry}`. Later
// records supersede earlier ones for the same path, so a re-upload or a replace
// is another append. writeMeta rewrites the log from the live set, which is
// also how it gets compacted.
const entriesFileName = "entries.jsonl"

type entryOp string

const (
	entryPut entryOp = "put"
	entryDel entryOp = "del"
)

type entryRecord struct {
	Op entryOp `json:"op"`
	FileEntry
}

func (s *Store) entriesPath(id string) string {
	return filepath.Join(s.shareDir(id), entriesFileName)
}

// appendEntry adds ONE record to the log and fsyncs it — the O(1) commit path.
func (s *Store) appendEntry(id string, rec entryRecord) error {
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	f, err := os.OpenFile(s.entriesPath(id), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(line); err != nil {
		f.Close()
		return err
	}
	// Without the fsync a power loss can leave the bytes on disk but the
	// entry invisible — the same guarantee writeFileSync gives meta.json.
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// writeEntries rewrites the whole log from files (tmp + fsync + rename). This
// is how the log is created and compacted; callers that already hold the full
// set use it instead of appending.
func (s *Store) writeEntries(id string, files []FileEntry) error {
	var buf []byte
	for _, f := range files {
		line, err := json.Marshal(entryRecord{Op: entryPut, FileEntry: f})
		if err != nil {
			return err
		}
		buf = append(buf, line...)
		buf = append(buf, '\n')
	}
	return writeFileSync(s.entriesPath(id), buf)
}

// readEntries replays the log into the live entry set: later records win for a
// given path, "del" drops it, and first-appearance order is preserved (matching
// how entries used to accumulate in meta.json).
//
// A crash mid-append can leave a partial final line; it's ignored rather than
// failing the whole share — the client re-uploads that file, and the bytes are
// only ever committed after the record lands.
func (s *Store) readEntries(id string) ([]FileEntry, error) {
	f, err := os.Open(s.entriesPath(id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fs.ErrNotExist
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Every listing, zip, status poll and upload commit replays this file, so
	// the log's size is the one good estimate of how many entries to expect —
	// growing the slice from nil re-copied it log₂(n) times per read.
	est := 0
	if fi, err := f.Stat(); err == nil {
		est = min(int(fi.Size()/entrySizeEstimate), maxPreallocEntries)
	}
	out := make([]FileEntry, 0, est)
	live := make([]bool, 0, est)
	at := make(map[string]int, est) // path → index in out

	sc := bufio.NewScanner(f)
	// A single entry is small, but a long path plus a hash can exceed the
	// default 64 KiB token limit on pathological input. The buffer is pooled:
	// allocating 64 KiB per read is real GC pressure on a 0.5 GB VPS when a
	// big share is read once per committed file.
	buf := scanBufs.Get().(*[]byte)
	defer scanBufs.Put(buf)
	sc.Buffer(*buf, 1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec entryRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			// Torn trailing write (or a line from a newer format): stop here
			// rather than guessing — everything before it is intact.
			break
		}
		// The log is bytes on disk, and every consumer joins rec.Path onto a
		// directory. Rejecting here covers listing, zip and delete at once,
		// rather than trusting each to re-validate.
		if !ValidRelPath(rec.Path) {
			continue
		}
		switch rec.Op {
		case entryDel:
			// Tombstone, compacted once at the end: splicing the slice AND
			// re-indexing the whole map per delete made a replay quadratic in
			// the number of deletes.
			if i, ok := at[rec.Path]; ok {
				live[i] = false
				delete(at, rec.Path)
			}
		default: // put (also the zero value, for forward tolerance)
			if i, ok := at[rec.Path]; ok {
				out[i] = rec.FileEntry
				continue
			}
			at[rec.Path] = len(out)
			out = append(out, rec.FileEntry)
			live = append(live, true)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	// A path deleted and re-put lands at the END, exactly as the splice left
	// it — the re-put appends because the delete dropped it from `at`.
	kept := out[:0]
	for i, e := range out {
		if live[i] {
			kept = append(kept, e)
		}
	}
	return kept, nil
}

// cappedEntries is what a streaming capped read yields: a fully-decoded
// window plus whole-share aggregates gathered per line.
type cappedEntries struct {
	files     []FileEntry
	count     int
	bytes     int64
	truncated bool
}

// readEntriesCapped streams a COMPACT log (see Share.EntriesCompact): a
// window of maxFiles valid records is decoded whole, every valid record is
// counted and summed, and peak live memory is O(maxFiles) however long the
// log is. Skipped lines, torn-line handling and ValidRelPath filtering match
// readEntries exactly, so on a genuinely compact log the window equals the
// matching end of the full replay.
//
// newest picks WHICH end: false keeps the first maxFiles (the listing order a
// published share is read in), true keeps the last (a receive link, where the
// interesting entries are the ones that just arrived). The newest window
// decodes every record rather than probing three fields, which is the price
// of a tail: it is paid only by receive links, and memory stays O(maxFiles)
// because entries beyond the window are evicted as they are passed.
//
// ok=false means the invariant could not be trusted: a del record, or a
// record whose path collides with one already in the window (the collisions
// an O(maxFiles) set can see; the flag's writers are what rule out the
// rest). The caller falls back to the full replay, so a lying flag costs
// performance, never correctness of the window.
func (s *Store) readEntriesCapped(id string, maxFiles int, newest bool) (cappedEntries, bool, error) {
	f, err := os.Open(s.entriesPath(id))
	if errors.Is(err, fs.ErrNotExist) {
		return cappedEntries{}, false, fs.ErrNotExist
	}
	if err != nil {
		return cappedEntries{}, false, err
	}
	defer f.Close()

	var ce cappedEntries
	seen := make(map[string]struct{}, maxFiles)
	sc := bufio.NewScanner(f)
	buf := scanBufs.Get().(*[]byte)
	defer scanBufs.Put(buf)
	sc.Buffer(*buf, 1024*1024)
	// Hoisted out of the loop: its address escapes into Unmarshal, so a
	// per-iteration declaration is a per-line heap allocation. Reset each
	// use - Unmarshal leaves fields absent from the line untouched.
	var probe struct {
		Op   entryOp `json:"op"`
		Path string  `json:"path"`
		Size int64   `json:"size"`
	}
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		if newest {
			// Every record is decoded, and the window slides: the oldest is
			// dropped (and leaves the collision set with it) once a newer one
			// arrives, so the ring holds the last maxFiles and nothing more.
			var rec entryRecord
			if err := json.Unmarshal(line, &rec); err != nil {
				break // torn trailing write: the replay stops here too
			}
			if !ValidRelPath(rec.Path) {
				continue
			}
			if rec.Op == entryDel {
				return cappedEntries{}, false, nil
			}
			if _, dup := seen[rec.Path]; dup {
				return cappedEntries{}, false, nil
			}
			seen[rec.Path] = struct{}{}
			ce.files = append(ce.files, rec.FileEntry)
			if len(ce.files) > maxFiles {
				delete(seen, ce.files[0].Path)
				ce.files = ce.files[1:]
			}
			ce.count++
			ce.bytes += rec.Size
			continue
		}
		if len(ce.files) < maxFiles {
			var rec entryRecord
			if err := json.Unmarshal(line, &rec); err != nil {
				break // torn trailing write: the replay stops here too
			}
			if !ValidRelPath(rec.Path) {
				continue
			}
			if rec.Op == entryDel {
				return cappedEntries{}, false, nil
			}
			if _, dup := seen[rec.Path]; dup {
				return cappedEntries{}, false, nil
			}
			seen[rec.Path] = struct{}{}
			ce.files = append(ce.files, rec.FileEntry)
			ce.count++
			ce.bytes += rec.Size
			continue
		}
		// Past the window only the aggregates are needed; decoding three
		// fields instead of a FileEntry is what keeps the tail cheap.
		probe.Op, probe.Path, probe.Size = "", "", 0
		if err := json.Unmarshal(line, &probe); err != nil {
			break
		}
		if !ValidRelPath(probe.Path) {
			continue
		}
		if probe.Op == entryDel {
			return cappedEntries{}, false, nil
		}
		if _, hit := seen[probe.Path]; hit {
			return cappedEntries{}, false, nil
		}
		ce.count++
		ce.bytes += probe.Size
	}
	if err := sc.Err(); err != nil {
		return cappedEntries{}, false, err
	}
	ce.truncated = ce.count > len(ce.files)
	return ce, true, nil
}

const (
	// entrySizeEstimate is a rough bytes-per-line figure for sizing the replay
	// slice: a path, a hash, a size and a mime type. Over-estimating wastes a
	// little capacity, under-estimating costs a regrow — neither is fatal.
	entrySizeEstimate = 200
	// maxPreallocEntries caps the guess so a corrupt or absurd log size cannot
	// make one read allocate unboundedly.
	maxPreallocEntries = 1 << 20
)

// scanBufs pools the entry-log scanner buffers (see readEntries).
var scanBufs = sync.Pool{New: func() any {
	b := make([]byte, 0, 64*1024)
	return &b
}}
