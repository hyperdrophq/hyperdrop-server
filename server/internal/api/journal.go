package api

import (
	"strconv"
	"strings"
	"sync"
)

// journalCapacity bounds the change journal: a fixed ring, about 0.5 MB,
// independent of how many shares exist. A client whose cursor falls off the
// tail re-walks the full listing once, so eviction costs correctness nothing.
const journalCapacity = 8192

// changeJournal records which share changed, in order, so /api/shares/changes
// can answer "what changed since this cursor" without re-listing. Nothing is
// on disk: the cursor carries the tracker's per-boot instance id, so a restart
// invalidates every client's cursor and each re-walks once.
type changeJournal struct {
	instance string

	mu      sync.Mutex
	entries []journalEntry // ring, oldest first
	head    uint64         // seq of the newest entry; 0 = never recorded
}

type journalEntry struct {
	seq     uint64
	owner   string
	shareID string
	deleted bool
}

type changeBatch struct {
	entries []journalEntry
	next    string
	more    bool
	reset   bool
}

func newChangeJournal(instance string) *changeJournal {
	return &changeJournal{instance: instance}
}

// Record appends one change. A change whose share and verdict match the
// newest entry is skipped: recordFile fires once per COMMITTED FILE, and a
// 20,000-file upload must not flush the ring.
func (j *changeJournal) Record(owner, id string, deleted bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if n := len(j.entries); n > 0 {
		last := j.entries[n-1]
		if last.shareID == id && last.owner == owner && last.deleted == deleted {
			return
		}
	}
	j.head++
	j.entries = append(j.entries, journalEntry{seq: j.head, owner: owner, shareID: id, deleted: deleted})
	if len(j.entries) > journalCapacity {
		j.entries = j.entries[len(j.entries)-journalCapacity:]
	}
}

// Since answers the changes after cursor for one caller, deduped to the
// newest entry per share, capped at limit.
//
// The returned cursor is the last entry actually included when the batch was
// capped, and the newest SCANNED seq when the scan completed: entries the
// owner filter excluded are not this caller's changes, so skipping them loses
// nothing, and never returning a seq past an unreported matching entry is the
// rule that keeps a change from being lost for good (same contract as the
// watch tracker's Wait).
func (j *changeJournal) Since(cursor, owner string, admin bool, limit int) changeBatch {
	j.mu.Lock()
	defer j.mu.Unlock()
	since, ok := j.parse(cursor)
	if !ok || (len(j.entries) > 0 && since+1 < j.entries[0].seq) || (len(j.entries) == 0 && since < j.head) {
		return changeBatch{reset: true, next: j.cursorLocked(j.head)}
	}
	// Newest verdict per share wins; a second pass keeps journal order.
	newest := map[string]uint64{}
	for _, e := range j.entries {
		if e.seq <= since || (!admin && e.owner != owner) {
			continue
		}
		newest[e.shareID] = e.seq
	}
	var out []journalEntry
	scanned := since
	for _, e := range j.entries {
		if e.seq <= since {
			continue
		}
		if len(out) == limit {
			return changeBatch{entries: out, next: j.cursorLocked(scanned), more: true}
		}
		scanned = e.seq
		if (!admin && e.owner != owner) || newest[e.shareID] != e.seq {
			continue
		}
		out = append(out, e)
	}
	return changeBatch{entries: out, next: j.cursorLocked(j.head)}
}

func (j *changeJournal) cursorLocked(seq uint64) string {
	return j.instance + ":" + strconv.FormatUint(seq, 10)
}

// parse accepts only this instance's cursors; anything else means the client
// must re-walk.
func (j *changeJournal) parse(cursor string) (uint64, bool) {
	inst, num, found := strings.Cut(cursor, ":")
	if !found || inst != j.instance {
		return 0, false
	}
	seq, err := strconv.ParseUint(num, 10, 64)
	if err != nil {
		return 0, false
	}
	return seq, true
}
