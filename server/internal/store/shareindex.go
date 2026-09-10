package store

// The share listing index: one small in-memory row per share, so listing,
// scoping and sweeping never rescan the whole shares tree. Built once at
// startup (BuildIndexes, one parallel pass) and maintained at the two choke
// points every mutation funnels through - noteShareMeta and dropShare.
//
// The index holds sort/filter fields only. A listing page still reads its
// shares from disk, so a returned share is always the full, current record;
// the index just decides WHICH handful of the N shares to read.
//
// Its size IS the server's share ceiling (see indexbudget.go), so the row is
// packed deliberately and TestIndexRowCostStaysUnderBudget pins the result:
//
//   - the per-share owner-usage data lives in the row, not in two more maps
//     keyed by the same share id (that pair cost more than the row did),
//   - times are int64 unix seconds, not time.Time (24 bytes each, for a
//     *time.Location nothing here reads),
//   - the owner is an index into a table, so a single-user server stores its
//     one username once rather than once per share,
//   - expiry and scheduled-change times live in side maps holding only the
//     shares that HAVE one, which is also what turns the sweeps from
//     O(all shares) into O(shares with an expiry).

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// listRow is the in-memory listing row, field-ordered to pack into 64 bytes.
// createdAt is the sort key; it is immutable in the API, so in-place updates
// never disorder the sorted slice (a rewrite marks it dirty instead).
type listRow struct {
	id        string // backing array shared with the map key
	name      string // needed for the ?q= substring filter
	createdAt int64  // unix seconds, the sort key
	bytes     int64  // committed (non-pending) bytes
	committed int32  // committed file count
	files     int32  // total file count including pending
	pos       int32  // this row's slot in sorted, so a drop needs no scan
	// owner packs the shareIndex.owners index with the receive flag in the
	// top bit (see packOwnerRow): the row is exactly 64 bytes without it,
	// and a bare bool pads it to 72, which the per-share memory budget
	// (TestIndexRowCostStaysUnderBudget) rightly refuses. Read through
	// ownerIdx/isReceive, never directly.
	owner uint32
}

// receiveRowBit marks a request row inside listRow.owner. Owner indexes are
// interned usernames, so they can never approach 1<<31.
const receiveRowBit uint32 = 1 << 31

func packOwnerRow(idx uint32, receive bool) uint32 {
	if receive {
		return idx | receiveRowBit
	}
	return idx
}

func (r *listRow) ownerIdx() uint32 { return r.owner &^ receiveRowBit }
func (r *listRow) isReceive() bool  { return r.owner&receiveRowBit != 0 }

type shareIndex struct {
	mu   sync.Mutex
	rows map[string]*listRow
	// sorted holds rows OLDEST-FIRST, so a newly created share - newest by
	// construction - appends in O(1). Readers walk it backwards. Dropped
	// rows leave a nil tombstone; compaction runs when a quarter are dead.
	sorted []*listRow
	dead   int
	dirty  bool
	// newest is the createdAt of the last row appended, so an out-of-order
	// insert (a migration import, a backdating test) can be spotted and
	// answered with a re-sort instead of silently disordering the listing.
	newest int64

	// owners interns usernames; rows hold an index into it. Append-only: a
	// removed user's slot is simply never reused, which costs one string.
	owners   []string
	ownerIdx map[string]uint32

	// expiring and due hold ONLY the shares that have an expiry or a
	// scheduled change, which on a real volume is a small minority.
	expiring map[string]int64
	due      map[string]int64

	// max bounds the row count (0 = unbounded) and evicted counts the rows
	// dropped for want of budget. evicted > 0 is the degraded state: the
	// listing is a window onto the volume, not all of it.
	max     int
	evicted int
}

func (ix *shareIndex) initLocked() {
	ix.rows = map[string]*listRow{}
	ix.sorted, ix.dead, ix.dirty, ix.newest = nil, 0, true, 0
	ix.owners, ix.ownerIdx = nil, map[string]uint32{}
	ix.expiring, ix.due = map[string]int64{}, map[string]int64{}
	ix.evicted = 0
}

// adoptLocked takes over src's contents wholesale - what BuildIndexes swaps
// in once its fresh index is complete. Field by field rather than a struct
// assignment, because the mutex must stay this index's own. Caller holds
// ix.mu; src must be exclusively the caller's.
func (ix *shareIndex) adoptLocked(src *shareIndex) {
	ix.rows, ix.sorted, ix.dead = src.rows, src.sorted, src.dead
	ix.dirty, ix.newest = src.dirty, src.newest
	ix.owners, ix.ownerIdx = src.owners, src.ownerIdx
	ix.expiring, ix.due = src.expiring, src.due
	ix.max, ix.evicted = src.max, src.evicted
}

// ownerID interns a username. Caller holds ix.mu.
func (ix *shareIndex) ownerID(name string) uint32 {
	if ix.ownerIdx == nil {
		ix.ownerIdx = map[string]uint32{}
	}
	if id, ok := ix.ownerIdx[name]; ok {
		return id
	}
	id := uint32(len(ix.owners))
	ix.owners = append(ix.owners, name)
	ix.ownerIdx[name] = id
	return id
}

// ownerName is ownerID's inverse. Caller holds ix.mu.
func (ix *shareIndex) ownerName(id uint32) string {
	if int(id) < len(ix.owners) {
		return ix.owners[id]
	}
	return ""
}

func unixOrZero(t *time.Time) int64 {
	if t == nil || t.IsZero() {
		return 0
	}
	return t.Unix()
}

// shareRow is the index view of a share, computed outside the lock.
type shareRow struct {
	id, owner, name  string
	createdAt        int64
	expiresAt, due   int64
	bytes            int64
	committed, files int32
	receive          bool
}

func rowFor(sh Share) shareRow {
	// Linked entries live on the server's disk outside the store, so they
	// contribute no bytes and no file count to their owner's usage; only
	// stored (uploaded) files do. The log holds those alone, and a filled
	// list marks the rest.
	var bytes int64
	var committed int32
	for _, f := range sh.Files {
		if f.Linked {
			continue
		}
		if !f.Pending {
			committed++
			bytes += f.Size
		}
	}
	return metaRow(sh, bytes, committed, int32(len(sh.Files)))
}

// metaRow builds the index row from share-level fields plus caller-known
// file aggregates; sh.Files is never consulted. The commit path uses it
// directly - the rowFor walk is exactly what a commit must not pay.
func metaRow(sh Share, bytes int64, committed, files int32) shareRow {
	r := shareRow{id: sh.ID, owner: sh.Owner, name: sh.Name,
		createdAt: sh.CreatedAt.Unix(), expiresAt: unixOrZero(sh.ExpiresAt),
		bytes: bytes, committed: committed, files: files, receive: sh.Receive}
	if r.owner == "" {
		r.owner = "admin"
	}
	for _, p := range sh.Pending {
		if at := p.ApplyAt.Unix(); r.due == 0 || at < r.due {
			r.due = at
		}
	}
	return r
}

// upsert folds a share into the index. prevBytes/prevOwner report what the
// row held before (known=false for a share the index did not have), so the
// caller can keep the per-owner aggregates in step without a second map.
func (ix *shareIndex) upsert(r shareRow) (prevBytes int64, prevOwner string, known bool) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.rows == nil {
		ix.initLocked()
	}
	if row, ok := ix.rows[r.id]; ok {
		ix.sideLocked(r)
		prevBytes, prevOwner, known = row.bytes, ix.ownerName(row.ownerIdx()), true
		if row.createdAt != r.createdAt {
			// Nothing in the API rewrites createdAt, but writeMeta is free to
			// (tests do), and a stale sort key would misplace the row forever.
			row.createdAt, ix.dirty = r.createdAt, true
		}
		row.name, row.bytes = r.name, r.bytes
		row.committed, row.files = r.committed, r.files
		row.owner = packOwnerRow(ix.ownerID(r.owner), r.receive)
		return prevBytes, prevOwner, true
	}

	if ix.max > 0 && len(ix.rows) >= ix.max {
		// Full. Keep the NEWEST max shares: the boot scan reads in directory
		// order, so the row arriving now may well be newer than one already
		// held. Refusing the new row without comparing would make the window
		// depend on readdir order rather than on recency.
		oldest := ix.oldestLocked()
		if oldest == nil || r.createdAt <= oldest.createdAt {
			// Refused: the share gets no row, so it must get no side-map entry
			// either. A due entry would send ApplyDuePending through Get ->
			// writeMeta -> back into this same refusal, and with no row to diff
			// against the owner's bytes would be counted a second time and
			// evicted incremented again - a quota that reports more used than
			// exists, and a CountShares+OverCapacity sum that never lets
			// RestoreIndexIfRoom recover. Degraded mode is read-and-delete-only,
			// so the scheduled change simply waits for the index to recover;
			// the expiry sweep already falls back to a directory scan there.
			delete(ix.expiring, r.id)
			delete(ix.due, r.id)
			ix.evicted++
			return 0, "", false
		}
		ix.removeLocked(oldest)
		ix.evicted++
	}

	ix.sideLocked(r)
	row := &listRow{id: r.id, name: r.name, createdAt: r.createdAt,
		bytes: r.bytes, committed: r.committed, files: r.files,
		owner: packOwnerRow(ix.ownerID(r.owner), r.receive),
		pos:   int32(len(ix.sorted))}
	ix.rows[r.id] = row
	ix.sorted = append(ix.sorted, row)
	if r.createdAt < ix.newest {
		// Out of order (import, backdating test): the append keeps the row
		// reachable, the re-sort puts it where it belongs.
		ix.dirty = true
	} else {
		ix.newest = r.createdAt
	}
	return 0, "", false
}

// sideLocked keeps the expiry/due side maps in step with a row.
func (ix *shareIndex) sideLocked(r shareRow) {
	if r.expiresAt != 0 {
		ix.expiring[r.id] = r.expiresAt
	} else {
		delete(ix.expiring, r.id)
	}
	if r.due != 0 {
		ix.due[r.id] = r.due
	} else {
		delete(ix.due, r.id)
	}
}

// oldestLocked returns the oldest live row, or nil when the index is empty.
func (ix *shareIndex) oldestLocked() *listRow {
	if ix.dirty {
		ix.sortLocked()
	}
	for _, row := range ix.sorted {
		if row != nil {
			return row
		}
	}
	return nil
}

// removeLocked drops a row from both the map and the sorted slice.
func (ix *shareIndex) removeLocked(row *listRow) {
	delete(ix.rows, row.id)
	delete(ix.expiring, row.id)
	delete(ix.due, row.id)
	if int(row.pos) < len(ix.sorted) && ix.sorted[row.pos] == row {
		ix.sorted[row.pos] = nil
		ix.dead++
	} else {
		// pos out of step (only reachable if a sort raced a drop): fall back
		// to the scan rather than leaving a live pointer in the slice.
		for i, r := range ix.sorted {
			if r == row {
				ix.sorted[i] = nil
				ix.dead++
				break
			}
		}
	}
	if ix.dead > len(ix.sorted)/4 {
		ix.compactLocked()
	}
}

// drop removes a share, reporting what its row held so the caller can
// correct the per-owner aggregates. known=false for a share the index did
// not hold, which in degraded mode is any of the evicted ones.
func (ix *shareIndex) drop(id string) (bytes int64, owner string, known bool) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	row, ok := ix.rows[id]
	if !ok {
		delete(ix.expiring, id)
		delete(ix.due, id)
		// The share had no row, so it was one of the ones the index could not
		// hold: one fewer share is now missing. Deleting an INDEXED share
		// must not decrement - the same rows stay missing - or a still
		// incomplete index would report itself healthy.
		if ix.evicted > 0 {
			ix.evicted--
		}
		return 0, "", false
	}
	bytes, owner = row.bytes, ix.ownerName(row.ownerIdx())
	ix.removeLocked(row)
	return bytes, owner, true
}

// compactLocked squeezes the tombstones out of sorted and refreshes pos.
func (ix *shareIndex) compactLocked() {
	live := ix.sorted[:0]
	for _, row := range ix.sorted {
		if row != nil {
			row.pos = int32(len(live))
			live = append(live, row)
		}
	}
	// Release the tail so the backing array can shrink on the next append.
	for i := len(live); i < len(ix.sorted); i++ {
		ix.sorted[i] = nil
	}
	ix.sorted, ix.dead = live, 0
}

// sortLocked restores oldest-first order and drops tombstones.
func (ix *shareIndex) sortLocked() {
	live := ix.sorted[:0]
	for _, row := range ix.sorted {
		if row != nil {
			live = append(live, row)
		}
	}
	for i := len(live); i < len(ix.sorted); i++ {
		ix.sorted[i] = nil
	}
	ix.sorted, ix.dead = live, 0
	sort.Slice(ix.sorted, func(i, j int) bool {
		a, b := ix.sorted[i], ix.sorted[j]
		if a.createdAt != b.createdAt {
			return a.createdAt < b.createdAt // oldest first
		}
		return a.id > b.id // newest-first readers see ascending id on ties
	})
	for i, row := range ix.sorted {
		row.pos = int32(i)
	}
	if n := len(ix.sorted); n > 0 {
		ix.newest = ix.sorted[n-1].createdAt
	} else {
		ix.newest = 0
	}
	ix.dirty = false
}

// eachNewest walks live rows newest-first, stopping when fn returns false.
// Caller must hold ix.mu.
func (ix *shareIndex) eachNewest(fn func(*listRow) bool) {
	if ix.dirty {
		ix.sortLocked()
	}
	for i := len(ix.sorted) - 1; i >= 0; i-- {
		if row := ix.sorted[i]; row != nil {
			if !fn(row) {
				return
			}
		}
	}
}

// sortedLocked exists for the cost benchmark, which has to pay for the
// sorted slice to measure the index honestly.
func (ix *shareIndex) sortedLocked() []*listRow {
	if ix.dirty {
		ix.sortLocked()
	}
	return ix.sorted
}

// ListQuery scopes and windows a listing. Zero value = everything.
type ListQuery struct {
	Owner string // "" = all owners
	// Name is a case-insensitive substring match on the share name; "" = all.
	Name   string
	Offset int
	Limit  int // <= 0 = no limit
	// MaxFiles caps the file entries carried by EACH returned share; 0 =
	// uncapped. A share past the cap reports its true FileCount and TotalSize
	// with FilesTruncated set - see GetCapped.
	MaxFiles int
	// MaxPageFiles stops the page once this many file entries have been
	// gathered across all its shares; 0 = no budget. Bounds a page of many
	// medium shares, which the per-share cap alone does not.
	MaxPageFiles int
	// Kind scopes the listing: "" = ordinary shares only (a request is not
	// a share to any listing consumer), KindReceive = requests only.
	Kind string
}

// KindReceive is ListQuery.Kind for requests (Share.Receive containers).
const KindReceive = "receive"

func (ix *shareIndex) matches(row *listRow, q ListQuery, nameLower string) bool {
	if q.Owner != "" && ix.ownerName(row.ownerIdx()) != q.Owner {
		return false
	}
	if row.isReceive() != (q.Kind == KindReceive) {
		return false
	}
	if nameLower != "" && !strings.Contains(strings.ToLower(row.name), nameLower) {
		return false
	}
	return true
}

// ListPage returns one window of the caller's listing, newest first, plus the
// total number of shares matching the query. Only the window's shares are
// read from disk; a share that fails to read (deleted underneath us, corrupt)
// is skipped, exactly like List always did.
//
// The page is bounded in FILES as well as in shares: without that, 500 rows
// over 20,000-file shares builds ten million file entries for one response.
func (s *Store) ListPage(q ListQuery) ([]Share, int, error) {
	nameLower := strings.ToLower(q.Name)
	ix := &s.index
	ix.mu.Lock()
	total, files := 0, 0
	var ids []string
	ix.eachNewest(func(row *listRow) bool {
		if !ix.matches(row, q, nameLower) {
			return true
		}
		wanted := total >= q.Offset && (q.Limit <= 0 || len(ids) < q.Limit)
		if wanted && (q.MaxPageFiles <= 0 || files == 0 || files < q.MaxPageFiles) {
			ids = append(ids, row.id)
			n := int(row.files)
			if q.MaxFiles > 0 && n > q.MaxFiles {
				n = q.MaxFiles
			}
			files += n
		}
		total++
		return true
	})
	ix.mu.Unlock()
	return s.readShares(ids, q.MaxFiles), total, nil
}

// readShares reads ids from disk in parallel, preserving order and skipping
// failures. Reads go through Get so a due scheduled change is applied exactly
// as a direct GET of that share would.
func (s *Store) readShares(ids []string, maxFiles int) []Share {
	out := make([]Share, len(ids))
	ok := make([]bool, len(ids))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < listReadParallelism; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if sh, err := s.GetCapped(ids[i], maxFiles); err == nil {
					out[i], ok[i] = sh, true
				}
			}
		}()
	}
	for i := range ids {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	shares := make([]Share, 0, len(ids))
	for i := range out {
		if ok[i] {
			shares = append(shares, out[i])
		}
	}
	return shares
}

// listReadParallelism bounds concurrent share reads for a listing page and
// the boot index build. I/O-bound: measured on a 100k-share volume, 8 workers
// give ~7x over serial and 32 give ~9x; past that it is flat.
const listReadParallelism = 16

// CountShares reports how many shares the index holds. In degraded mode this
// is the WINDOW, not the volume: OverCapacity reports the difference.
func (s *Store) CountShares() int {
	s.index.mu.Lock()
	defer s.index.mu.Unlock()
	return len(s.index.rows)
}

// IDsOwnedBy returns the ids of every share belonging to owner.
func (s *Store) IDsOwnedBy(owner string) []string {
	s.index.mu.Lock()
	defer s.index.mu.Unlock()
	var ids []string
	for id, row := range s.index.rows {
		if s.index.ownerName(row.ownerIdx()) == owner {
			ids = append(ids, id)
		}
	}
	return ids
}

// expiredIDs returns shares whose expiry has passed, per the index. It walks
// only the shares that HAVE an expiry, so a volume of never-expiring shares
// costs the sweep nothing.
func (s *Store) expiredIDs(now time.Time) []string {
	s.index.mu.Lock()
	defer s.index.mu.Unlock()
	cutoff := now.Unix()
	var ids []string
	for id, at := range s.index.expiring {
		if cutoff > at {
			ids = append(ids, id)
		}
	}
	return ids
}

// dueIDs returns shares with a scheduled change whose time has come.
func (s *Store) dueIDs(now time.Time) []string {
	s.index.mu.Lock()
	defer s.index.mu.Unlock()
	cutoff := now.Unix()
	var ids []string
	for id, at := range s.index.due {
		if cutoff >= at {
			ids = append(ids, id)
		}
	}
	return ids
}

// emptyCandidateIDs returns shares with no committed file created before
// cutoff - the empty-share sweep's candidates. Unlike expiry this cannot be
// indexed off to the side (being empty is not a rare property), but the
// sweep is hourly and the scan is over rows already in memory.
func (s *Store) emptyCandidateIDs(cutoff time.Time) []string {
	s.index.mu.Lock()
	defer s.index.mu.Unlock()
	at := cutoff.Unix()
	var ids []string
	for id, row := range s.index.rows {
		// <=, not <: createdAt is truncated to the second at creation, so a
		// share created 0.4 s before the cutoff compares EQUAL here and
		// would never be a candidate. Being a second permissive costs
		// nothing - SweepEmpty re-reads each candidate and re-checks its
		// real age before deleting anything.
		if row.committed == 0 && row.createdAt <= at {
			ids = append(ids, id)
		}
	}
	return ids
}

// ApplyDuePending applies (and persists) every scheduled change whose time
// has come. Sweeps used to do this as a side effect of reading every share
// through Get; now that they read nothing, the due work is its own indexed
// pass. Returns how many shares were touched.
func (s *Store) ApplyDuePending() int {
	n := 0
	for _, id := range s.dueIDs(time.Now()) {
		// Get re-checks dueness itself and persists via writeMeta, which
		// refreshes the row (clearing nextDue) - no extra bookkeeping here.
		if _, err := s.Get(id); err == nil {
			n++
		}
	}
	return n
}
