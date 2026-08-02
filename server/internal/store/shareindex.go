package store

// The share listing index: one small in-memory row per share, so listing,
// scoping and sweeping never rescan the whole shares tree. Built once at
// startup (BuildIndexes, one parallel pass shared with the owner usage index)
// and maintained at the same choke points as that index - noteShareMeta and
// dropShare - which every mutation already funnels through.
//
// The index holds sort/filter fields only. A listing page still reads its
// shares from disk (Get), so a returned share is always the full, current
// record; the index just decides WHICH handful of the N shares to read.

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// listRow is the in-memory listing row. createdAt is the sort key and is
// immutable after creation, so in-place field updates never disorder the
// sorted cache - only add/remove marks it dirty.
type listRow struct {
	id        string
	owner     string
	name      string
	createdAt time.Time
	expiresAt time.Time // zero = never expires
	nextDue   time.Time // earliest scheduled pending action; zero = none
	committed int       // committed (non-pending) file count
}

type shareIndex struct {
	mu     sync.Mutex
	rows   map[string]*listRow
	sorted []*listRow // newest-first; rebuilt when dirty
	dirty  bool
}

func (ix *shareIndex) upsert(sh Share) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.rows == nil {
		ix.rows = map[string]*listRow{}
	}
	owner := sh.Owner
	if owner == "" {
		owner = "admin"
	}
	committed := 0
	for _, f := range sh.Files {
		if !f.Pending {
			committed++
		}
	}
	var expires time.Time
	if sh.ExpiresAt != nil {
		expires = *sh.ExpiresAt
	}
	var due time.Time
	for _, p := range sh.Pending {
		if due.IsZero() || p.ApplyAt.Before(due) {
			due = p.ApplyAt
		}
	}
	if r, ok := ix.rows[sh.ID]; ok {
		if !r.createdAt.Equal(sh.CreatedAt) {
			// Nothing in the API rewrites createdAt, but writeMeta is free to
			// (tests do), and a stale sort key would misplace the row forever.
			r.createdAt = sh.CreatedAt
			ix.dirty = true
		}
		r.owner, r.name, r.expiresAt, r.nextDue, r.committed = owner, sh.Name, expires, due, committed
		return
	}
	ix.rows[sh.ID] = &listRow{id: sh.ID, owner: owner, name: sh.Name,
		createdAt: sh.CreatedAt, expiresAt: expires, nextDue: due, committed: committed}
	ix.dirty = true
}

func (ix *shareIndex) drop(id string) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if _, ok := ix.rows[id]; ok {
		delete(ix.rows, id)
		ix.dirty = true
	}
}

// sortedLocked returns the newest-first row slice, rebuilding it if needed.
// Caller must hold ix.mu.
func (ix *shareIndex) sortedLocked() []*listRow {
	if ix.dirty || ix.sorted == nil {
		ix.sorted = make([]*listRow, 0, len(ix.rows))
		for _, r := range ix.rows {
			ix.sorted = append(ix.sorted, r)
		}
		sort.Slice(ix.sorted, func(i, j int) bool {
			a, b := ix.sorted[i], ix.sorted[j]
			if !a.createdAt.Equal(b.createdAt) {
				return a.createdAt.After(b.createdAt)
			}
			return a.id < b.id
		})
		ix.dirty = false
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
}

func (r *listRow) matches(q ListQuery, nameLower string) bool {
	if q.Owner != "" && r.owner != q.Owner {
		return false
	}
	if nameLower != "" && !strings.Contains(strings.ToLower(r.name), nameLower) {
		return false
	}
	return true
}

// ListPage returns one window of the caller's listing, newest first, plus the
// total number of shares matching the query. Only the window's shares are
// read from disk; a share that fails to read (deleted underneath us, corrupt)
// is skipped, exactly like List always did.
func (s *Store) ListPage(q ListQuery) ([]Share, int, error) {
	nameLower := strings.ToLower(q.Name)
	ix := &s.index
	ix.mu.Lock()
	total := 0
	var ids []string
	for _, r := range ix.sortedLocked() {
		if !r.matches(q, nameLower) {
			continue
		}
		if total >= q.Offset && (q.Limit <= 0 || len(ids) < q.Limit) {
			ids = append(ids, r.id)
		}
		total++
	}
	ix.mu.Unlock()
	return s.readShares(ids), total, nil
}

// readShares reads ids from disk in parallel, preserving order and skipping
// failures. Reads go through Get so a due scheduled change is applied exactly
// as a direct GET of that share would.
func (s *Store) readShares(ids []string) []Share {
	out := make([]Share, len(ids))
	ok := make([]bool, len(ids))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < listReadParallelism; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if sh, err := s.Get(ids[i]); err == nil {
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

// CountShares reports how many shares the index holds (all owners).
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
	for id, r := range s.index.rows {
		if r.owner == owner {
			ids = append(ids, id)
		}
	}
	return ids
}

// expiredIDs returns shares whose expiry has passed, per the index.
func (s *Store) expiredIDs(now time.Time) []string {
	s.index.mu.Lock()
	defer s.index.mu.Unlock()
	var ids []string
	for id, r := range s.index.rows {
		if !r.expiresAt.IsZero() && now.After(r.expiresAt) {
			ids = append(ids, id)
		}
	}
	return ids
}

// dueIDs returns shares with a scheduled change whose time has come.
func (s *Store) dueIDs(now time.Time) []string {
	s.index.mu.Lock()
	defer s.index.mu.Unlock()
	var ids []string
	for id, r := range s.index.rows {
		if !r.nextDue.IsZero() && !now.Before(r.nextDue) {
			ids = append(ids, id)
		}
	}
	return ids
}

// emptyCandidateIDs returns shares with no committed file created before
// cutoff - the empty-share sweep's candidates.
func (s *Store) emptyCandidateIDs(cutoff time.Time) []string {
	s.index.mu.Lock()
	defer s.index.mu.Unlock()
	var ids []string
	for id, r := range s.index.rows {
		if r.committed == 0 && r.createdAt.Before(cutoff) {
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
