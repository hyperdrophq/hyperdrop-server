package store

// Per-owner usage index: committed bytes and share counts per owner, kept in
// memory so quota admission is a map lookup instead of a meta.json scan. Built
// once at startup (BuildIndexes) and maintained incrementally at the two
// choke points every mutation funnels through - writeMeta and Delete.
//
// The PER-SHARE half of this used to be two more maps keyed by share id
// (shareBytes, shareOwner). It now rides the listing row, which already had
// to exist: those two maps cost more per share than the row itself did.

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
)

// ownerIndex holds the per-owner aggregates - a handful of entries, not one
// per share. A separate struct so Store's zero value stays usable before
// BuildIndexes (all lookups just return 0).
type ownerIndex struct {
	mu          sync.Mutex
	ownerBytes  map[string]int64
	ownerShares map[string]int
}

func (ix *ownerIndex) init() {
	ix.ownerBytes = map[string]int64{}
	ix.ownerShares = map[string]int{}
}

// OwnerUsage reports the owner's committed bytes and live share count.
func (s *Store) OwnerUsage(owner string) (usedBytes int64, shareCount int) {
	s.owners.mu.Lock()
	defer s.owners.mu.Unlock()
	return s.owners.ownerBytes[owner], s.owners.ownerShares[owner]
}

// TotalUsage reports committed bytes and share count across every owner.
func (s *Store) TotalUsage() (usedBytes int64, shareCount int) {
	s.owners.mu.Lock()
	defer s.owners.mu.Unlock()
	for _, b := range s.owners.ownerBytes {
		usedBytes += b
	}
	for _, n := range s.owners.ownerShares {
		shareCount += n
	}
	return usedBytes, shareCount
}

// BuildIndexes scans all shares once - in parallel, this is the only full
// read of the tree a server lifetime needs - and (re)builds both the owner
// usage aggregates and the share listing index, sweeping each share's stale
// .part files along the way. Call at startup after Migrate; afterwards
// writeMeta/Delete keep both indexes current.
//
// Past the index budget the listing index keeps the NEWEST rows and counts
// the rest as evicted (Store.Degraded), rather than growing until the kernel
// kills the process. The owner aggregates stay complete either way: they are
// per owner, so their size does not scale with the share count.
func (s *Store) BuildIndexes() error {
	sharesDir := filepath.Join(s.dataDir, "shares")
	entries, err := os.ReadDir(sharesDir)
	if err != nil {
		return err
	}
	s.owners.mu.Lock()
	s.owners.init()
	s.owners.mu.Unlock()
	s.index.mu.Lock()
	s.index.initLocked()
	s.index.max = s.maxShares
	s.index.mu.Unlock()
	// A fixed pool pulling from a channel, never a goroutine per share: a
	// spawn-them-all loop was measured holding ~1 GB of RSS at 300k shares
	// from the stacks alone.
	jobs := make(chan string)
	var wg sync.WaitGroup
	for w := 0; w < listReadParallelism; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				cleanParts(filepath.Join(sharesDir, id, partsDirName))
				// getRaw, not Get: applying due scheduled changes is the
				// housekeeper's job (ApplyDuePending), not the boot scan's.
				sh, err := s.getRaw(id)
				if err != nil {
					continue // half-created/corrupt: not in any listing
				}
				s.noteShareMeta(sh)
			}
		}()
	}
	for _, e := range entries {
		if e.IsDir() {
			jobs <- e.Name()
		}
	}
	close(jobs)
	wg.Wait()
	// The pass churned transient heap proportional to the whole tree (every
	// share's entries decoded once); hand it back so steady-state RSS is the
	// index, not the build - measured 1 GB retained at 300k shares without
	// this, on a server whose smallest real host has 0.5 GB.
	debug.FreeOSMemory()
	return nil
}

// BuildOwnerIndex is the historical name for the startup index build; it now
// builds the share listing index too.
func (s *Store) BuildOwnerIndex() error { return s.BuildIndexes() }

// noteShareMeta folds a share's just-written meta into both indexes
// (diff-based, so calling it twice with the same data is a no-op).
//
// The one case it cannot make exact is a repeated write to a share the
// listing index EVICTED: with no row there is nothing to diff against and
// the owner total would grow. That state is degraded mode, where every write
// is refused before reaching here, so the inexactness is unreachable rather
// than tolerated.
func (s *Store) noteShareMeta(sh Share) { s.noteShareRow(rowFor(sh)) }

// noteShareCommit refreshes the share's row after ONE file commit, from
// meta-level fields plus aggregates the commit already knows - no walk.
func (s *Store) noteShareCommit(meta Share, bytes int64, committed, files int32) {
	s.noteShareRow(metaRow(meta, bytes, committed, files))
}

// noteShareRow is the shared tail: fold a computed row into both indexes.
func (s *Store) noteShareRow(r shareRow) {
	prevBytes, prevOwner, known := s.index.upsert(r)
	ix := &s.owners
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.ownerBytes == nil {
		ix.init()
	}
	if known {
		ix.ownerBytes[prevOwner] -= prevBytes
		ix.ownerShares[prevOwner]--
	}
	ix.ownerBytes[r.owner] += r.bytes
	ix.ownerShares[r.owner]++
}

// dropShare removes a deleted share from both indexes. sh is the share as it
// was read off disk (the zero Share when its meta was unreadable): it is
// consulted only when the listing index has no row, which happens for a
// share evicted in degraded mode.
func (s *Store) dropShare(id string, sh Share) {
	bytes, owner, known := s.index.drop(id)
	if !known {
		if sh.ID == "" {
			return // corrupt meta and never indexed: nothing to correct
		}
		r := rowFor(sh)
		bytes, owner = r.bytes, r.owner
	}
	ix := &s.owners
	ix.mu.Lock()
	defer ix.mu.Unlock()
	ix.ownerBytes[owner] -= bytes
	if ix.ownerShares[owner]--; ix.ownerShares[owner] <= 0 {
		delete(ix.ownerShares, owner)
	}
	if ix.ownerBytes[owner] <= 0 {
		delete(ix.ownerBytes, owner)
	}
}

// RestoreIndexIfRoom rebuilds the listing index when a degraded server has
// been pruned back under its ceiling, so deleting shares is all it takes to
// get a complete listing again - no restart, no command. Reports whether it
// rebuilt. Cheap to call: it does nothing unless the state has changed.
func (s *Store) RestoreIndexIfRoom() bool {
	if !s.Degraded() || s.maxShares <= 0 {
		return false
	}
	// CountShares is the WINDOW while degraded, so the volume's real size is
	// the window plus what is missing from it. The test is against the
	// ceiling, not the admission limit: admission gates CREATING shares,
	// while this asks the narrower question of whether the whole volume now
	// fits in the index.
	if s.CountShares()+s.OverCapacity() > s.maxShares {
		return false
	}
	return s.BuildIndexes() == nil
}
