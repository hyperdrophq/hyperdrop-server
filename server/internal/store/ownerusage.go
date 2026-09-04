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

// rebuildTracker records shares deleted while BuildIndexes is scanning, so
// the indexes it swaps in can be corrected for them first. Without it a
// delete racing the scan leaves a phantom row (and its bytes) in the new
// index for as long as that index lives.
type rebuildTracker struct {
	mu      sync.Mutex
	active  bool
	dropped []string
}

func (t *rebuildTracker) start() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.active, t.dropped = true, nil
}

// note records a drop when a rebuild is in flight. It is called at the top of
// dropShare, BEFORE the indexes are touched, so a delete arriving during the
// swap blocks here and then applies to the indexes the swap installed.
func (t *rebuildTracker) note(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active {
		t.dropped = append(t.dropped, id)
	}
}

// finish runs swap with the recorded drops while holding the lock, so no
// delete can slip between reading them and installing the new indexes.
func (t *rebuildTracker) finish(swap func(dropped []string)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	swap(t.dropped)
	t.active, t.dropped = false, nil
}

// OwnerUsage reports the owner's committed bytes and stream share count.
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
	// Build into FRESH indexes and swap them in at the end, rather than
	// clearing the live ones and refilling them. RestoreIndexIfRoom calls this
	// on a SERVING process, and a wipe-first rebuild was observable for its
	// whole multi-second run: Degraded() read false (so refuseDegraded stopped
	// refusing writes) and every owner's usage read zero (so checkOwnerLimits
	// admitted uploads against a quota it believed was empty). Nothing here
	// touches s.index or s.owners until the swap, so a request that lands
	// mid-rebuild sees the old, complete-as-it-ever-was answer.
	var built shareIndex
	built.initLocked() // exclusive until the swap: no other goroutine has it
	built.max = s.maxShares
	var builtOwners ownerIndex
	builtOwners.init()
	// The source index is rebuilt into a fresh one for the same reason: this
	// runs on a SERVING process, and clearing in place would make every
	// re-encode probe miss for the whole scan, silently re-encoding files the
	// server already holds.
	builtSources := newSourceIndex()
	// Deletes are the one mutation a degraded server still accepts, so one
	// landing while the scan walks the tree must not survive into the index
	// being built (the scan may already have read that share off disk).
	s.rebuild.start()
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
				// Whatever survives the clean is a partial young enough to
				// resume, so the sweep has to keep watching it (see
				// SweepStalledUploads): this is where the staged set is
				// seeded across a restart.
				if cleanParts(filepath.Join(sharesDir, id, partsDirName)) {
					s.markStaged(id)
				}
				// getRaw, not Get: applying due scheduled changes is the
				// housekeeper's job (ApplyDuePending), not the boot scan's.
				sh, err := s.getRaw(id)
				if err != nil {
					// Half-created/corrupt: not in any listing. A dir with NO
					// meta at all is additionally reclaimed once old enough -
					// it is unreachable by every read path, invisible to every
					// sweep, and its files/ hardlinks pin blobs forever (the
					// leftover of a delete racing an in-flight commit).
					s.reapMetaless(sharesDir, id)
					continue
				}
				noteRowInto(&built, &builtOwners, rowFor(sh))
				builtSources.noteShare(sh)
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
	// Apply the deletes that landed during the scan, then swap. finish holds
	// the rebuild lock across the swap, so a delete arriving now blocks until
	// the new indexes are live and then corrects THOSE.
	s.rebuild.finish(func(dropped []string) {
		for _, id := range dropped {
			builtSources.forget(id)
			if bytes, owner, known := built.drop(id); known {
				builtOwners.mu.Lock()
				builtOwners.ownerBytes[owner] -= bytes
				if builtOwners.ownerShares[owner]--; builtOwners.ownerShares[owner] <= 0 {
					delete(builtOwners.ownerShares, owner)
				}
				if builtOwners.ownerBytes[owner] <= 0 {
					delete(builtOwners.ownerBytes, owner)
				}
				builtOwners.mu.Unlock()
			}
		}
		s.index.mu.Lock()
		s.index.adoptLocked(&built)
		s.index.mu.Unlock()
		s.owners.mu.Lock()
		s.owners.ownerBytes, s.owners.ownerShares = builtOwners.ownerBytes, builtOwners.ownerShares
		s.owners.mu.Unlock()
		s.sources = builtSources
	})
	// The pass churned transient heap proportional to the whole tree (every
	// share's entries decoded once); hand it back so steady-state RSS is the
	// index, not the build - measured 1 GB retained at 300k shares without
	// this, on a server whose smallest real host has 0.5 GB.
	debug.FreeOSMemory()
	return nil
}

// noteShareMeta folds a share's just-written meta into both indexes
// (diff-based, so calling it twice with the same data is a no-op).
//
// The one case it cannot make exact is a repeated write to a share the
// listing index EVICTED: with no row there is nothing to diff against and
// the owner total would grow. That state is degraded mode, where every write
// is refused before reaching here, so the inexactness is unreachable rather
// than tolerated.
func (s *Store) noteShareMeta(sh Share) {
	s.noteShareRow(rowFor(sh))
	// Re-encode claims ride the same choke point as the listing row, so they
	// cannot drift from it.
	if s.sources != nil {
		s.sources.noteShare(sh)
	}
}

// noteShareCommit refreshes the share's row after ONE file commit, from
// meta-level fields plus aggregates the commit already knows - no walk.
func (s *Store) noteShareCommit(meta Share, bytes int64, committed, files int32) {
	s.noteShareRow(metaRow(meta, bytes, committed, files))
}

// noteShareRow is the shared tail: fold a computed row into both indexes.
func (s *Store) noteShareRow(r shareRow) { noteRowInto(&s.index, &s.owners, r) }

// noteRowInto is noteShareRow against an arbitrary pair of indexes. The
// Store's own pair is the usual target; BuildIndexes points it at fresh ones
// so a rebuild is never visible in the pair that is still serving requests.
func noteRowInto(idx *shareIndex, own *ownerIndex, r shareRow) {
	prevBytes, prevOwner, known := idx.upsert(r)
	own.mu.Lock()
	defer own.mu.Unlock()
	if own.ownerBytes == nil {
		own.init()
	}
	if known {
		own.ownerBytes[prevOwner] -= prevBytes
		own.ownerShares[prevOwner]--
	}
	own.ownerBytes[r.owner] += r.bytes
	own.ownerShares[r.owner]++
}

// dropShare removes a deleted share from both indexes. sh is the share as it
// was read off disk (the zero Share when its meta was unreadable): it is
// consulted only when the listing index has no row, which happens for a
// share evicted in degraded mode.
func (s *Store) dropShare(id string, sh Share) {
	// Before the indexes are touched: a rebuild in flight has to learn about
	// this delete, or the index it swaps in brings the share back.
	s.rebuild.note(id)
	// A deleted share stops offering its encode: the blob may go with it, and
	// a hit that cannot be linked is worse than a miss, since the client would
	// skip the encode and then have nothing to upload.
	if s.sources != nil {
		s.sources.forget(id)
	}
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
	if ix.ownerBytes == nil {
		// Indexes were never built, so there are no totals to keep in step -
		// and writing into the nil maps here would panic. noteShareRow guards
		// the same way; the server only ever avoids this because main.go
		// calls BuildIndexes exactly once at boot.
		return
	}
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
