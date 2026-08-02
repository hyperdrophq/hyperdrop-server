package store

// Per-owner usage index: committed bytes and share counts per owner, kept in
// memory so quota admission is a map lookup instead of a meta.json scan. Built
// once at startup (BuildOwnerIndex) and maintained incrementally at the two
// choke points every mutation funnels through — writeMeta and Delete.

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
)

// ownerIndex holds the aggregates. A separate struct so Store's zero value
// stays usable before BuildOwnerIndex (all lookups just return 0).
type ownerIndex struct {
	mu sync.Mutex
	// shareBytes: committed (non-pending) bytes per share ID.
	shareBytes map[string]int64
	// shareOwner: share ID → owner, so Delete can attribute the subtraction.
	shareOwner map[string]string
	// ownerBytes / ownerShares: the per-owner aggregates.
	ownerBytes  map[string]int64
	ownerShares map[string]int
}

func (ix *ownerIndex) init() {
	ix.shareBytes = map[string]int64{}
	ix.shareOwner = map[string]string{}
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
	s.index.rows = map[string]*listRow{}
	s.index.sorted, s.index.dirty = nil, true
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
func (s *Store) noteShareMeta(sh Share) {
	var total int64
	for _, f := range sh.Files {
		if !f.Pending {
			total += f.Size
		}
	}
	owner := sh.Owner
	if owner == "" {
		owner = "admin"
	}
	ix := &s.owners
	ix.mu.Lock()
	if ix.shareBytes == nil {
		ix.init()
	}
	if prevOwner, known := ix.shareOwner[sh.ID]; known {
		ix.ownerBytes[prevOwner] -= ix.shareBytes[sh.ID]
		ix.ownerShares[prevOwner]--
	}
	ix.shareBytes[sh.ID] = total
	ix.shareOwner[sh.ID] = owner
	ix.ownerBytes[owner] += total
	ix.ownerShares[owner]++
	ix.mu.Unlock()
	s.index.upsert(sh)
}

// dropShare removes a deleted share from both indexes.
func (s *Store) dropShare(id string) {
	defer s.index.drop(id)
	ix := &s.owners
	ix.mu.Lock()
	defer ix.mu.Unlock()
	owner, known := ix.shareOwner[id]
	if !known {
		return
	}
	ix.ownerBytes[owner] -= ix.shareBytes[id]
	if ix.ownerShares[owner]--; ix.ownerShares[owner] <= 0 {
		delete(ix.ownerShares, owner)
	}
	if ix.ownerBytes[owner] <= 0 {
		delete(ix.ownerBytes, owner)
	}
	delete(ix.shareBytes, id)
	delete(ix.shareOwner, id)
}
