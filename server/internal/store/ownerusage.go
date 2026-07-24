package store

// Per-owner usage index: committed bytes and share counts per owner, kept in
// memory so quota admission is a map lookup instead of a meta.json scan. Built
// once at startup (BuildOwnerIndex) and maintained incrementally at the two
// choke points every mutation funnels through — writeMeta and Delete.

import "sync"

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

// BuildOwnerIndex scans all shares once and (re)builds the aggregates. Call
// at startup after Migrate; afterwards writeMeta/Delete keep it current.
func (s *Store) BuildOwnerIndex() error {
	shares, err := s.List()
	if err != nil {
		return err
	}
	s.owners.mu.Lock()
	s.owners.init()
	s.owners.mu.Unlock()
	for _, sh := range shares {
		s.noteShareMeta(sh)
	}
	return nil
}

// noteShareMeta folds a share's just-written meta into the index (diff-based,
// so calling it twice with the same data is a no-op).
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
	defer ix.mu.Unlock()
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
}

// dropShare removes a deleted share from the index.
func (s *Store) dropShare(id string) {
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
