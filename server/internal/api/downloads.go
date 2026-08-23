package api

import (
	"net/http"
	"sync"
)

// downloads counts the byte-serving requests in flight per share, so an owner
// about to delete files from a share (or add some) can be told that someone is
// pulling it right now.
//
// In memory and per instance on purpose: no stream survives a restart, so a
// count that resets with one is the correct count. A share nobody is reading
// holds no entry, which is what keeps the map bounded by concurrency rather
// than by how many shares exist.
type downloads struct {
	mu sync.Mutex
	n  map[string]int
}

func newDownloads() *downloads {
	return &downloads{n: map[string]int{}}
}

// begin records one in-flight read of shareID and returns the release. The
// release is idempotent: a handler that both defers it and calls it early must
// not push the count below zero and hide a real download.
func (d *downloads) begin(shareID string) func() {
	d.mu.Lock()
	d.n[shareID]++
	d.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			d.mu.Lock()
			defer d.mu.Unlock()
			if d.n[shareID] <= 1 {
				delete(d.n, shareID)
				return
			}
			d.n[shareID]--
		})
	}
}

func (d *downloads) active(shareID string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.n[shareID]
}

// tracked is how many shares hold an entry, which only the test that pins the
// map's boundedness asks about.
func (d *downloads) tracked() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.n)
}

// shareDownloads answers how many reads of this share are in flight, which is
// what lets an owner's client warn before deleting files someone is pulling,
// and say afterwards that an add missed the downloads already running.
//
// A route of its own rather than a field on the share view: the listing is
// served to clients from their offline replica, and a number that stale would
// be worse than no number at all.
func (h *handler) shareDownloads(w http.ResponseWriter, r *http.Request) {
	sh, _, ok := h.ownedShareMeta(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"active": h.dl.active(sh.ID)})
}
