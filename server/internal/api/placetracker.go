package api

import (
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"hyperdrop/server/internal/metadb"
)

// placeFlushInterval is how often waiting places become rows: a player saves
// every half minute and at each pause, and many of those saves replace one
// another before they cost a write.
const placeFlushInterval = 15 * time.Second

// placesEarly waiting places ask for a write at once, and placesMost is how
// many may wait: past it a place in one more file is refused as busy.
const (
	placesEarly = 10_000
	placesMost  = 20_000
)

// placeResult is what became of one stop.
type placeResult string

const (
	placeKept     placeResult = "kept"
	placeOlder    placeResult = "older"
	placeBusy     placeResult = "busy"
	placeNotFound placeResult = "not-found"
)

// placeTracker holds the places made since the last write, one for an
// account and a file, and writes them in batches. An entry stays until its
// row is written, so a read never finds the older row in between.
type placeTracker struct {
	db *metadb.DB
	// write is db.PutPlayPlaces; a test puts a failing one in its place.
	write       func([]metadb.PlayPlace) (judged int, gained []string, err error)
	early, most int

	mu      sync.Mutex
	waiting map[metadb.PlaceKey]metadb.PlayPlace

	flushing sync.Mutex // one flush at a time
	kick     chan struct{}
	stop     chan struct{}
	done     chan struct{}
	started  atomic.Bool // run was called, so done will close
}

func newPlaceTracker(db *metadb.DB) *placeTracker {
	return &placeTracker{db: db, write: db.PutPlayPlaces, early: placesEarly, most: placesMost,
		waiting: map[metadb.PlaceKey]metadb.PlayPlace{},
		kick:    make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{})}
}

// get answers the account's place in a file, waiting or written: one lookup
// in memory and, when it is not there, one row by its key.
func (t *placeTracker) get(k metadb.PlaceKey) (metadb.PlayPlace, bool, error) {
	t.mu.Lock()
	p, ok := t.waiting[k]
	t.mu.Unlock()
	if ok {
		return p, true, nil
	}
	return t.db.PlayPlace(k)
}

// put keeps p for the next write unless the account holds a newer place in
// the file already.
func (t *placeTracker) put(p metadb.PlayPlace) (placeResult, error) {
	have, ok, err := t.get(p.PlaceKey)
	if err != nil {
		return "", err
	}
	if ok && !p.SavedAt.After(have.SavedAt) {
		return placeOlder, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	have, ok = t.waiting[p.PlaceKey]
	switch {
	case ok && !p.SavedAt.After(have.SavedAt):
		return placeOlder, nil
	case !ok && len(t.waiting) >= t.most:
		return placeBusy, nil
	}
	t.waiting[p.PlaceKey] = p
	if len(t.waiting) >= t.early {
		select {
		case t.kick <- struct{}{}:
		default:
		}
	}
	return placeKept, nil
}

// dropUser forgets the waiting places of an account being deleted, so an
// account made under its name later starts with none.
func (t *placeTracker) dropUser(name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k := range t.waiting {
		if k.Username == name {
			delete(t.waiting, k)
		}
	}
}

// flush writes what waits, a bounded transaction at a time, then trims each
// account that gained a file. A place that moves meanwhile waits for the
// next flush, and a failed write leaves everything not yet written waiting.
func (t *placeTracker) flush() error {
	t.flushing.Lock()
	defer t.flushing.Unlock()
	t.mu.Lock()
	batch := make([]metadb.PlayPlace, 0, len(t.waiting))
	for _, p := range t.waiting {
		batch = append(batch, p)
	}
	t.mu.Unlock()
	gained := map[string]struct{}{}
	var failed error
	for len(batch) > 0 {
		n, names, err := t.write(batch)
		if err != nil {
			failed = err
			break
		}
		for _, name := range names {
			gained[name] = struct{}{}
		}
		t.mu.Lock()
		for _, p := range batch[:n] {
			if t.waiting[p.PlaceKey] == p {
				delete(t.waiting, p.PlaceKey)
			}
		}
		t.mu.Unlock()
		batch = batch[n:]
	}
	for name := range gained {
		if _, err := t.db.TrimPlayPlaces(name); err != nil {
			failed = errors.Join(failed, err)
		}
	}
	return failed
}

// run flushes every interval, and early when put asks, until close.
func (t *placeTracker) run(interval time.Duration) {
	t.started.Store(true)
	defer close(t.done)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
		case <-t.kick:
		case <-t.stop:
			return
		}
		if err := t.flush(); err != nil {
			log.Printf("positions: writing: %v", err)
		}
	}
}

// close stops run and writes what waits, so a shutdown loses no place that
// was answered.
func (t *placeTracker) close() {
	select {
	case <-t.stop:
	default:
		close(t.stop)
	}
	if t.started.Load() {
		<-t.done
	}
	if err := t.flush(); err != nil {
		log.Printf("positions: writing: %v", err)
	}
}
