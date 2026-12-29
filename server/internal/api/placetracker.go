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
	// row is db.PlayPlace; a test steps in after it.
	row func(metadb.PlaceKey) (metadb.PlayPlace, bool, error)

	mu      sync.Mutex
	waiting map[metadb.PlaceKey]metadb.PlayPlace
	// written counts the times entries left waiting for the table.
	written int
	closed  bool

	flushing sync.Mutex // one flush at a time
	// untrimmed is the accounts that gained a file and may hold too many
	// places; flushing guards it.
	untrimmed map[string]struct{}
	kick      chan struct{}
	stop      chan struct{}
	done      chan struct{}
	started   atomic.Bool // run was called, so done will close
}

func newPlaceTracker(db *metadb.DB) *placeTracker {
	return &placeTracker{db: db, write: db.PutPlayPlaces, row: db.PlayPlace, early: placesEarly, most: placesMost,
		waiting: map[metadb.PlaceKey]metadb.PlayPlace{}, untrimmed: map[string]struct{}{},
		kick: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{})}
}

// get answers the place in a file of the account created at account, waiting
// or written: one lookup in memory and, when it is not there, one row by its
// key. One past metadb.PlacesFor is none, though the sweep has not reached it.
func (t *placeTracker) get(k metadb.PlaceKey, account time.Time) (p metadb.PlayPlace, ok bool, err error) {
	t.mu.Lock()
	p, ok = t.waiting[k]
	t.mu.Unlock()
	if !ok || !p.Account.Equal(account) {
		p, ok, err = t.row(k)
	}
	return p, ok && time.Since(p.SavedAt) <= metadb.PlacesFor, err
}

// put keeps p for the next write unless the account holds a newer place in
// the file already. After close it keeps nothing, and says busy.
func (t *placeTracker) put(p metadb.PlayPlace) (placeResult, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for {
		if t.closed {
			return placeBusy, nil
		}
		have, waits := t.waiting[p.PlaceKey]
		if waits && have.Account.After(p.Account) {
			// Another account has the name now.
			return placeOlder, nil
		}
		if waits && have.Account.Equal(p.Account) {
			if !p.SavedAt.After(have.SavedAt) {
				return placeOlder, nil
			}
			break
		}
		if !waits && len(t.waiting) >= t.most {
			return placeBusy, nil
		}
		// The table is read outside the lock. A place that waited and was
		// written meanwhile may be newer than the row read, so it is read
		// again.
		written := t.written
		t.mu.Unlock()
		row, ok, err := t.row(p.PlaceKey)
		t.mu.Lock()
		if err != nil {
			return "", err
		}
		if ok && !p.SavedAt.After(row.SavedAt) {
			return placeOlder, nil
		}
		now, stillWaits := t.waiting[p.PlaceKey]
		if t.written == written && !t.closed && stillWaits == waits && now == have && (waits || len(t.waiting) < t.most) {
			break
		}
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

// dropUser forgets the waiting places of an account that was deleted, so an
// account made under its name later starts with none. It waits for a flush
// under way, which may hold copies of them.
func (t *placeTracker) dropUser(name string) {
	t.flushing.Lock()
	defer t.flushing.Unlock()
	t.mu.Lock()
	defer t.mu.Unlock()
	for k := range t.waiting {
		if k.Username == name {
			delete(t.waiting, k)
		}
	}
}

// flush writes what waits, a bounded transaction at a time, then trims each
// account that gained a file down to its limit. A place that moves meanwhile
// waits for the next flush, a failed write leaves everything not yet written
// waiting, and a failed trim is the next flush's too.
func (t *placeTracker) flush() error {
	t.flushing.Lock()
	defer t.flushing.Unlock()
	t.mu.Lock()
	batch := make([]metadb.PlayPlace, 0, len(t.waiting))
	for _, p := range t.waiting {
		batch = append(batch, p)
	}
	t.mu.Unlock()
	var failed error
	for len(batch) > 0 {
		n, names, err := t.write(batch)
		if err != nil {
			failed = err
			break
		}
		for _, name := range names {
			t.untrimmed[name] = struct{}{}
		}
		t.mu.Lock()
		t.written++
		for _, p := range batch[:n] {
			if t.waiting[p.PlaceKey] == p {
				delete(t.waiting, p.PlaceKey)
			}
		}
		t.mu.Unlock()
		batch = batch[n:]
	}
	for name := range t.untrimmed {
		n, err := t.db.TrimPlayPlaces(name)
		for err == nil && n >= metadb.PlaceBatchMax {
			n, err = t.db.TrimPlayPlaces(name)
		}
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		delete(t.untrimmed, name)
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

// close takes no more places, stops run and writes what waits, so a shutdown
// loses no place that was answered as kept.
func (t *placeTracker) close() {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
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
