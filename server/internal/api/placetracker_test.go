package api

import (
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

// placeOf is a place of admin's in share, stopped at ms and made when.
func placeOf(h *handler, share, slug string, ms int64, when time.Time) metadb.PlayPlace {
	return metadb.PlayPlace{PlaceKey: metadb.PlaceKey{Username: "admin", ShareID: share, Slug: slug}, Account: madeAt(h, "admin"),
		Size: 4, CommittedMS: 5, AtMS: ms, SavedAt: when}
}

// madeAt is when the account of that name was created, zero for none.
func madeAt(h *handler, name string) time.Time {
	u, _ := h.db.User(name)
	return u.CreatedAt
}

func mustPlace(t *testing.T, h *handler, k metadb.PlaceKey) metadb.PlayPlace {
	t.Helper()
	p, ok, err := h.places.get(k, madeAt(h, k.Username))
	if err != nil || !ok {
		t.Fatalf("no place for %+v: %v", k, err)
	}
	return p
}

func TestWaitingPlacesOfOneFileAreOne(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id, slugs := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	now := time.Now()
	for i := range 10 {
		if got, err := h.places.put(placeOf(h, id, slugs["a.mp4"], int64(i), now.Add(time.Duration(i)*time.Second))); got != placeKept || err != nil {
			t.Fatalf("put %d: %v, %v", i, got, err)
		}
	}
	if n := len(h.places.waiting); n != 1 {
		t.Fatalf("%d entries wait, want 1", n)
	}
	// It is read before any of it is written.
	k := placeOf(h, id, slugs["a.mp4"], 0, now).PlaceKey
	if _, ok, _ := h.db.PlayPlace(k); ok {
		t.Fatal("a waiting place is in the table already")
	}
	if p := mustPlace(t, h, k); p.AtMS != 9 {
		t.Fatalf("read back %d, want the last", p.AtMS)
	}
	if got, err := h.places.put(placeOf(h, id, k.Slug, 100, now)); got != placeOlder || err != nil {
		t.Fatalf("an older stop: %v, %v", got, err)
	}
	if err := h.places.flush(); err != nil {
		t.Fatal(err)
	}
	if n := len(h.places.waiting); n != 0 {
		t.Fatalf("%d entries wait after the flush", n)
	}
	if p, ok, err := h.db.PlayPlace(k); !ok || err != nil || p.AtMS != 9 {
		t.Fatalf("written %+v, %v, %v", p, ok, err)
	}
	// Older than the one in the table, with nothing waiting.
	if got, err := h.places.put(placeOf(h, id, k.Slug, 100, now)); got != placeOlder || err != nil {
		t.Fatalf("a stop older than the table's: %v, %v", got, err)
	}
}

func TestAFailedWriteKeepsThePlaces(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id, slugs := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	p := placeOf(h, id, slugs["a.mp4"], 60_000, time.Now())
	if _, err := h.places.put(p); err != nil {
		t.Fatal(err)
	}
	real := h.places.write
	h.places.write = func([]metadb.PlayPlace) (int, []string, error) { return 0, nil, metadb.ErrNotFound }
	if err := h.places.flush(); err == nil {
		t.Fatal("a failed write reads as done")
	}
	if got := mustPlace(t, h, p.PlaceKey); got.AtMS != 60_000 {
		t.Fatalf("after the failure: %+v", got)
	}
	// A place that moves while the earlier one is being written waits on.
	h.places.write = func(b []metadb.PlayPlace) (int, []string, error) {
		moved := p
		moved.AtMS, moved.SavedAt = 90_000, p.SavedAt.Add(time.Second)
		if got, err := h.places.put(moved); got != placeKept || err != nil {
			t.Errorf("a put during the write: %v, %v", got, err)
		}
		return real(b)
	}
	if err := h.places.flush(); err != nil {
		t.Fatal(err)
	}
	h.places.write = real
	if len(h.places.waiting) != 1 {
		t.Fatal("the newer place was dropped with the older one")
	}
	if err := h.places.flush(); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := h.db.PlayPlace(p.PlaceKey); got.AtMS != 90_000 {
		t.Fatalf("written %+v, want the newer", got)
	}
}

func TestPlacesPastTheLimitsAreWrittenEarlyThenRefused(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id, _ := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	h.places.early, h.places.most = 3, 4
	now := time.Now()
	for i := range 4 {
		if got, err := h.places.put(placeOf(h, id, shareid.NewSlug(), 60_000, now)); got != placeKept || err != nil {
			t.Fatalf("put %d: %v, %v", i, got, err)
		}
		select {
		case <-h.places.kick:
			if i < 2 {
				t.Fatalf("asked for a write at %d entries", i+1)
			}
		default:
			if i >= 2 {
				t.Fatalf("asked for no write at %d entries", i+1)
			}
		}
	}
	if got, err := h.places.put(placeOf(h, id, shareid.NewSlug(), 60_000, now)); got != placeBusy || err != nil {
		t.Fatalf("past the limit: %v, %v", got, err)
	}
	go h.places.run(time.Hour)
	h.places.kick <- struct{}{}
	h.places.close()
	if n := len(h.places.waiting); n != 0 {
		t.Fatalf("%d entries wait after the stop", n)
	}
}

func TestADeletedAccountsPlaceHoldsNobodyUp(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id, slugs := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	if _, _, err := h.db.CreateUser("bob", "pw-bob-1234", metadb.RoleUser, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	bobs, mine := placeOf(h, id, slugs["a.mp4"], 60_000, time.Now()), placeOf(h, id, slugs["a.mp4"], 70_000, time.Now())
	bobs.Username, bobs.Account = "bob", madeAt(h, "bob")
	for _, p := range []metadb.PlayPlace{bobs, mine} {
		if got, err := h.places.put(p); got != placeKept || err != nil {
			t.Fatalf("%v, %v", got, err)
		}
	}
	if err := h.db.DeleteUser("bob"); err != nil {
		t.Fatal(err)
	}
	if err := h.places.flush(); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := h.db.PlayPlace(mine.PlaceKey); !ok || len(h.places.waiting) != 0 {
		t.Fatalf("written %v, %d waiting", ok, len(h.places.waiting))
	}
}

func TestAnAccountIsTrimmedOnceItGainsAFile(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id, _ := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	old := metadb.PlacesPerAccount
	metadb.PlacesPerAccount = 2
	t.Cleanup(func() { metadb.PlacesPerAccount = old })
	now := time.Now()
	var keys []metadb.PlaceKey
	for i := range 4 {
		p := placeOf(h, id, shareid.NewSlug(), 60_000, now.Add(time.Duration(i)*time.Second))
		keys = append(keys, p.PlaceKey)
		if _, err := h.places.put(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.places.flush(); err != nil {
		t.Fatal(err)
	}
	for i, k := range keys {
		if _, ok, _ := h.db.PlayPlace(k); ok != (i >= 2) {
			t.Fatalf("place %d kept: %v", i, ok)
		}
	}
}

// Between a put's read of the table and its keeping, a newer stop can be
// accepted and written: the older one is then still the older one.
func TestAnOlderStopDoesNotPassOneWrittenMeanwhile(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id, slugs := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	now := time.Now()
	older, newer := placeOf(h, id, slugs["a.mp4"], 60_000, now), placeOf(h, id, slugs["a.mp4"], 90_000, now.Add(time.Second))
	read := h.places.row
	first := true
	h.places.row = func(k metadb.PlaceKey) (metadb.PlayPlace, bool, error) {
		p, ok, err := read(k)
		if first {
			first = false
			if got, err := h.places.put(newer); got != placeKept || err != nil {
				t.Errorf("the newer stop: %v, %v", got, err)
			}
			if err := h.places.flush(); err != nil {
				t.Error(err)
			}
		}
		return p, ok, err
	}
	if got, err := h.places.put(older); got != placeOlder || err != nil {
		t.Fatalf("the older stop: %v, %v", got, err)
	}
	if p := mustPlace(t, h, older.PlaceKey); p.AtMS != 90_000 {
		t.Fatalf("read back %d", p.AtMS)
	}
}

func TestAPlaceAfterTheLastWriteIsNotAnsweredAsKept(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id, slugs := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	h.places.close()
	if got, err := h.places.put(placeOf(h, id, slugs["a.mp4"], 60_000, time.Now())); got != placeBusy || err != nil {
		t.Fatalf("after the close: %v, %v", got, err)
	}
}

// One flush can bring an account far past its limit.
func TestAnAccountIsTrimmedDownToItsLimit(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id, _ := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	per, batch := metadb.PlacesPerAccount, metadb.PlaceBatchMax
	metadb.PlacesPerAccount, metadb.PlaceBatchMax = 2, 3
	t.Cleanup(func() { metadb.PlacesPerAccount, metadb.PlaceBatchMax = per, batch })
	var keys []metadb.PlaceKey
	for i := range 12 {
		p := placeOf(h, id, shareid.NewSlug(), 60_000, time.Now().Add(-time.Duration(i)*time.Second))
		keys = append(keys, p.PlaceKey)
		if got, err := h.places.put(p); got != placeKept || err != nil {
			t.Fatalf("%v, %v", got, err)
		}
	}
	if err := h.places.flush(); err != nil {
		t.Fatal(err)
	}
	for i, k := range keys {
		if _, ok, _ := h.db.PlayPlace(k); ok != (i < 2) {
			t.Fatalf("place %d kept: %v", i, ok)
		}
	}
}

// A place goes to the account that made it, not to one that has its name now.
func TestAWaitingPlaceIsNotTheNextAccountsOfTheName(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id, slugs := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	p := placeOf(h, id, slugs["a.mp4"], 60_000, time.Now())
	mine := p
	p.Account, p.SavedAt = p.Account.Add(-time.Hour), p.SavedAt.Add(time.Minute)
	if _, err := h.places.put(p); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := h.places.get(p.PlaceKey, mine.Account); ok || err != nil {
		t.Fatalf("read back %+v, %v", got, err)
	}
	if got, err := h.places.put(mine); got != placeKept || err != nil {
		t.Fatalf("the account's own: %v, %v", got, err)
	}
	if got, err := h.places.put(p); got != placeOlder || err != nil {
		t.Fatalf("the gone account's again: %v, %v", got, err)
	}
	if got := mustPlace(t, h, p.PlaceKey); got != mine {
		t.Fatalf("read back %+v", got)
	}
}

func TestAPlacePastItsAgeIsNone(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id, slugs := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	p := placeOf(h, id, slugs["a.mp4"], 60_000, time.Now().Add(-metadb.PlacesFor-time.Minute))
	if n, _, err := h.db.PutPlayPlaces([]metadb.PlayPlace{p}); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if got, ok, err := h.places.get(p.PlaceKey, p.Account); ok || err != nil {
		t.Fatalf("read back %+v, %v", got, err)
	}
}
