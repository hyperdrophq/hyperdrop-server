package metadb

import (
	"errors"
	"slices"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb/olderrelease"
	"hyperdrop/server/internal/metadb/prevrelease"
	"hyperdrop/server/internal/shareid"
)

func placeAt(user, share, slug string, ms int64, saved time.Time) PlayPlace {
	return PlayPlace{PlaceKey: PlaceKey{Username: user, ShareID: share, Slug: slug},
		Size: 10, CommittedMS: 20, AtMS: ms, SavedAt: saved}
}

// ofAccounts gives each place the account that has its name now.
func ofAccounts(t *testing.T, db *DB, places []PlayPlace) []PlayPlace {
	t.Helper()
	places = slices.Clone(places)
	for i := range places {
		if u, err := db.User(places[i].Username); err == nil {
			places[i].Account = u.CreatedAt
		} else if !errors.Is(err, ErrUserNotFound) {
			t.Fatal(err)
		}
	}
	return places
}

func putPlaces(t *testing.T, db *DB, places ...PlayPlace) []string {
	t.Helper()
	places = ofAccounts(t, db, places)
	var gained []string
	for len(places) > 0 {
		n, g, err := db.PutPlayPlaces(places)
		if err != nil {
			t.Fatal(err)
		}
		if n < 1 {
			t.Fatal("a batch judged nothing")
		}
		gained = append(gained, g...)
		places = places[n:]
	}
	return gained
}

func wantPlace(t *testing.T, db *DB, want PlayPlace) {
	t.Helper()
	got, ok, err := db.PlayPlace(want.PlaceKey)
	if err != nil || !ok {
		t.Fatalf("PlayPlace(%+v): %v, %v", want.PlaceKey, ok, err)
	}
	if !got.SavedAt.Equal(want.SavedAt) {
		t.Fatalf("saved at %v, want %v", got.SavedAt, want.SavedAt)
	}
	got.SavedAt, got.Account = want.SavedAt, want.Account
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestANewerStopReplacesAnOlderOne(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	d := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
	slug := shareid.NewSlug()
	first := placeAt("alice", d.ID, slug, 60_000, at)
	if g := putPlaces(t, db, first); !slices.Equal(g, []string{"alice"}) {
		t.Fatalf("gained %v, want alice", g)
	}
	// A place earlier in the file, made later, is the one kept.
	newer := placeAt("alice", d.ID, slug, 30_000, at.Add(time.Second))
	if g := putPlaces(t, db, newer); len(g) != 0 {
		t.Fatalf("an overwritten place gained %v", g)
	}
	wantPlace(t, db, newer)
	putPlaces(t, db, first)
	wantPlace(t, db, newer)
	// Another version of the file takes the same row.
	replaced := newer
	replaced.Size, replaced.CommittedMS, replaced.SavedAt = 11, 21, at.Add(2*time.Second)
	putPlaces(t, db, replaced)
	wantPlace(t, db, replaced)
	if n := countRows(t, db, `SELECT count(*) FROM play_places`); n != 1 {
		t.Fatalf("%d rows, want 1", n)
	}
	if _, ok, err := db.PlayPlace(PlaceKey{"alice", d.ID, shareid.NewSlug()}); ok || err != nil {
		t.Fatalf("a file with no place: %v, %v", ok, err)
	}
}

func TestAPlaceForAGoneAccountOrShareIsDroppedAlone(t *testing.T) {
	db := openTest(t)
	seedUsers(t, db, "alice", "bob")
	kept := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
	gone := mustShare(t, db, CreateOptions{Name: "y", Owner: "alice"})
	if err := db.DeleteShare(gone.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteUser("bob"); err != nil {
		t.Fatal(err)
	}
	slug := shareid.NewSlug()
	last := placeAt("alice", kept.ID, slug, 60_000, at)
	n, gained, err := db.PutPlayPlaces(ofAccounts(t, db, []PlayPlace{
		placeAt("bob", kept.ID, slug, 60_000, at), placeAt("alice", gone.ID, slug, 60_000, at),
		placeAt("alice", "../x", slug, 60_000, at), last}))
	if err != nil || n != 4 || !slices.Equal(gained, []string{"alice"}) {
		t.Fatalf("judged %d, gained %v, %v", n, gained, err)
	}
	wantPlace(t, db, last)
	if n := countRows(t, db, `SELECT count(*) FROM play_places`); n != 1 {
		t.Fatalf("%d rows, want 1", n)
	}
}

// A place outlives its account in the server's memory for a moment: it is not
// written for another account made under the name.
func TestAPlaceIsNotWrittenForTheNextAccountOfTheName(t *testing.T) {
	db := openTest(t)
	seedUsers(t, db, "alice", "bob")
	d := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
	p := placeAt("bob", d.ID, shareid.NewSlug(), 60_000, at)
	p.Account = at // the bob before this one
	n, gained, err := db.PutPlayPlaces([]PlayPlace{p})
	if err != nil || n != 1 || len(gained) != 0 {
		t.Fatalf("judged %d, gained %v, %v", n, gained, err)
	}
	if _, ok, _ := db.PlayPlace(p.PlaceKey); ok {
		t.Fatal("the new account holds the old one's place")
	}
	// Nor does it change a place the new account has.
	mine := p
	mine.AtMS = 70_000
	putPlaces(t, db, mine)
	p.SavedAt = at.Add(time.Hour)
	if _, _, err := db.PutPlayPlaces([]PlayPlace{p}); err != nil {
		t.Fatal(err)
	}
	wantPlace(t, db, mine)
}

func TestADeletedShareWithNoPlacesQueuesNothing(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	d := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
	if err := db.DeleteShare(d.ID); err != nil {
		t.Fatal(err)
	}
	if q := countRows(t, db, `SELECT count(*) FROM play_places_gone`); q != 0 {
		t.Fatalf("%d queued", q)
	}
}

func TestABatchOfPlacesStopsAtItsLimits(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	d := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
	var many []PlayPlace
	for range 5 {
		many = append(many, placeAt("alice", d.ID, shareid.NewSlug(), 60_000, at))
	}
	many = ofAccounts(t, db, many)
	oldMax, oldBudget := PlaceBatchMax, PlaceBatchBudget
	t.Cleanup(func() { PlaceBatchMax, PlaceBatchBudget = oldMax, oldBudget })
	PlaceBatchMax, PlaceBatchBudget = 2, time.Hour
	if n, _, err := db.PutPlayPlaces(many); n != 2 || err != nil {
		t.Fatalf("judged %d, %v, want 2", n, err)
	}
	PlaceBatchMax, PlaceBatchBudget = 100, 0
	if n, _, err := db.PutPlayPlaces(many); n != 1 || err != nil {
		t.Fatalf("judged %d, %v, want 1", n, err)
	}
	if n, _, err := db.PutPlayPlaces(nil); n != 0 || err != nil {
		t.Fatalf("an empty batch: %d, %v", n, err)
	}
}

func TestTrimKeepsAnAccountsNewestPlaces(t *testing.T) {
	db := openTest(t)
	seedUsers(t, db, "alice", "bob")
	d := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
	old := PlacesPerAccount
	PlacesPerAccount = 3
	t.Cleanup(func() { PlacesPerAccount = old })
	var all []PlayPlace
	for i := range 5 {
		all = append(all, placeAt("alice", d.ID, shareid.NewSlug(), 60_000, at.Add(time.Duration(i)*time.Second)))
	}
	putPlaces(t, db, append(all, placeAt("bob", d.ID, shareid.NewSlug(), 60_000, at))...)
	if n, err := db.TrimPlayPlaces("alice"); n != 2 || err != nil {
		t.Fatalf("trimmed %d, %v, want 2", n, err)
	}
	for i, p := range all {
		if _, ok, _ := db.PlayPlace(p.PlaceKey); ok != (i >= 2) {
			t.Fatalf("place %d kept: %v", i, ok)
		}
	}
	if n := countRows(t, db, `SELECT count(*) FROM play_places`); n != 4 {
		t.Fatalf("%d rows, want alice's 3 and bob's", n)
	}
}

// Deleting a share takes no longer for the places viewers hold in it: they
// go afterwards, a bounded number at a time.
func TestDeletingAShareOnlyQueuesItsPlaces(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	d := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
	other := mustShare(t, db, CreateOptions{Name: "y", Owner: "alice"})
	var many []PlayPlace
	for range 240 {
		many = append(many, placeAt("alice", d.ID, shareid.NewSlug(), 60_000, at))
	}
	stays := placeAt("alice", other.ID, shareid.NewSlug(), 60_000, at)
	putPlaces(t, db, append(many, stays)...)
	if err := db.DeleteShare(d.ID); err != nil {
		t.Fatal(err)
	}
	if n, q := countRows(t, db, `SELECT count(*) FROM play_places`), countRows(t, db, `SELECT count(*) FROM play_places_gone`); n != 241 || q != 1 {
		t.Fatalf("after the delete %d places and %d queued, want 241 and 1", n, q)
	}
	for i, want := range []struct {
		left int
		more bool
	}{{141, true}, {41, true}, {1, false}} {
		more, err := db.PruneGonePlayPlaces()
		if err != nil || more != want.more {
			t.Fatalf("pass %d: more %v, %v", i, more, err)
		}
		if n := countRows(t, db, `SELECT count(*) FROM play_places`); n != want.left {
			t.Fatalf("pass %d left %d, want %d", i, n, want.left)
		}
	}
	if q := countRows(t, db, `SELECT count(*) FROM play_places_gone`); q != 0 {
		t.Fatalf("%d still queued", q)
	}
	wantPlace(t, db, stays)
}

// Two queued shares are both reached, whatever the first one held.
func TestEveryQueuedShareIsReached(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	for range 2 {
		d := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
		putPlaces(t, db, placeAt("alice", d.ID, shareid.NewSlug(), 60_000, at))
		if err := db.DeleteShare(d.ID); err != nil {
			t.Fatal(err)
		}
	}
	for more := true; more; {
		var err error
		if more, err = db.PruneGonePlayPlaces(); err != nil {
			t.Fatal(err)
		}
	}
	if n, q := countRows(t, db, `SELECT count(*) FROM play_places`), countRows(t, db, `SELECT count(*) FROM play_places_gone`); n != 0 || q != 0 {
		t.Fatalf("%d places, %d queued", n, q)
	}
}

func TestOldPlacesGoABatchAtATime(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	d := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
	var many []PlayPlace
	for range 140 {
		many = append(many, placeAt("alice", d.ID, shareid.NewSlug(), 60_000, at))
	}
	stays := placeAt("alice", d.ID, shareid.NewSlug(), 60_000, at.Add(time.Hour))
	putPlaces(t, db, append(many, stays)...)
	for i, want := range []int{41, 1} {
		more, err := db.PrunePlayPlaces(at.Add(time.Minute))
		if err != nil || more != (i == 0) {
			t.Fatalf("pass %d: more %v, %v", i, more, err)
		}
		if n := countRows(t, db, `SELECT count(*) FROM play_places`); n != want {
			t.Fatalf("pass %d left %d, want %d", i, n, want)
		}
	}
	wantPlace(t, db, stays)
}

func TestAPlaceMovesNothingElse(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	d := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
	before, err := db.Cursor()
	if err != nil {
		t.Fatal(err)
	}
	wake, cancel := db.SubscribeAccount("alice")
	defer cancel()
	putPlaces(t, db, placeAt("alice", d.ID, shareid.NewSlug(), 60_000, at))
	if _, err := db.TrimPlayPlaces("alice"); err != nil {
		t.Fatal(err)
	}
	if after, _ := db.Cursor(); after != before {
		t.Fatal("a place moved the journal")
	}
	if got, err := db.Share(d.ID); err != nil || got.ModifiedAt != nil {
		t.Fatalf("a place moved modified_at: %v, %v", got.ModifiedAt, err)
	}
	select {
	case <-wake:
		t.Fatal("a place woke a watch")
	default:
	}
}

// Deleting an account takes its places with it.
func TestDeletingAnAccountTakesItsPlaces(t *testing.T) {
	db := openTest(t)
	seedUsers(t, db, "alice", "bob")
	d := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
	for i := range 3 {
		putPlaces(t, db, placeAt("bob", d.ID, shareid.NewSlug(), int64(60_000+i), at))
	}
	if err := db.DeleteUser("bob"); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, db, `SELECT count(*) FROM play_places`); n != 0 {
		t.Fatalf("%d places left", n)
	}
}

// The two releases a box can roll back to serve a volume holding places, and
// a share one of them deletes leaves places that go with their age.
func TestTheReleasesBeforeServeAVolumeWithPlaces(t *testing.T) {
	type release interface {
		DeleteShare(string) error
		DeleteUser(string) error
		Close() error
	}
	for name, open := range map[string]func(string) (release, error){
		"prevrelease":  func(dir string) (release, error) { return prevrelease.Open(dir) },
		"olderrelease": func(dir string) (release, error) { return olderrelease.Open(dir) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			db, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.EnsureAdmin("root", "pw-root"); err != nil {
				t.Fatal(err)
			}
			seedUsers(t, db, "alice", "bob")
			kept := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
			gone := mustShare(t, db, CreateOptions{Name: "y", Owner: "alice"})
			slug := shareid.NewSlug()
			mine, orphan := placeAt("alice", kept.ID, slug, 60_000, at.Add(time.Hour)), placeAt("alice", gone.ID, slug, 60_000, at)
			putPlaces(t, db, mine, orphan, placeAt("bob", kept.ID, slug, 60_000, at))
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}

			older, err := open(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := older.DeleteShare(gone.ID); err != nil {
				t.Fatal(err)
			}
			if err := older.DeleteUser("bob"); err != nil {
				t.Fatal(err)
			}
			if err := older.Close(); err != nil {
				t.Fatal(err)
			}

			if db, err = Open(dir); err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			wantPlace(t, db, mine)
			if n := countRows(t, db, `SELECT count(*) FROM play_places`); n != 2 {
				t.Fatalf("%d places, want alice's two", n)
			}
			if _, err := db.PrunePlayPlaces(at.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			if _, ok, err := db.PlayPlace(orphan.PlaceKey); ok || err != nil {
				t.Fatalf("the deleted share's place outlived its age: %v, %v", ok, err)
			}
			wantPlace(t, db, mine)
		})
	}
}
