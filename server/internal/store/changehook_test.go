package store

import (
	"strings"
	"sync"
	"testing"
	"time"
)

// hookRec collects the owners the store reports listing changes for.
type hookRec struct {
	mu     sync.Mutex
	owners []string
}

func (r *hookRec) add(owner, id string, deleted bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.owners = append(r.owners, owner)
}

func (r *hookRec) seen(owner string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, o := range r.owners {
		if o == owner {
			return true
		}
	}
	return false
}

func (r *hookRec) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.owners)
}

func TestChangeHookFiresForEveryListingChange(t *testing.T) {
	s := newTestStore(t)
	rec := &hookRec{}
	s.SetChangeHook(rec.add)

	sh, err := s.CreateShare(CreateOptions{Name: "n", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if !rec.seen("alice") {
		t.Fatal("CreateShare must report a change")
	}

	// A committed file changes the listing (a new row, its size, the
	// uploading badge) and does NOT go through writeMeta — hooking that alone
	// would miss every upload.
	before := rec.count()
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("hello"), -1, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	if rec.count() == before {
		t.Fatal("committing a file must report a change")
	}

	before = rec.count()
	if _, err := s.UpdateShare(sh.ID, UpdateOptions{SetPassword: true, PasswordHash: "x"}); err != nil {
		t.Fatal(err)
	}
	if rec.count() == before {
		t.Fatal("UpdateShare must report a change")
	}

	before = rec.count()
	if err := s.Delete(sh.ID); err != nil {
		t.Fatal(err)
	}
	if rec.count() == before {
		t.Fatal("Delete must report a change")
	}
}

func TestChangeHookReportsTheOwningAccount(t *testing.T) {
	s := newTestStore(t)
	rec := &hookRec{}
	s.SetChangeHook(rec.add)
	if _, err := s.CreateShare(CreateOptions{Name: "n", Owner: "bob"}); err != nil {
		t.Fatal(err)
	}
	if !rec.seen("bob") {
		t.Fatal("the hook must name the share's owner")
	}
	if rec.seen("alice") {
		t.Fatal("no other owner may be reported")
	}
}

// hookEvent is one hook call as this test captures it.
type hookEvent struct {
	owner   string
	id      string
	deleted bool
}

func TestChangeHookCarriesShareIDAndDeletedFlag(t *testing.T) {
	s := newTestStore(t)
	var events []hookEvent
	s.SetChangeHook(func(owner, id string, deleted bool) {
		events = append(events, hookEvent{owner, id, deleted})
	})

	sh, err := s.CreateShare(CreateOptions{Name: "n", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatal("creating a share must fire the hook")
	}
	last := events[len(events)-1]
	if last.owner != "alice" || last.id != sh.ID || last.deleted {
		t.Fatalf("create event = %+v, want owner alice, id %s, deleted false", last, sh.ID)
	}

	events = nil
	if err := s.Delete(sh.ID); err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatal("deleting a share must fire the hook")
	}
	last = events[len(events)-1]
	if last.id != sh.ID || !last.deleted {
		t.Fatalf("delete event = %+v, want id %s deleted true", last, sh.ID)
	}
}

func TestExpirySweepReportsAChange(t *testing.T) {
	s := newTestStore(t)
	past := time.Now().Add(-time.Hour)
	if _, err := s.CreateShare(CreateOptions{Name: "n", Owner: "alice", ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	rec := &hookRec{}
	s.SetChangeHook(rec.add) // set AFTER creation, so only the sweep is counted
	if _, err := s.DeleteExpired(); err != nil {
		t.Fatal(err)
	}
	if !rec.seen("alice") {
		t.Fatal("a share vanishing under the user is exactly what the mount must learn")
	}
}

func TestEmptySweepReportsAChange(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.CreateShare(CreateOptions{Name: "n", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}
	rec := &hookRec{}
	s.SetChangeHook(rec.add)
	// Grace 0: the share holds no committed files, so it sweeps now.
	if _, err := s.SweepEmpty(0); err != nil {
		t.Fatal(err)
	}
	if !rec.seen("alice") {
		t.Fatal("the empty-share sweep removes a row the mount is showing")
	}
}

func TestNoHookIsFine(t *testing.T) {
	s := newTestStore(t)
	// Never SetChangeHook: the store must work unchanged for every caller
	// that does not care (the migration importer, the CLI, these tests).
	sh, err := s.CreateShare(CreateOptions{Name: "n", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("hi"), -1, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(sh.ID); err != nil {
		t.Fatal(err)
	}
}
