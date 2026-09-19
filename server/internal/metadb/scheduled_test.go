package metadb

import (
	"errors"
	"testing"
	"time"
)

func TestUpdateDropEditsFieldsAndKeepsOneViewAnswer(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustDrop(t, db, CreateOptions{Name: "old", Owner: "alice"})
	commit(t, db, d.ID, "index.html", 1)
	got, err := db.UpdateDrop(d.ID, UpdateOptions{SetName: true, Name: "new", SetPassword: true, PasswordHash: "h1"})
	if err != nil || got.Name != "new" || got.PasswordHash != "h1" || got.PasswordGen != 1 {
		t.Fatalf("name+password: %+v, %v", got, err)
	}
	got, _ = db.UpdateDrop(d.ID, UpdateOptions{SetPassword: true, PasswordHash: ""})
	if got.HasPassword() || got.PasswordGen != 2 {
		t.Fatalf("remove password: %+v", got)
	}
	got, err = db.UpdateDrop(d.ID, UpdateOptions{SetEntry: true, Entry: "index.html"})
	if err != nil || got.Entry != "index.html" {
		t.Fatalf("entry: %+v, %v", got, err)
	}
	if _, err := db.UpdateDrop(d.ID, UpdateOptions{SetMedia: true, Media: true}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("media beside entry must be refused on the RESULTING state: %v", err)
	}
	got, err = db.UpdateDrop(d.ID, UpdateOptions{SetMedia: true, Media: true, SetEntry: true, Entry: ""})
	if err != nil || !got.Media || got.Entry != "" {
		t.Fatalf("entry to gallery in one request: %+v, %v", got, err)
	}
	if _, err := db.UpdateDrop(d.ID, UpdateOptions{}); !errors.Is(err, ErrBadRequest) {
		t.Fatal("nothing to do must be ErrBadRequest")
	}
	exp := at.Add(time.Hour)
	got, _ = db.UpdateDrop(d.ID, UpdateOptions{SetExpiry: true, ExpiresAt: &exp})
	if got.ExpiresAt == nil || !got.ExpiresAt.Equal(exp) {
		t.Fatalf("expiry: %+v", got.ExpiresAt)
	}
	ids, _ := db.Expired(at.Add(2 * time.Hour))
	if len(ids) != 1 || ids[0] != d.ID {
		t.Fatalf("Expired = %v", ids)
	}
	if ids, _ := db.Expired(at); len(ids) != 0 {
		t.Fatalf("not yet expired: %v", ids)
	}
	g := mustDrop(t, db, CreateOptions{Name: "gallery", Owner: "alice", Media: true})
	if _, err := db.UpdateDrop(g.ID, UpdateOptions{SetEntry: true, Entry: "index.html"}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("entry beside media must be refused on the RESULTING state: %v", err)
	}
}

func TestMarkSeenIsLaterWins(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	c := mustDrop(t, db, CreateOptions{Name: "inbox", Owner: "alice", Catch: true})
	if err := db.MarkSeen(c.ID, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkSeen(c.ID, at); err != nil {
		t.Fatal(err)
	}
	got, _ := db.Drop(c.ID)
	if got.SeenAt == nil || !got.SeenAt.Equal(at.Add(time.Hour)) {
		t.Fatalf("SeenAt = %v, want the later stamp kept", got.SeenAt)
	}
}

func TestScheduledChangesApplyWhenDueAndAreCancelledByImmediateEdits(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustDrop(t, db, CreateOptions{Name: "x", Owner: "alice"})
	exp := at.Add(48 * time.Hour)
	got, err := db.Schedule(d.ID,
		Scheduled{Kind: ScheduledPassword, ApplyAt: at.Add(time.Hour), PasswordHash: "later"},
		Scheduled{Kind: ScheduledExpiry, ApplyAt: at.Add(time.Hour), ExpiresAt: &exp})
	if err != nil || len(got.Scheduled) != 2 {
		t.Fatalf("schedule: %+v, %v", got.Scheduled, err)
	}
	got, _ = db.Schedule(d.ID, Scheduled{Kind: ScheduledPassword, ApplyAt: at.Add(2 * time.Hour), Clear: true})
	if len(got.Scheduled) != 2 {
		t.Fatal("a new schedule for a kind replaces the old one")
	}
	if n, _ := db.ApplyDue(at.Add(30 * time.Minute)); n != 0 {
		t.Fatalf("nothing due yet, applied %d", n)
	}
	n, err := db.ApplyDue(at.Add(90 * time.Minute))
	if err != nil || n != 1 {
		t.Fatalf("expiry due: applied %d, %v", n, err)
	}
	got, _ = db.Drop(d.ID)
	if got.ExpiresAt == nil || !got.ExpiresAt.Equal(exp) || len(got.Scheduled) != 1 || got.Scheduled[0].Kind != ScheduledPassword {
		t.Fatalf("after expiry applied: %+v", got)
	}
	// An immediate password edit cancels the scheduled password change.
	got, _ = db.UpdateDrop(d.ID, UpdateOptions{SetPassword: true, PasswordHash: "now"})
	if len(got.Scheduled) != 0 {
		t.Fatalf("immediate edit must cancel the scheduled one: %+v", got.Scheduled)
	}
	got, _ = db.Schedule(d.ID, Scheduled{Kind: ScheduledPassword, ApplyAt: at.Add(3 * time.Hour), Clear: true})
	n, _ = db.ApplyDue(at.Add(4 * time.Hour))
	got, _ = db.Drop(d.ID)
	if n != 1 || got.HasPassword() || got.PasswordGen != 2 {
		t.Fatalf("clear applied: n=%d %+v", n, got)
	}
	got, _ = db.Schedule(d.ID, Scheduled{Kind: ScheduledExpiry, ApplyAt: at.Add(5 * time.Hour), Clear: true})
	if got, err = db.CancelScheduled(d.ID, "all"); err != nil || len(got.Scheduled) != 0 {
		t.Fatalf("cancel all: %+v, %v", got.Scheduled, err)
	}
	if _, err := db.CancelScheduled(d.ID, "colour"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("unknown kind: %v", err)
	}
	if _, err := db.Schedule(d.ID, Scheduled{Kind: "colour", ApplyAt: at}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("unknown kind schedule: %v", err)
	}
}
