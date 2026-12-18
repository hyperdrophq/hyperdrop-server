package metadb

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestEventsArePrunedAfter180Days(t *testing.T) {
	db, s := sharingServer(t)
	if ShareEventsRetention != 180*24*time.Hour {
		t.Fatalf("retention = %v, want 180 days", ShareEventsRetention)
	}
	old, recent := at, at.Add(100*24*time.Hour)
	if err := db.RecordShareEvent(s.ID, "alice", "upload", "old.txt", old); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordShareEvent(s.ID, "alice", "upload", "new.txt", recent); err != nil {
		t.Fatal(err)
	}
	now := old.Add(ShareEventsRetention - time.Minute)
	if n, err := db.PruneShareEvents(now.Add(-ShareEventsRetention)); err != nil || n != 0 {
		t.Fatalf("within 180 days: pruned %d, %v", n, err)
	}
	now = old.Add(ShareEventsRetention + time.Minute)
	if n, err := db.PruneShareEvents(now.Add(-ShareEventsRetention)); err != nil || n != 1 {
		t.Fatalf("past 180 days: pruned %d, %v; want 1", n, err)
	}
	evs, err := db.ShareEvents(s.ID, 0, 10)
	if err != nil || len(evs) != 1 || evs[0].Detail != "new.txt" || !evs[0].At.Equal(recent) {
		t.Fatalf("events left = %+v, %v", evs, err)
	}
}

func TestShareEventsPageNewestFirst(t *testing.T) {
	db, s := sharingServer(t)
	other := mustShare(t, db, CreateOptions{Name: "other", Owner: "alice"})
	for i, d := range []string{"a", "b", "c", "d"} {
		if err := db.RecordShareEvent(s.ID, "alice", "upload", d, at.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.RecordShareEvent(other.ID, "alice", "upload", "x", at); err != nil {
		t.Fatal(err)
	}
	page, err := db.ShareEvents(s.ID, 0, 2)
	if err != nil || len(page) != 2 || page[0].Detail != "d" || page[0].Seq != 4 || page[1].Seq != 3 {
		t.Fatalf("first page = %+v, %v", page, err)
	}
	page, err = db.ShareEvents(s.ID, page[1].Seq, 10)
	if err != nil || len(page) != 2 || page[0].Detail != "b" || page[1].Detail != "a" || page[1].Seq != 1 {
		t.Fatalf("second page = %+v, %v", page, err)
	}
	if evs, err := db.ShareEvents(other.ID, 0, 10); err != nil || len(evs) != 1 || evs[0].Seq != 1 {
		t.Fatalf("the other share's events = %+v, %v; want its own seq 1", evs, err)
	}
	long := strings.Repeat("é", 300)
	if err := db.RecordShareEvent(s.ID, "alice", "upload", long, at); err != nil {
		t.Fatal(err)
	}
	evs, err := db.ShareEvents(s.ID, 0, 1)
	if err != nil || utf8.RuneCountInString(evs[0].Detail) != 200 || !utf8.ValidString(evs[0].Detail) {
		t.Fatalf("a long detail is stored as %d characters, %v", utf8.RuneCountInString(evs[0].Detail), err)
	}
}
