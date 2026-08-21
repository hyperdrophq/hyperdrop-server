package api

import (
	"fmt"
	"testing"
)

func TestJournalReportsChangesSinceACursor(t *testing.T) {
	j := newChangeJournal("i1")
	start := j.Since("", "alice", false, 100)
	if !start.reset {
		t.Fatal("an empty cursor must answer reset (the client bootstraps with a full walk)")
	}
	j.Record("alice", "s1", false)
	j.Record("alice", "s2", false)
	b := j.Since(start.next, "alice", false, 100)
	if b.reset || b.more {
		t.Fatalf("batch = %+v, want plain entries", b)
	}
	if len(b.entries) != 2 || b.entries[0].shareID != "s1" || b.entries[1].shareID != "s2" {
		t.Fatalf("entries = %+v, want s1 then s2", b.entries)
	}
	if b.next == start.next {
		t.Fatal("the cursor must advance when entries were returned")
	}
	if again := j.Since(b.next, "alice", false, 100); len(again.entries) != 0 || again.reset {
		t.Fatalf("nothing new after the returned cursor, got %+v", again)
	}
}

func TestJournalCoalescesConsecutiveEntriesForOneShare(t *testing.T) {
	j := newChangeJournal("i1")
	start := j.Since("", "alice", false, 100)
	for i := 0; i < 1000; i++ { // a per-file commit storm
		j.Record("alice", "s1", false)
	}
	b := j.Since(start.next, "alice", false, 100)
	if len(b.entries) != 1 {
		t.Fatalf("1000 consecutive commits of one share = %d entries, want 1", len(b.entries))
	}
}

func TestJournalDedupesToTheNewestEntryPerShare(t *testing.T) {
	j := newChangeJournal("i1")
	start := j.Since("", "alice", false, 100)
	j.Record("alice", "s1", false)
	j.Record("alice", "s2", false)
	j.Record("alice", "s1", true) // edited, then deleted
	b := j.Since(start.next, "alice", false, 100)
	if len(b.entries) != 2 {
		t.Fatalf("entries = %+v, want s2 and the s1 tombstone", b.entries)
	}
	var s1 *journalEntry
	for i := range b.entries {
		if b.entries[i].shareID == "s1" {
			s1 = &b.entries[i]
		}
	}
	if s1 == nil || !s1.deleted {
		t.Fatalf("s1 must survive only as its tombstone, got %+v", b.entries)
	}
}

func TestJournalFiltersByOwnerAndAdminSeesAll(t *testing.T) {
	j := newChangeJournal("i1")
	start := j.Since("", "alice", false, 100)
	j.Record("alice", "s1", false)
	j.Record("bob", "s2", false)
	if b := j.Since(start.next, "alice", false, 100); len(b.entries) != 1 || b.entries[0].shareID != "s1" {
		t.Fatalf("alice sees %+v, want only s1", b.entries)
	}
	if b := j.Since(start.next, "admin", true, 100); len(b.entries) != 2 {
		t.Fatalf("admin sees %+v, want both", b.entries)
	}
}

func TestJournalAdvancesAnIdleOwnersCursorPastOthersChanges(t *testing.T) {
	// Another owner's churn must not strand this owner's cursor near the
	// tail: a completed scan may skip entries the filter excluded, because
	// they are not this caller's changes.
	j := newChangeJournal("i1")
	start := j.Since("", "alice", false, 100)
	for i := 0; i < 50; i++ {
		j.Record("bob", fmt.Sprintf("b%d", i), false)
	}
	b := j.Since(start.next, "alice", false, 100)
	if len(b.entries) != 0 {
		t.Fatalf("alice has no changes, got %+v", b.entries)
	}
	j.Record("alice", "s1", false)
	if b2 := j.Since(b.next, "alice", false, 100); len(b2.entries) != 1 {
		t.Fatalf("the advanced cursor must still see alice's next change, got %+v", b2.entries)
	}
}

func TestJournalResetsOnInstanceMismatchAndEvictedTail(t *testing.T) {
	j := newChangeJournal("i1")
	if b := j.Since("other:5", "alice", false, 100); !b.reset {
		t.Fatal("a cursor from another instance must reset")
	}
	if b := j.Since("garbage", "alice", false, 100); !b.reset {
		t.Fatal("an unparseable cursor must reset")
	}
	start := j.Since("", "alice", false, 100)
	// Interleave two shares so coalescing cannot collapse the flood, and
	// overflow the ring.
	for i := 0; i <= journalCapacity; i++ {
		j.Record("alice", fmt.Sprintf("a%d", i%2), false)
		j.Record("alice", fmt.Sprintf("b%d", i), false)
	}
	if b := j.Since(start.next, "alice", false, 100); !b.reset {
		t.Fatal("a cursor older than the ring's tail must reset")
	}
}

func TestJournalReportsAChangeCoalescedAfterTheCursorWasConsumed(t *testing.T) {
	// A caught-up client (cursor == head) consumes share s1's newest entry,
	// then s1 changes again with the same verdict and nothing else records in
	// between. The coalesce path must re-sequence that entry rather than
	// leave it behind, or the client never learns of the second change.
	j := newChangeJournal("i1")
	start := j.Since("", "alice", false, 100)

	j.Record("alice", "s1", false)
	b := j.Since(start.next, "alice", false, 100)
	if len(b.entries) != 1 {
		t.Fatalf("setup: want 1 entry, got %+v", b.entries)
	}
	// Client is now fully caught up: cursor == head.

	j.Record("alice", "s1", false)

	after := j.Since(b.next, "alice", false, 100)
	if after.reset {
		t.Fatalf("unexpected reset: %+v", after)
	}
	if len(after.entries) != 1 || after.entries[0].shareID != "s1" {
		t.Fatalf("the second change to s1 was never reported: entries=%+v next=%q", after.entries, after.next)
	}
	if after.next == b.next {
		t.Fatal("the cursor must advance when the coalesced change was reported")
	}
}

func TestJournalCapsABatchAndSetsMore(t *testing.T) {
	j := newChangeJournal("i1")
	start := j.Since("", "alice", false, 100)
	for i := 0; i < 10; i++ {
		j.Record("alice", fmt.Sprintf("s%d", i), false)
	}
	b := j.Since(start.next, "alice", false, 3)
	if len(b.entries) != 3 || !b.more {
		t.Fatalf("batch = %d entries more=%v, want 3 and more", len(b.entries), b.more)
	}
	rest := j.Since(b.next, "alice", false, 100)
	if len(rest.entries) != 7 || rest.more {
		t.Fatalf("continuation = %d entries, want the remaining 7", len(rest.entries))
	}
}
