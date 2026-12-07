package auditnotice

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTheWordsOfEachState(t *testing.T) {
	paused, ok := For(Paused)
	if !ok || paused.Title != "The audit log isn't recording" ||
		paused.Body != "The server paused the audit log because its data volume is low on free space. "+
			"It starts recording again by itself once space is freed." {
		t.Fatalf("paused: %+v %v", paused, ok)
	}
	failing, ok := For(Failing)
	if !ok || failing.Title != paused.Title ||
		failing.Body != "The server can't write to the audit log, so nothing is being recorded until that is fixed. "+
			"Open the server's Settings page to see its state." {
		t.Fatalf("failing: %+v %v", failing, ok)
	}
}

func TestNoOtherStateHasWords(t *testing.T) {
	for _, s := range []string{"", "ok", "Paused", "off"} {
		if n, ok := For(s); ok || n != (Notice{}) {
			t.Errorf("%q has words: %+v", s, n)
		}
	}
}

func TestTheWordsOfALoweredRetention(t *testing.T) {
	at := time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC)
	n := RetentionLowered("alice", 30, at)
	if n.Title != "Audit log entries will be erased" ||
		n.Body != "alice set the audit log to keep entries for 30 days. "+
			"Older entries are erased on 15 December unless an admin changes it back." {
		t.Fatalf("words: %+v", n)
	}
	if !strings.HasPrefix(n.Key, "audit-retention:"+strconv.FormatInt(at.Unix(), 10)+":30:") || !n.EraseFrom.Equal(at) {
		t.Fatalf("key %q, eraseFrom %v", n.Key, n.EraseFrom)
	}
	// The day is the one in the time's own location; the key is not.
	east := RetentionLowered("alice", 30, at.Add(15*time.Hour).In(time.FixedZone("UTC+10", 10*3600)))
	if !strings.Contains(east.Body, "erased on 16 December") {
		t.Fatalf("day in the reader's zone: %q", east.Body)
	}
	if late := RetentionLowered("alice", 30, at.In(time.FixedZone("UTC+10", 10*3600))); late.Key != n.Key {
		t.Fatalf("key moved with the zone: %q, want %q", late.Key, n.Key)
	}
}

func TestALoweredRetentionWithNoNameNamesAnAdmin(t *testing.T) {
	n := RetentionLowered("  ", 90, time.Date(2027, 1, 3, 0, 0, 0, 0, time.UTC))
	if n.Body != "An admin set the audit log to keep entries for 90 days. "+
		"Older entries are erased on 3 January unless an admin changes it back." {
		t.Fatalf("body %q", n.Body)
	}
}

func TestTwoLoweringsInOneSecondHaveTwoKeys(t *testing.T) {
	at := time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC)
	a, b, c := RetentionLowered("alice", 30, at), RetentionLowered("root2", 30, at), RetentionLowered("alice", 60, at)
	if a.Key == b.Key || a.Key == c.Key || b.Key == c.Key {
		t.Fatalf("keys %q %q %q", a.Key, b.Key, c.Key)
	}
	if again := RetentionLowered("alice", 30, at.Add(400*time.Millisecond)); again.Key != a.Key {
		t.Fatalf("one change, two keys: %q %q", again.Key, a.Key)
	}
}
