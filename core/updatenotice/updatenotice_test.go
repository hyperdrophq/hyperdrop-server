package updatenotice

import (
	"strings"
	"testing"
	"time"
)

var deadline = time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)

func keys(ns []Notice) string {
	var k []string
	for _, n := range ns {
		k = append(k, n.Key)
	}
	return strings.Join(k, ",")
}

func TestNothingIsDueWhileCurrentOrUpdatingItself(t *testing.T) {
	now := deadline.Add(-10 * 24 * time.Hour)
	if got := Due(Facts{Running: "1.1.0", Latest: "1.1.0", SelfUpdate: Off}, now); got != nil {
		t.Fatalf("current: %v", got)
	}
	if got := Due(Facts{Running: "1.0.1", Latest: "1.1.0", RequiredBy: deadline, SelfUpdate: On}, now); got != nil {
		t.Fatalf("updating itself: %v", got)
	}
	if got := Due(Facts{Running: "1.0.1", SelfUpdate: Off}, now); got != nil {
		t.Fatalf("no manifest read yet: %v", got)
	}
}

func TestACompatibleReleaseGetsOneNotice(t *testing.T) {
	got := Due(Facts{Running: "1.1.0", Latest: "1.1.1", SelfUpdate: Off}, deadline)
	if len(got) != 1 {
		t.Fatalf("%v", got)
	}
	want := Notice{Key: "release:1.1.1", Title: "Server update available",
		Body: "HyperDrop Server 1.1.1 is out. Automatic updates are off: update it with Update Server in HyperDrop, or turn them back on."}
	if got[0] != want {
		t.Fatalf("%+v", got[0])
	}
}

func TestEachStateNamesItsOwnWayToUpdate(t *testing.T) {
	for state, want := range map[string]string{
		NAS:    "Update HyperDrop in Package Center on the NAS.",
		Manual: "This server cannot install updates on its own: update it with Update Server in HyperDrop.",
		Off:    "Automatic updates are off: update it with Update Server in HyperDrop, or turn them back on.",
	} {
		got := Due(Facts{Running: "1.1.0", Latest: "1.1.1", SelfUpdate: state}, deadline)
		if len(got) != 1 || !strings.HasSuffix(got[0].Body, want) {
			t.Errorf("%s: %+v", state, got)
		}
	}
}

func TestAnIncompatibleReleaseNamesItsDeadline(t *testing.T) {
	got := Due(Facts{Running: "1.0.1", Latest: "1.1.0", RequiredBy: deadline, SelfUpdate: NAS}, deadline.Add(-10*24*time.Hour))
	if keys(got) != "release:1.1.0" || got[0].Title != "Server update needed by Nov 15" ||
		!strings.Contains(got[0].Body, "After Nov 15, HyperDrop apps stop working with this server until it is updated.") {
		t.Fatalf("%+v", got)
	}
}

func TestTheTightestMilestoneOnly(t *testing.T) {
	f := Facts{Running: "1.0.1", Latest: "1.1.0", RequiredBy: deadline, SelfUpdate: Off}
	for _, tc := range []struct {
		before time.Duration
		key    string
		lead   string
	}{
		{6 * 24 * time.Hour, "due7:2026-11-15", "6 days left."},
		{60 * time.Hour, "due3:2026-11-15", "3 days left."}, // 2.5 days rounds up
		{2 * 24 * time.Hour, "due3:2026-11-15", "2 days left."},
		{23 * time.Hour, "due1:2026-11-15", "1 day left."},
		{-time.Hour, "due1:2026-11-15", "HyperDrop apps no longer work with this server."},
	} {
		got := Due(f, deadline.Add(-tc.before))
		if keys(got) != tc.key || !strings.HasPrefix(got[0].Body, tc.lead) {
			t.Errorf("%v before: %+v", tc.before, got)
		}
	}
	if got := Due(f, deadline.Add(-time.Hour)); got[0].Title != "Update the server by Nov 15" {
		t.Errorf("title %q", got[0].Title)
	}
	if got := Due(f, deadline.Add(time.Hour)); got[0].Title != "Update the server now" {
		t.Errorf("past the deadline: %q", got[0].Title)
	}
}

func TestAFailureLeadsAndKeepsItsOwnKey(t *testing.T) {
	f := Facts{Running: "1.0.1", Latest: "1.1.0", RequiredBy: deadline, SelfUpdate: Failed,
		FailedVersion: "1.1.0", FailedReason: "the signature is not from a HyperDrop release key."}
	got := Due(f, deadline.Add(-5*24*time.Hour))
	if keys(got) != "failed:1.1.0,due7:2026-11-15" {
		t.Fatalf("%v", keys(got))
	}
	if got[0].Title != "The server could not update itself" ||
		got[0].Body != "HyperDrop Server 1.1.0 did not install: the signature is not from a HyperDrop release key. "+
			"After Nov 15, HyperDrop apps stop working with this server until it is updated. Update it with Update Server in HyperDrop." {
		t.Fatalf("%+v", got[0])
	}
	// The newest release failed and its deadline is weeks away: no release
	// or milestone notice is due, so the failure alone names the deadline.
	alone := Due(f, deadline.Add(-20*24*time.Hour))
	if keys(alone) != "failed:1.1.0" || !strings.Contains(alone[0].Body, "After Nov 15, HyperDrop apps stop working") {
		t.Fatalf("%+v", alone)
	}
	long := Due(Facts{Running: "1.1.0", Latest: "1.1.1", SelfUpdate: Failed, FailedVersion: "1.1.1",
		FailedReason: strings.Repeat("x", 500)}, deadline)
	if n := len(long[0].Body); n > 300 {
		t.Fatalf("a long reason makes a %d-byte body", n)
	}
}

func TestDayIsTheUTCCalendarDay(t *testing.T) {
	late := time.Date(2026, 10, 31, 23, 30, 0, 0, time.FixedZone("x", -8*3600)) // Nov 1 07:30 UTC
	if Day(late) != "Nov 1" {
		t.Fatal(Day(late))
	}
}

func TestAFailedCompatibleReleaseIsAnnouncedOnce(t *testing.T) {
	got := Due(Facts{Running: "1.3.0", Latest: "1.3.1", SelfUpdate: Failed, FailedVersion: "1.3.1",
		FailedReason: "the download did not match its checksum"}, deadline)
	if keys(got) != "failed:1.3.1" {
		t.Fatalf("%v", keys(got))
	}
	// A failure of an OLDER release than the newest still leaves the newest announced.
	got = Due(Facts{Running: "1.3.0", Latest: "1.3.2", SelfUpdate: Failed, FailedVersion: "1.3.1"}, deadline)
	if keys(got) != "failed:1.3.1,release:1.3.2" {
		t.Fatalf("%v", keys(got))
	}
}

// A box that rolled a failed update back restarts without having read the
// manifest: the failure is announced all the same.
func TestAFailureIsAnnouncedBeforeTheManifestIsRead(t *testing.T) {
	got := Due(Facts{Running: "1.3.0", SelfUpdate: Failed, FailedVersion: "1.3.1",
		FailedReason: "the installer did not bring it up"}, deadline)
	if keys(got) != "failed:1.3.1" ||
		got[0].Body != "HyperDrop Server 1.3.1 did not install: the installer did not bring it up. Update it with Update Server in HyperDrop." {
		t.Fatalf("%+v", got)
	}
	if got := Due(Facts{Running: "1.3.1", SelfUpdate: Failed, FailedVersion: "1.3.1"}, deadline); got != nil {
		t.Fatalf("a failure of the running version: %v", got)
	}
}
