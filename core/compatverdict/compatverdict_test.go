package compatverdict

import "testing"

// CompatVerdict places a server against a contract's window, as CheckCompat
// does: inside it ok, under it server-outdated, above it (or on a newer
// major) client-outdated; an unreadable version is unknown.
func TestCompatVerdict(t *testing.T) {
	for v, want := range map[string]string{
		"1.2.0": "ok", "1.1.9": "ok", "1.3.4": "ok",
		"1.0.2": "server-outdated", "0.9.0": "server-outdated",
		"1.4.0": "client-outdated", "2.0.0": "client-outdated",
		"dev": "unknown", "": "unknown",
	} {
		if got := CompatVerdict(v, "1.2.0", "1.0"); got != want {
			t.Errorf("%q: got %s want %s", v, got, want)
		}
	}
	if got := CompatVerdict("1.2.0", "dev", "1.0"); got != "unknown" {
		t.Errorf("an unreadable contract: %s", got)
	}
}

// A contract up to 1.5 has one minor either side; from 1.6 on two, but
// only one toward a server below 1.6, which refuses by its own width.
func TestWindowOfIsTheReachAboveTheFloor(t *testing.T) {
	w, ok := WindowOf("1.3.0", "1.2")
	if !ok || w != (Window{Major: 1, Lowest: 2, Highest: 4}) {
		t.Fatalf("got %+v %v", w, ok)
	}
	if w, _ := WindowOf("1.6.0", "1.0"); w != (Window{Major: 1, Lowest: 5, Highest: 8}) {
		t.Fatalf("1.6: %+v", w)
	}
	w, _ = WindowOf("1.2.7", "1.2")
	if w.Lowest != 2 {
		t.Fatalf("the floor holds the window up: %+v", w)
	}
	if _, ok := WindowOf("dev", "1.2"); ok {
		t.Fatal("an unparseable contract has no window")
	}
}

func TestWindowContains(t *testing.T) {
	w := Window{Major: 4, Lowest: 2, Highest: 4}
	for v, want := range map[string]bool{"4.2.9": true, "4.4.0": true, "4.1.2": false, "4.5.0": false, "5.3.0": false, "": false} {
		if got := w.Contains(v); got != want {
			t.Errorf("%q: got %v want %v", v, got, want)
		}
	}
}

// Below: a server under the window's lowest minor, or on an older major.
func TestBelowIsUnderTheWindow(t *testing.T) {
	w, _ := WindowOf("1.4.0", "1.2")
	for v, want := range map[string]bool{"1.2.0": true, "0.9.0": true, "1.3.0": false, "1.6.0": false, "2.0.0": false, "dev": false} {
		if got := w.Below(v); got != want {
			t.Errorf("%s: %v", v, got)
		}
	}
}

// CompatVerdict is compatwindow.Compatible floored at oldest: a 1.6 client
// takes servers 1.5 to 1.8, and a floor above 1.5 refuses 1.5 too.
func TestCompatVerdictIsCompatibleAboveTheFloor(t *testing.T) {
	for v, want := range map[string]string{
		"1.4.2": "server-outdated", "1.5.0": "ok", "1.8.3": "ok", "1.9.0": "client-outdated",
	} {
		if got := CompatVerdict(v, "1.6.0", "1.0"); got != want {
			t.Errorf("%s: got %s want %s", v, got, want)
		}
	}
	if got := CompatVerdict("1.5.0", "1.6.0", "1.6"); got != "server-outdated" {
		t.Errorf("a server below the floor: %s", got)
	}
}

func TestMajorMinorReadsTwoNumbersOrNothing(t *testing.T) {
	for v, want := range map[string][3]int{
		"1.9.0": {1, 9, 1}, " 2.0 ": {2, 0, 1}, "1": {0, 0, 0}, "dev": {0, 0, 0}, "1.x.0": {0, 0, 0}, "": {0, 0, 0},
	} {
		ma, mi, ok := MajorMinor(v)
		got := [3]int{ma, mi, 0}
		if ok {
			got[2] = 1
		}
		if got != want {
			t.Errorf("MajorMinor(%q) = %v, want %v", v, got, want)
		}
	}
}
