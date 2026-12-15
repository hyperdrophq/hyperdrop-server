// Package compatverdict places a server's version against the window of a
// client's contract: core/compatwindow's rule, held above the first public
// contract. It does no I/O.
package compatverdict

import (
	"strconv"
	"strings"

	"hyperdrop/core/compatwindow"
)

// MajorMinor reads MAJOR.MINOR from "MAJOR.MINOR[.PATCH]". ok is false for
// anything else, which every caller reads as no verdict, never as 0.0.
func MajorMinor(v string) (major, minor int, ok bool) {
	parts := strings.SplitN(strings.TrimSpace(v), ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	ma, err1 := strconv.Atoi(parts[0])
	mi, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return ma, mi, true
}

// Window is the range of server MAJOR.MINOR a client of one contract works
// with: its major, and the lowest and highest minor. An Open window
// (compatwindow.Opens) has no highest of the client's own: Highest is what
// the servers this tree knows serve, and every newer server of the major
// decides for itself.
type Window struct {
	Major, Lowest, Highest int
	Open                   bool
}

// WindowOf is the window of a client speaking contract: compatwindow.Reach,
// the servers compatwindow.Compatible accepts for it, never below oldest
// (the first public contract), whose floor only moves with a major.
func WindowOf(contract, oldest string) (Window, bool) {
	major, lowest, highest, ok := compatwindow.Reach(contract)
	if !ok {
		return Window{}, false
	}
	w := Window{Major: major, Lowest: lowest, Highest: highest, Open: compatwindow.Opens(contract)}
	if oMaj, oMin, ok := MajorMinor(oldest); ok && oMaj == major {
		w.Lowest = max(w.Lowest, oMin)
	}
	return w, true
}

// Below says whether a server of version is under the window: an older
// major, or the same major below its lowest minor. An unreadable version
// is not below it.
func (w Window) Below(version string) bool {
	major, minor, ok := MajorMinor(version)
	return ok && (major < w.Major || (major == w.Major && minor < w.Lowest))
}

// Contains says whether a server of version falls inside the window; an
// Open window contains every server of its major from Lowest up.
func (w Window) Contains(version string) bool {
	major, minor, ok := MajorMinor(version)
	return ok && major == w.Major && minor >= w.Lowest && (w.Open || minor <= w.Highest)
}

// CompatVerdict is a client's version verdict on a server of version, for a
// client of contract: compatwindow.Accepts's "ok", "server-outdated",
// "client-outdated" or "unknown" (either version does not read, which
// pauses nothing), with a server below oldest server-outdated as well.
func CompatVerdict(version, contract, oldest string) string {
	v := compatwindow.Accepts(contract, version)
	if v == compatwindow.OK {
		if w, ok := WindowOf(contract, oldest); !ok || w.Below(version) {
			return string(compatwindow.ServerOutdated)
		}
	}
	return string(v)
}
