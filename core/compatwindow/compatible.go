package compatwindow

import (
	"strconv"
	"strings"
)

// Verdict is Compatible's answer, in the client's view of the server.
type Verdict string

const (
	// OK: the two work together.
	OK Verdict = "ok"
	// ClientOutdated: the server is too new for this client (above its
	// reach, or on a newer major).
	ClientOutdated Verdict = "client-outdated"
	// ServerOutdated: the server is too old for this client (below its
	// reach, on an older major, or below OldestServer).
	ServerOutdated Verdict = "server-outdated"
	// Unknown: either version does not read, which is no verdict.
	Unknown Verdict = "unknown"
)

// MaxVersionNumber is the largest major or minor a version may carry and
// still read. Above it the version is unreadable (Unknown, no reach), which
// keeps every minor-plus-width sum far from overflowing.
const MaxVersionNumber = 1048576

// majorMinor reads MAJOR.MINOR from "MAJOR.MINOR[.PATCH]", ignoring
// whatever follows the second dot. ok is false for anything else: a
// negative number, or one above MaxVersionNumber.
func majorMinor(v string) (major, minor int, ok bool) {
	parts := strings.SplitN(strings.TrimSpace(v), ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	ma, err1 := strconv.Atoi(parts[0])
	mi, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || ma < 0 || mi < 0 || ma > MaxVersionNumber || mi > MaxVersionNumber {
		return 0, 0, false
	}
	return ma, mi, true
}

// atLeast says whether major.minor is at or above the MAJOR.MINOR floor.
func atLeast(major, minor int, floor string) bool {
	fMaj, fMin, ok := majorMinor(floor)
	if !ok {
		return true
	}
	return major > fMaj || (major == fMaj && minor >= fMin)
}

// AtLeast says whether version's MAJOR.MINOR is at or above floor's,
// compared as numbers. A version or floor that does not read is not.
func AtLeast(version, floor string) bool {
	major, minor, ok := majorMinor(version)
	if _, _, fok := majorMinor(floor); !ok || !fok {
		return false
	}
	return atLeast(major, minor, floor)
}

// WidthOf is how many minors either side of its own a build of contract
// works with: LegacyWindowMinors below WidenedAt, WindowMinors from it on.
// A contract that does not read is given LegacyWindowMinors.
func WidthOf(contract string) int {
	major, minor, ok := majorMinor(contract)
	if !ok || !atLeast(major, minor, WidenedAt) {
		return LegacyWindowMinors
	}
	return WindowMinors
}

// Opens says whether a build of contract splits the window by side: a
// contract at or above OpenAt. A contract that does not read does not.
func Opens(contract string) bool {
	major, minor, ok := majorMinor(contract)
	return ok && atLeast(major, minor, OpenAt)
}

// ForwardOf is how many minors newer a server a client of contract accepts:
// any (MaxVersionNumber) from OpenAt, WidthOf below it.
func ForwardOf(contract string) int {
	if Opens(contract) {
		return MaxVersionNumber
	}
	return WidthOf(contract)
}

// ServeBackOf is how many minors older a client a server of contract serves:
// ServeBackMinors from ServeBackRaisedAt, EarlierServeBackMinors from OpenAt,
// WidthOf below it.
func ServeBackOf(contract string) int {
	if !Opens(contract) {
		return WidthOf(contract)
	}
	if major, minor, _ := majorMinor(contract); !atLeast(major, minor, ServeBackRaisedAt) {
		return EarlierServeBackMinors
	}
	return ServeBackMinors
}

// Compatible says whether a client of contract client and a server of
// contract server work together, by both sides' rules as this tree knows
// them: they share a major, the server is not below OldestServer, a newer
// server stands at most min(ForwardOf(client), ServeBackOf(server)) minors
// ahead, and an older one at most min(WidthOf(client), WidthOf(server))
// behind. Each side refuses the other by its own rule, so the narrower one
// decides. Only MAJOR.MINOR counts; patches never matter. The server judges
// a client by it; a client judges a server by Accepts.
func Compatible(client, server string) Verdict {
	cMaj, cMin, cok := majorMinor(client)
	sMaj, sMin, sok := majorMinor(server)
	if !cok || !sok {
		return Unknown
	}
	switch {
	case sMaj < cMaj:
		return ServerOutdated
	case sMaj > cMaj:
		return ClientOutdated
	case !atLeast(sMaj, sMin, OldestServer):
		return ServerOutdated
	}
	if sMin >= cMin {
		if sMin-cMin > min(ForwardOf(client), ServeBackOf(server)) {
			return ClientOutdated
		}
		return OK
	}
	if cMin-sMin > min(WidthOf(client), WidthOf(server)) {
		return ServerOutdated
	}
	return OK
}

// Accepts is a client's own verdict on a server, the one it gates on before
// sending anything. A server no newer than the client is judged by
// Compatible, since its rule is known; a newer server is accepted by a
// client of OpenAt or newer, which leaves the decision to that server: it
// refuses a client it no longer serves with client-outdated itself.
func Accepts(client, server string) Verdict {
	v := Compatible(client, server)
	if v != ClientOutdated || !Opens(client) {
		return v
	}
	cMaj, _, _ := majorMinor(client)
	if sMaj, _, _ := majorMinor(server); sMaj != cMaj {
		return v
	}
	return OK
}

// Reach is the servers Compatible accepts for a client of contract client:
// major, and the lowest and highest minor, every minor between them
// included. ok is false when the contract does not read or no server is
// compatible with it. For a client that Opens, highest is what servers of
// this tree serve; the client itself accepts every newer server (Accepts).
func Reach(client string) (major, lowest, highest int, ok bool) {
	major, minor, ok := majorMinor(client)
	if !ok {
		return 0, 0, 0, false
	}
	lowest, highest = -1, -1
	for s := max(minor-WidthOf(client), 0); s <= minor+max(WidthOf(client), ServeBackMinors); s++ {
		if Compatible(client, strconv.Itoa(major)+"."+strconv.Itoa(s)) != OK {
			continue
		}
		if lowest < 0 {
			lowest = s
		}
		highest = s
	}
	if lowest < 0 {
		return 0, 0, 0, false
	}
	return major, lowest, highest, true
}
