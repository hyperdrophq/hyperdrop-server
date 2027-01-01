// Package compatwindow is the contract, its window and the compatibility
// rule; pure. It serves the code that cannot link core/api: the rule table
// the browser runs (core/judgerules, compiled to WebAssembly), the server's
// check of a client, and anything else that must stay free of network and
// file I/O. It imports the standard library alone.
//
// core/api keeps its own literals (ExpectedServerVersion, OldestServer,
// WindowMinors), which the release scripts and the Swift mirror read from
// its source; TestCompatWindowMatchesThisPackage in core/api pins these to
// them, so a bump moves both. testdata/compatible.json is the rule as
// examples, which every other implementation of it checks itself against.
package compatwindow

// Contract is core/api.ExpectedServerVersion: the server contract this
// client ships.
const Contract = "1.20.0"

// OldestServer is core/api.OldestServer: the lowest server MAJOR.MINOR any
// client accepts.
const OldestServer = "1.0"

// WindowMinors is core/api.WindowMinors: the width of a build of contract
// WidenedAt or newer, the minors either side of its own it works with
// inside its major.
const WindowMinors = 2

// LegacyWindowMinors is the width of a build of a contract below WidenedAt.
// Those builds are released and judge by it, which is why Compatible takes
// the smaller of the two sides' widths.
const LegacyWindowMinors = 1

// WidenedAt is the first contract whose builds have width WindowMinors.
const WidenedAt = "1.6"

// OpenAt is the first contract whose builds split the window by side. A
// client of OpenAt or newer accepts every newer server of its major and
// leaves the decision to that server, so an installed app never stops a
// server release; a server of OpenAt or newer serves clients up to
// ServeBackOf its contract older than itself. Toward an older server, and toward a
// newer client, the width stays WidthOf.
const OpenAt = "1.10"

// ServeBackMinors is how many minors older than itself a client may be for a
// server of ServeBackRaisedAt or newer to serve it. It is the server's own
// rule, so a server release may raise it; a client never reads it to judge a
// newer server (Accepts).
const ServeBackMinors = 9

// EarlierServeBackMinors is the same for a server from OpenAt up to
// ServeBackRaisedAt. Those servers are released and refuse by it.
const EarlierServeBackMinors = 8

// ServeBackRaisedAt is the first contract whose servers serve clients up to
// ServeBackMinors older.
const ServeBackRaisedAt = "1.20"
