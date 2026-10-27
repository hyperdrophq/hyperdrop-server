// Package compatwindow is the contract this client speaks and its version
// window, for the code that cannot link core/api: the rule table the browser
// runs (core/judgerules, compiled to WebAssembly) and anything else that must
// stay free of network and file I/O. It holds constants and nothing else.
//
// core/api keeps its own literals (ExpectedServerVersion, OldestServer,
// WindowMinors), which the release scripts and the Swift mirror read from
// its source; TestCompatWindowMatchesThisPackage in core/api pins these to
// them, so a bump moves both.
package compatwindow

// Contract is core/api.ExpectedServerVersion: the server contract this
// client ships.
const Contract = "1.3.2"

// OldestServer is core/api.OldestServer: the lowest server MAJOR.MINOR any
// client accepts.
const OldestServer = "1.0"

// WindowMinors is core/api.WindowMinors: how many minors either side of its
// own contract a client accepts, within the same major.
const WindowMinors = 1
