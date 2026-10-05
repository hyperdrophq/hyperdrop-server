package api

// MinClientContract is the oldest client contract (MAJOR.MINOR) this server
// still serves, published on /api/health as minClientContract. A client whose
// own contract is older refuses with "update the app" (client-outdated); one
// at or above it works and picks its paths by serverFeatures. It moves only
// when a newer contract has been published for 14 days: core/api's
// TestOldestContractsFollowTheWindow reads it from this file and fails the
// build when it lags or leads the window (docs/api.md § Versioning).
const MinClientContract = "1.2"
