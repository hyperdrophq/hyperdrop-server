//go:build !linux && !darwin

package metadb

// onNetworkFS answers false on a system this build does not ask: it reads
// no kernel boot id there either, so no open record is trusted.
func onNetworkFS(string) bool { return false }
