// Package migrate moves one HyperDrop server's data volume onto another over
// HTTPS, server to server. The store is content-addressed, so "what does the
// destination still need" is a set difference over SHA-256 hashes rather than a
// diffing protocol — which is what makes the transfer idempotent, resumable and
// cheap to repeat as a delta pass.
package migrate

import (
	"sort"

	"hyperdrop/server/internal/store"
)

// Action is one unit of share-level work: copy this share, or delete it from
// the destination because it is gone from the source.
type Action struct {
	ShareID string
	Delete  bool
}

// PlanShares diffs the two fingerprint maps in BOTH directions.
//
// The reverse direction is not tidiness. A pass that only looks for new shares
// resurrects a share the user deleted during a two-hour copy, and hands its
// links back out — a privacy failure, not a cosmetic one.
//
// Returns actions sorted by share ID so a resumed migration walks the same
// order and progress does not jump around.
func PlanShares(source, dest map[string]store.Fingerprint) []Action {
	var out []Action
	for id, sfp := range source {
		if dfp, ok := dest[id]; !ok || dfp != sfp {
			out = append(out, Action{ShareID: id})
		}
	}
	for id := range dest {
		if _, ok := source[id]; !ok {
			out = append(out, Action{ShareID: id, Delete: true})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ShareID < out[j].ShareID })
	return out
}

// MissingHashes returns the hashes the destination lacks, deduplicated and in
// first-appearance order so the upload sequence is stable across retries.
func MissingHashes(sourceHashes []string, destHas map[string]bool) []string {
	var out []string
	seen := map[string]bool{}
	for _, h := range sourceHashes {
		if destHas[h] || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}
