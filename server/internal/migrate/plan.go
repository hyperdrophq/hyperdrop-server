// Package migrate moves one HyperDrop server's data volume onto another over
// HTTPS, server to server. The destination reports which content hashes it
// lacks, so "what is still needed" is a set difference over SHA-256 rather
// than a diffing protocol; a hash is staged once and adopted into every path
// naming it, which is what makes the transfer idempotent, resumable and cheap
// to repeat as a delta pass.
package migrate

import (
	"sort"

	"hyperdrop/server/internal/metadb"
)

// Action is one unit of drop-level work: copy this drop, or delete it from
// the destination because it is gone from the source.
type Action struct {
	DropID string
	Delete bool
}

// PlanDrops diffs the two fingerprint maps in BOTH directions.
//
// The reverse direction is not tidiness. A pass that only looks for new drops
// resurrects a drop the user deleted during a two-hour copy, and hands its
// links back out: a privacy failure, not a cosmetic one.
//
// Returns actions sorted by drop ID so a resumed migration walks the same
// order and progress does not jump around.
func PlanDrops(source, dest map[string]metadb.Fingerprint) []Action {
	var out []Action
	for id, sfp := range source {
		if dfp, ok := dest[id]; !ok || dfp != sfp {
			out = append(out, Action{DropID: id})
		}
	}
	for id := range dest {
		if _, ok := source[id]; !ok {
			out = append(out, Action{DropID: id, Delete: true})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DropID < out[j].DropID })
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
