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
// links back out: a privacy failure, not a cosmetic one.
//
// Returns actions sorted by share ID so a resumed migration walks the same
// order and progress does not jump around.
func PlanShares(source, dest map[string]metadb.Fingerprint) []Action {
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
