package api

// Capacity refusals. The listing index is the one structure whose size scales
// with the drop count, so its memory budget IS the server's drop ceiling
// (see store/indexbudget.go). A ceiling that answers 507 with a reason is the
// difference between a server that says it is full and one the kernel
// OOM-kills on every boot, on a box its owner cannot open a console on.
//
// Two gates, because they answer different questions:
//
//   - refuseAtCapacity guards drop CREATION, which is the only thing that
//     adds a row. It trips at 90% of the ceiling, leaving the top of the
//     budget for work already in flight.
//   - refuseDegraded guards every other write. Degraded means the index is a
//     WINDOW onto the volume, so a write to a drop outside the window has no
//     row to update and the owner's totals would drift. Reads and DELETES are
//     never gated: the way out of a full server has to stay open.

import (
	"fmt"
	"net/http"

	"hyperdrop/server/internal/store"
)

const capacityCode = "index-full"

// plural formats a count with its unit: 1 drop, 2 drops.
func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

func refuseAtCapacity(st *store.Store, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if st.AtCapacity() {
			writeErrorCode(w, http.StatusInsufficientStorage, capacityCode,
				capacityMessage(st))
			return
		}
		next(w, r)
	}
}

func refuseDegraded(st *store.Store, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if st.Degraded() {
			writeErrorCode(w, http.StatusInsufficientStorage, capacityCode,
				capacityMessage(st))
			return
		}
		next(w, r)
	}
}

// DegradedMessage is the one wording of the degraded promise. The 507 body,
// the health verdict and the boot log all speak it: those are the three
// surfaces an owner cross-reads while diagnosing a full box, and separate
// copies had already drifted apart.
func DegradedMessage(over int) string {
	return "this server holds " + plural(over, "drop", "drops") +
		" more than it has memory to index. It is serving downloads and " +
		"accepting deletions, but not new drops or changes"
}

// capacityMessage says what is full and what to do about it. Deliberately
// concrete: the owner of a self-hosted box has no other diagnostic, and
// "delete some drops" is genuinely the fix in both states.
func capacityMessage(st *store.Store) string {
	if over := st.OverCapacity(); over > 0 {
		return DegradedMessage(over) + ": delete drops to bring it back."
	}
	return "this server has reached the number of drops it has memory to index (" +
		plural(st.MaxDrops(), "drop", "drops") +
		"). Delete some drops, or move to a server with more memory."
}
