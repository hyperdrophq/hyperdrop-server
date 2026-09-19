package api

import (
	"errors"
	"net/http"
	"strconv"

	"hyperdrop/server/internal/metadb"
)

// Changes page bounds: each entry may cost a disk read to resolve, so the
// page is capped like the listing.
const (
	changesDefaultLimit = 500
	changesMaxLimit     = 2000
)

// dropChanges answers which drops changed since the caller's cursor: full
// listing rows for upserts, bare ids for deletions. A cursor the journal
// cannot honour (unparseable, or older than the rows the prune has already
// removed) answers reset:true, and the client re-walks GET /api/drops.
func (h *handler) dropChanges(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	limit := changesDefaultLimit
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = min(v, changesMaxLimit)
	}
	batch, err := h.db.Since(r.URL.Query().Get("since"), u.Username, u.IsAdmin(), limit)
	if err != nil {
		writeDBError(w, err)
		return
	}
	if batch.Reset {
		writeJSON(w, http.StatusOK, map[string]any{"reset": true, "cursor": batch.Next})
		return
	}
	type changeOut struct {
		Drop    *dropOut `json:"drop,omitempty"`
		Deleted string   `json:"deleted,omitempty"`
	}
	out := make([]changeOut, 0, len(batch.Changes))
	for _, c := range batch.Changes {
		// Since already scopes to the owner; the same check here so a row
		// reaching this loop can never be another account's.
		if !u.IsAdmin() && c.Owner != u.Username {
			continue
		}
		if c.Deleted {
			out = append(out, changeOut{Deleted: c.DropID})
			continue
		}
		v, err := h.viewCapped(c.DropID)
		if errors.Is(err, metadb.ErrNotFound) {
			// Deleted between the journal read and this one. Absence is the
			// truth either way.
			out = append(out, changeOut{Deleted: c.DropID})
			continue
		}
		if err != nil {
			writeDBError(w, err)
			return
		}
		so := h.resolvedRow(v, u.IsAdmin())
		out = append(out, changeOut{Drop: &so})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"changes": out, "cursor": batch.Next, "more": batch.More,
	})
}
