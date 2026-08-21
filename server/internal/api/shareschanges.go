package api

import (
	"errors"
	"net/http"
	"strconv"

	"hyperdrop/server/internal/store"
)

// Changes page bounds: each entry may cost a disk read to resolve, so the
// page is capped like the listing.
const (
	changesDefaultLimit = 500
	changesMaxLimit     = 2000
)

// shareChanges answers which shares changed since the caller's cursor: full
// listing rows for upserts, bare ids for deletions. A cursor the journal
// cannot honour (another boot's instance, or older than the ring's tail)
// answers reset:true, and the client re-walks GET /api/shares.
func (h *handler) shareChanges(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	limit := changesDefaultLimit
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = min(v, changesMaxLimit)
	}
	batch := h.journal.Since(r.URL.Query().Get("since"), u.Username, u.IsAdmin(), limit)
	if batch.reset {
		writeJSON(w, http.StatusOK, map[string]any{"reset": true, "cursor": batch.next})
		return
	}
	type changeOut struct {
		Share   *shareOut `json:"share,omitempty"`
		Deleted string    `json:"deleted,omitempty"`
	}
	out := make([]changeOut, 0, len(batch.entries))
	for _, e := range batch.entries {
		if e.deleted {
			out = append(out, changeOut{Deleted: e.shareID})
			continue
		}
		sh, err := h.st.GetCapped(e.shareID, listMaxFilesPerShare)
		if errors.Is(err, store.ErrNotFound) {
			// Deleted between the journal write and this read; its tombstone
			// may have coalesced away. Absence is the truth either way.
			out = append(out, changeOut{Deleted: e.shareID})
			continue
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !u.IsAdmin() && sh.Owner != u.Username {
			continue
		}
		so := toShareOut(sh, u.IsAdmin())
		so.HasPoster = h.st.HasPoster(sh.ID)
		so.Incoming = h.incomingFor(sh)
		out = append(out, changeOut{Share: &so})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"changes": out, "cursor": batch.next, "more": batch.more,
	})
}
