package api

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"hyperdrop/server/internal/metadb"
)

// sharedOut is one row of Shared with me: the share as the person it is
// shared with reads it (granteeRow), when the newest grant reaching them was
// made and by whom.
type sharedOut struct {
	shareOut
	GrantedAt time.Time `json:"grantedAt"`
	GrantedBy string    `json:"grantedBy"`
}

// sharedWithMe is GET /api/shared-with-me: a page of the shares others have
// shared with the caller, newest grant first, in the shape the owner's
// listing pages by cursor (limit, after, nextCursor). The answer's cursor is
// read before the page, so the feed continued from it misses nothing the
// page does not already show.
func (h *handler) sharedWithMe(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	query := r.URL.Query()
	q := metadb.SharedQuery{Grantee: u.Username, After: query.Get("after"),
		Limit: metadb.DefaultSharedLimit, MaxFiles: listMaxFilesPerShare}
	if v, err := strconv.Atoi(query.Get("limit")); err == nil && v > 0 {
		q.Limit = min(v, metadb.MaxListLimit)
	}
	cursor, err := h.db.GrantCursor()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	rows, next, err := h.db.SharedWithMe(q)
	if errors.Is(err, metadb.ErrBadRequest) {
		writeError(w, http.StatusBadRequest, "invalid cursor")
		return
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := make([]sharedOut, 0, len(rows))
	for _, row := range rows {
		a := shareAccess{Access: row.Access, Caller: u}
		out = append(out, sharedOut{
			shareOut:  h.granteeRow(h.viewFrom(row.Share), a),
			GrantedAt: row.GrantedAt, GrantedBy: row.GrantedBy,
		})
	}
	resp := map[string]any{"shares": out, "cursor": cursor}
	if next != "" {
		resp["nextCursor"] = next
	}
	writeJSON(w, http.StatusOK, resp)
}

// sharedWithMeChanges is GET /api/shared-with-me/changes: which shares
// changed in the caller's Shared with me since their cursor. Each entry is
// built from the share as it is now through the access rule every other
// route applies (granteeAccess): the share as the caller reads it, or its
// bare id when the caller no longer views it, whatever the journal row said.
// A cursor the journal cannot honour, and a row saying the whole list must
// be walked again, answer reset:true, and the client re-reads
// GET /api/shared-with-me. The limits are the owner feed's.
func (h *handler) sharedWithMeChanges(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	limit := changesDefaultLimit
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = min(v, changesMaxLimit)
	}
	batch, err := h.db.GrantSince(r.URL.Query().Get("since"), u.Username, limit)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	for _, c := range batch.Changes {
		if c.Reset {
			batch.Reset = true
		}
	}
	if batch.Reset {
		cursor, err := h.db.GrantCursor()
		if err != nil {
			writeRefusal(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"reset": true, "cursor": cursor})
		return
	}
	ids := make([]string, 0, len(batch.Changes))
	for _, c := range batch.Changes {
		if !c.Removed {
			ids = append(ids, c.ShareID)
		}
	}
	shares, err := h.db.SharesByIDPage(ids, listMaxFilesPerShare, listMaxFilesPerPage)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	byID := make(map[string]metadb.Share, len(shares))
	for _, d := range shares {
		byID[d.ID] = d
	}
	type changeOut struct {
		Share   *shareOut `json:"share,omitempty"`
		Removed string    `json:"removed,omitempty"`
	}
	out := make([]changeOut, 0, len(batch.Changes))
	for _, c := range batch.Changes {
		d, ok := byID[c.ShareID]
		if c.Removed || !ok {
			out = append(out, changeOut{Removed: c.ShareID})
			continue
		}
		v := viewOf(d)
		a, _, err := h.granteeAccess(v, u.Username)
		if err != nil {
			if !errors.Is(err, metadb.ErrNotFound) {
				log.Printf("shared with me: reading %s's access to %s: %v", u.Username, c.ShareID, err)
			}
			out = append(out, changeOut{Removed: c.ShareID})
			continue
		}
		so := h.granteeRow(h.viewFrom(d), shareAccess{Access: a, Caller: u})
		out = append(out, changeOut{Share: &so})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"changes": out, "cursor": batch.Next, "more": batch.More,
	})
}
