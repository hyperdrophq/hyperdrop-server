package api

import (
	"cmp"
	"errors"
	"log"
	"net/http"
	"slices"
	"time"

	"hyperdrop/server/internal/metadb"
)

// sharedOut is one row of Shared with me: the share as the person it is
// shared with reads it (granteeRow), when the newest grant reaching them was
// made and by whom. The granter is named only when it is the caller, the
// share's owner or a person the caller sees (granterNamed), and omitted
// otherwise.
type sharedOut struct {
	shareOut
	GrantedAt time.Time `json:"grantedAt"`
	GrantedBy string    `json:"grantedBy,omitempty"`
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
		Limit:    limitParam(query, metadb.DefaultSharedLimit, metadb.MaxListLimit),
		MaxFiles: listMaxFilesPerShare}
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
	granters := make([]string, 0, len(rows))
	for _, row := range rows {
		granters = append(granters, row.GrantedBy)
	}
	seen, _, err := h.db.SeenAmong(u, slices.Compact(slices.Sorted(slices.Values(granters))), nil)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	owners := make([]string, 0, len(rows))
	for _, row := range rows {
		owners = append(owners, row.Share.Owner)
	}
	ownerNames := h.displayNamesOf(owners)
	shareIDs := make([]string, 0, len(rows))
	for _, row := range rows {
		shareIDs = append(shareIDs, row.Share.ID)
	}
	people, err := h.peopleCounts(shareIDs)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := make([]sharedOut, 0, len(rows))
	for _, row := range rows {
		a := shareAccess{Access: row.Access, Caller: u}
		so := sharedOut{shareOut: h.granteeRowNamed(h.viewFrom(row.Share), a, ownerNames[row.Share.Owner]),
			GrantedAt: row.GrantedAt}
		so.People = people[row.Share.ID]
		if granterNamed(row.GrantedBy, u.Username, row.Share.Owner, seen) {
			so.GrantedBy = row.GrantedBy
		}
		out = append(out, so)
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
	limit := limitParam(r.URL.Query(), changesDefaultLimit, changesMaxLimit)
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
	out, err := h.sharedChangeEntries(u, batch.Changes)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"changes": out, "cursor": batch.Next, "more": batch.More,
	})
}

// sharedChange is one entry of the grantee feed: the share as the caller
// reads it, or the bare id of one they no longer view. Seq is the journal
// row it was read from; Notify, on a share, says a grant made with Notify on
// gave it to the caller since the cursor read from, which a desktop app
// tells its owner of once per Seq. At and Actor ride a Notify entry: when
// that grant was made, the instant who announces it is decided at (the
// shareAdded push judges presence at the same instant), and the person who
// made it as the push names them (noticeActor), omitted where the push
// names nobody.
type sharedChange struct {
	Share   *shareOut  `json:"share,omitempty"`
	Removed string     `json:"removed,omitempty"`
	Seq     int64      `json:"seq,omitempty"`
	Notify  bool       `json:"notify,omitempty"`
	At      *time.Time `json:"at,omitempty"`
	Actor   string     `json:"actor,omitempty"`
}

// sharedChangeEntries builds the entries for changes from the shares as
// they are now. An entry is a share object only when the caller views the
// share this moment (granteeAccess); a share that is gone, expired or
// otherwise not viewed is its bare id, whatever the journal row said. The
// shares are read in one batch within the page's file budget, and the
// caller's access to them, the owners' display names, which of the notify
// entries' actors the caller sees and those actors' display names in one
// statement each.
func (h *handler) sharedChangeEntries(u metadb.User, changes []metadb.GrantChange) ([]sharedChange, error) {
	ids := make([]string, 0, len(changes))
	for _, c := range changes {
		if !c.Removed {
			ids = append(ids, c.ShareID)
		}
	}
	shares, err := h.db.SharesByIDPage(ids, listMaxFilesPerShare, listMaxFilesPerPage)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]metadb.Share, len(shares))
	read := make([]string, 0, len(shares))
	for _, d := range shares {
		byID[d.ID] = d
		read = append(read, d.ID)
	}
	now := time.Now()
	access, err := h.db.AccessesStanding(read, u.Username, now)
	if err != nil {
		log.Printf("shared with me: reading %s's access to %d shares: %v", u.Username, len(read), err)
		access = map[string]metadb.GranteeAccess{}
	}
	viewed := make(map[string]metadb.Access, len(read))
	var owners, actors []string
	for _, c := range changes {
		d, ok := byID[c.ShareID]
		if c.Removed || !ok {
			continue
		}
		ga, ok := access[c.ShareID]
		if !ok {
			continue
		}
		a, err := grantAllows(viewOf(d), ga, now)
		if err != nil {
			continue
		}
		viewed[c.ShareID] = a
		owners = append(owners, d.Owner)
		if c.Notify && c.Actor != "" {
			actors = append(actors, c.Actor)
		}
	}
	ownerNames := h.displayNamesOf(owners)
	viewedIDs := make([]string, 0, len(viewed))
	for id := range viewed {
		viewedIDs = append(viewedIDs, id)
	}
	people, err := h.peopleCounts(viewedIDs)
	if err != nil {
		return nil, err
	}
	actors = slices.Compact(slices.Sorted(slices.Values(actors)))
	seen := map[string]bool{}
	if len(actors) > 0 {
		if seen, _, err = h.db.SeenAmong(u, actors, nil); err != nil {
			return nil, err
		}
	}
	actorNames := h.displayNamesOf(actors)
	out := make([]sharedChange, 0, len(changes))
	for _, c := range changes {
		d, ok := byID[c.ShareID]
		a, viewing := viewed[c.ShareID]
		if c.Removed || !ok || !viewing {
			out = append(out, sharedChange{Removed: c.ShareID, Seq: c.Seq})
			continue
		}
		so := h.granteeRowNamed(h.viewFrom(d), shareAccess{Access: a, Caller: u}, ownerNames[d.Owner])
		so.People = people[d.ID]
		entry := sharedChange{Share: &so, Seq: c.Seq, Notify: c.Notify}
		if c.Notify {
			at := c.At
			entry.At = &at
			if actorNamed(u, metadb.Notice{Kind: metadb.NoticeAdded, Actor: c.Actor}, d.Owner, seen) {
				entry.Actor = cmp.Or(actorNames[c.Actor], c.Actor)
			}
		}
		out = append(out, entry)
	}
	return out, nil
}

// displayNamesOf is the display names of the accounts names (with
// repeats) names, one read for all of them, "" for an account with none;
// a read that fails is logged and names nobody.
func (h *handler) displayNamesOf(names []string) map[string]string {
	names = slices.Compact(slices.Sorted(slices.Values(names)))
	out, err := h.db.DisplayNames(names)
	if err != nil {
		log.Printf("reading the display names of %d accounts: %v", len(names), err)
		return map[string]string{}
	}
	return out
}
