package api

import (
	"net/http"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// How many share ids one batch request may name. Matches the downloads
// question's cap: one bulk pane selection is the loaded listing window,
// which is never larger than this.
const maxShareBatch = 1000

type batchFail struct {
	ID    string `json:"id"`
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
}

// failErr reports one id's failure the way the single-share routes report
// theirs: the same machine-readable code and the same wording, so a bulk
// pane need not know which route it came from.
func failErr(id string, err error) batchFail {
	r := refusalOf(err)
	return batchFail{ID: id, Error: r.msg, Code: r.code}
}

// readShareIDs parses {"ids":[...]} from the body: non-empty, capped,
// first-occurrence order with duplicates dropped.
func readShareIDs(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	var req struct {
		IDs []string `json:"ids"`
	}
	if !decodeJSONBody(w, r, 1<<20, &req) || !checkBatchIDs(w, req.IDs) {
		return nil, false
	}
	out := uniqueIDs(req.IDs)
	if len(out) == 0 {
		writeError(w, http.StatusBadRequest, "ids is required")
		return nil, false
	}
	return out, true
}

// checkBatchIDs refuses an empty ids list and one over maxShareBatch.
func checkBatchIDs(w http.ResponseWriter, ids []string) bool {
	if len(ids) == 0 {
		writeError(w, http.StatusBadRequest, "ids is required")
		return false
	}
	if len(ids) > maxShareBatch {
		writeError(w, http.StatusRequestEntityTooLarge, "too many ids (limit 1000)")
		return false
	}
	return true
}

// uniqueIDs keeps the first occurrence of each non-empty id, in order.
func uniqueIDs(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// deleteShares removes many shares the caller owns in one request. Per-id
// failures stay in "failed"; the rest still delete. A missing id, or one the
// caller may not view, is not-found, and one they view without owning it
// not-allowed, the same as DELETE /api/shares/{id}.
func (h *handler) deleteShares(w http.ResponseWriter, r *http.Request) {
	ids, ok := readShareIDs(w, r)
	if !ok {
		return
	}
	u := reqUser(r)
	deleted := make([]string, 0, len(ids))
	failed := make([]batchFail, 0)
	for _, id := range ids {
		if err := h.deleteOwned(r, id, u); err != nil {
			failed = append(failed, failErr(id, err))
			continue
		}
		deleted = append(deleted, id)
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted, "failed": failed})
}

// deleteOwned gates on the view without a source walk: a delete has no use for
// what the share holds. A share u does not view is its not-found failure, one
// u views without owning its not-allowed. A delete is recorded as the
// caller's (r).
func (h *handler) deleteOwned(r *http.Request, id string, u metadb.User) error {
	v, _, err := h.shareFor(id, u, rightOwner, h.viewMeta)
	if err != nil {
		return err
	}
	if err := h.copySourceRefusal(id); err != nil {
		return err
	}
	if err := h.removeShare(id); err != nil {
		return err
	}
	h.auditShare(r, auditlog.ActShareDeleted, v, nil)
	return nil
}

type editSharesReq struct {
	IDs              []string `json:"ids"`
	Password         *string  `json:"password"`
	ExpiresInSeconds *int64   `json:"expiresInSeconds"`
	Pinned           *bool    `json:"pinned"`
	LinksOff         *bool    `json:"linksOff,omitempty"`
}

// editShares applies one password, expiry, pin and/or links change to many
// shares the caller owns. The fields use PATCH /api/shares/{id} pointer
// semantics. Name, entry, gallery and inbox-only fields are not accepted: a
// bulk pane only ever sets or clears a password, an expiry, a pin or the
// links. One bcrypt of the password covers every share.
func (h *handler) editShares(w http.ResponseWriter, r *http.Request) {
	var req editSharesReq
	if !decodeJSONBody(w, r, 1<<20, &req) || !checkBatchIDs(w, req.IDs) {
		return
	}
	if req.Password == nil && req.ExpiresInSeconds == nil && req.Pinned == nil && req.LinksOff == nil {
		writeError(w, http.StatusBadRequest, "nothing to change")
		return
	}
	if req.ExpiresInSeconds != nil && *req.ExpiresInSeconds < 0 {
		writeError(w, http.StatusBadRequest, "negative duration")
		return
	}
	ids := uniqueIDs(req.IDs)
	if len(ids) == 0 {
		writeError(w, http.StatusBadRequest, "ids is required")
		return
	}

	var hash string
	if req.Password != nil {
		var ok bool
		if hash, ok = hashPassword(w, *req.Password); !ok {
			return
		}
	}

	u := reqUser(r)
	updated := make([]shareOut, 0, len(ids))
	failed := make([]batchFail, 0)
	pinAt := time.Now().UTC()
	for _, id := range ids {
		row, fail := h.editOwned(r, id, u, req, hash, pinAt)
		if fail != nil {
			failed = append(failed, *fail)
			continue
		}
		updated = append(updated, row)
	}
	if len(updated) > 0 {
		done := make([]string, len(updated))
		for i, row := range updated {
			done[i] = row.ID
		}
		people := h.writtenCounts(done)
		for i := range updated {
			updated[i].People = people[updated[i].ID]
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": updated, "failed": failed})
}

// editOwned applies one batch row's change through the shared edit, so a
// bulk pane and a single PATCH refuse the same things in the same words.
// What it changed is recorded as the caller's (r).
func (h *handler) editOwned(r *http.Request, id string, u metadb.User, req editSharesReq, hash string, pinAt time.Time) (shareOut, *batchFail) {
	v, a, err := h.shareFor(id, u, rightOwner, h.viewCapped)
	if err != nil {
		fail := failErr(id, err)
		return shareOut{}, &fail
	}
	edit := shareUpdate{Password: req.Password, ExpiresInSeconds: req.ExpiresInSeconds, Pinned: req.Pinned,
		LinksOff: req.LinksOff, pinAt: pinAt}
	edited, err := h.applyEdit(r, v, a.OwnerUser, edit, hash)
	if err != nil {
		fail := failErr(id, err)
		return shareOut{}, &fail
	}
	return h.resolvedRow(edited), nil
}
