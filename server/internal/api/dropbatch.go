package api

import (
	"encoding/json"
	"io"
	"log"
	"net/http"

	"hyperdrop/server/internal/dropid"
	"hyperdrop/server/internal/metadb"
)

// How many drop ids one batch request may name. Matches the downloads
// question's cap: one bulk pane selection is the loaded listing window,
// which is never larger than this.
const maxDropBatch = 1000

type batchFail struct {
	ID    string `json:"id"`
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
}

// failErr reports one id's failure the way the single-drop routes report
// theirs: the same machine-readable code and the same wording, so a bulk
// pane need not know which route it came from.
func failErr(id string, err error) batchFail {
	_, code, msg := dbErrStatus(err)
	return batchFail{ID: id, Error: msg, Code: code}
}

// readDropIDs parses {"ids":[...]} from the body: non-empty, capped,
// first-occurrence order with duplicates dropped.
func readDropIDs(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || len(body) == 0 {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return nil, false
	}
	var req struct {
		IDs []string `json:"ids"`
	}
	if json.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return nil, false
	}
	if len(req.IDs) == 0 {
		writeError(w, http.StatusBadRequest, "ids is required")
		return nil, false
	}
	if len(req.IDs) > maxDropBatch {
		writeError(w, http.StatusRequestEntityTooLarge, "too many ids (limit 1000)")
		return nil, false
	}
	seen := make(map[string]bool, len(req.IDs))
	out := make([]string, 0, len(req.IDs))
	for _, id := range req.IDs {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		writeError(w, http.StatusBadRequest, "ids is required")
		return nil, false
	}
	return out, true
}

// deleteDrops removes many drops the caller owns in one request. Per-id
// failures stay in "failed"; the rest still delete. A missing or foreign id
// is not-found, the same as DELETE /api/drops/{id}.
func (h *handler) deleteDrops(w http.ResponseWriter, r *http.Request) {
	ids, ok := readDropIDs(w, r)
	if !ok {
		return
	}
	u := reqUser(r)
	deleted := make([]string, 0, len(ids))
	failed := make([]batchFail, 0)
	for _, id := range ids {
		if err := h.deleteOwned(id, u); err != nil {
			failed = append(failed, failErr(id, err))
			continue
		}
		deleted = append(deleted, id)
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted, "failed": failed})
}

func (h *handler) deleteOwned(id string, u metadb.User) error {
	if err := h.ownsDrop(id, u); err != nil {
		return err
	}
	if err := h.db.DeleteDrop(id); err != nil {
		return err
	}
	// The rows are gone, so the drop is gone; a directory left behind is
	// the boot orphan pass's to remove.
	if err := h.fs.RemoveDrop(id); err != nil {
		log.Printf("delete %s: removing directory: %v", id, err)
	}
	return nil
}

// ownsDrop is the ownership gate without a response and without a source
// walk: a batch cannot abort the whole request on one missing id, and a
// delete has no use for what the drop holds. A drop of another account
// answers ErrNotFound, indistinguishable from one that does not exist.
func (h *handler) ownsDrop(id string, u metadb.User) error {
	if !dropid.ValidID(id) {
		return metadb.ErrNotFound
	}
	d, err := h.db.DropCapped(id, 1)
	if err != nil {
		return err
	}
	if d.Owner != u.Username && !u.IsAdmin() {
		return metadb.ErrNotFound
	}
	return nil
}

// ownedRow is ownsDrop for the batch edit, which answers the row it wrote
// and so needs the view the single-drop routes gate on.
func (h *handler) ownedRow(id string, u metadb.User) (dropView, error) {
	if !dropid.ValidID(id) {
		return dropView{}, metadb.ErrNotFound
	}
	v, err := h.viewCapped(id)
	if err != nil {
		return dropView{}, err
	}
	if v.Owner != u.Username && !u.IsAdmin() {
		return dropView{}, metadb.ErrNotFound
	}
	return v, nil
}

type editDropsReq struct {
	IDs              []string `json:"ids"`
	Password         *string  `json:"password"`
	ExpiresInSeconds *int64   `json:"expiresInSeconds"`
}

// editDrops applies one password and/or expiry change to many drops the
// caller owns. The fields use PATCH /api/drops/{id} pointer semantics.
// Name, entry, gallery and catch-only fields are not accepted: a bulk
// pane only ever sets or clears a password or an expiry. One bcrypt of the
// password covers every drop.
func (h *handler) editDrops(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || len(body) == 0 {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	var req editDropsReq
	if json.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.IDs) == 0 {
		writeError(w, http.StatusBadRequest, "ids is required")
		return
	}
	if len(req.IDs) > maxDropBatch {
		writeError(w, http.StatusRequestEntityTooLarge, "too many ids (limit 1000)")
		return
	}
	if req.Password == nil && req.ExpiresInSeconds == nil {
		writeError(w, http.StatusBadRequest, "nothing to change")
		return
	}
	if req.ExpiresInSeconds != nil && *req.ExpiresInSeconds < 0 {
		writeError(w, http.StatusBadRequest, "negative duration")
		return
	}
	seen := make(map[string]bool, len(req.IDs))
	ids := make([]string, 0, len(req.IDs))
	for _, id := range req.IDs {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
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
	updated := make([]any, 0, len(ids))
	failed := make([]batchFail, 0)
	for _, id := range ids {
		row, fail := h.editOwned(id, u, req, hash)
		if fail != nil {
			fail.ID = id
			failed = append(failed, *fail)
			continue
		}
		updated = append(updated, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": updated, "failed": failed})
}

// editOwned applies one batch row's change through the shared edit, so a
// bulk pane and a single PATCH refuse the same things in the same words.
func (h *handler) editOwned(id string, u metadb.User, req editDropsReq, hash string) (any, *batchFail) {
	v, err := h.ownedRow(id, u)
	if err != nil {
		fail := failErr(id, err)
		return nil, &fail
	}
	edit := dropUpdate{Password: req.Password, ExpiresInSeconds: req.ExpiresInSeconds}
	edited, status, code, msg := h.applyEdit(v, u, edit, hash)
	if status != 0 {
		return nil, &batchFail{ID: id, Error: msg, Code: code}
	}
	return h.resolvedRow(edited, u.IsAdmin()), nil
}
