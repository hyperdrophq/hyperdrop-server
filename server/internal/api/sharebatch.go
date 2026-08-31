package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"golang.org/x/crypto/bcrypt"

	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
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

func failNotFound(id string) batchFail {
	return batchFail{ID: id, Error: "share not found", Code: "not-found"}
}

func failErr(id string, err error) batchFail {
	if errors.Is(err, store.ErrNotFound) {
		return failNotFound(id)
	}
	return batchFail{ID: id, Error: err.Error()}
}

// readShareIDs parses {"ids":[...]} from the body: non-empty, capped,
// first-occurrence order with duplicates dropped.
func readShareIDs(w http.ResponseWriter, r *http.Request) ([]string, bool) {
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
	if len(req.IDs) > maxShareBatch {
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

// deleteShares removes many shares the caller owns in one request. Per-id
// failures stay in "failed"; the rest still delete. A missing or foreign id
// is not-found, the same as DELETE /api/shares/{id}.
func (h *handler) deleteShares(w http.ResponseWriter, r *http.Request) {
	ids, ok := readShareIDs(w, r)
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

func (h *handler) deleteOwned(id string, u users.User) error {
	if err := h.ensureOwned(id, u); err != nil {
		return err
	}
	return h.st.Delete(id)
}

// ensureOwned is ownedShare without writing a response: a batch cannot
// abort the whole request on one missing id.
func (h *handler) ensureOwned(id string, u users.User) error {
	if !store.ValidID(id) {
		return store.ErrNotFound
	}
	sh, err := h.st.GetMeta(id)
	if err != nil {
		return err
	}
	if sh.Owner != u.Username && !u.IsAdmin() {
		return store.ErrNotFound
	}
	return nil
}

type editSharesReq struct {
	IDs              []string `json:"ids"`
	Password         *string  `json:"password"`
	ExpiresInSeconds *int64   `json:"expiresInSeconds"`
}

// editShares applies one password and/or expiry change to many shares the
// caller owns. The fields use PATCH /api/shares/{id} pointer semantics.
// Name, entry, gallery and receive-only fields are not accepted: a bulk
// pane only ever sets or clears a password or an expiry. One bcrypt of the
// password covers every share.
func (h *handler) editShares(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || len(body) == 0 {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	var req editSharesReq
	if json.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.IDs) == 0 {
		writeError(w, http.StatusBadRequest, "ids is required")
		return
	}
	if len(req.IDs) > maxShareBatch {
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
	if req.Password != nil && *req.Password != "" {
		b, err := bcrypt.GenerateFromPassword([]byte(*req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "hashing password")
			return
		}
		hash = string(b)
	}

	u := reqUser(r)
	now := time.Now().UTC().Truncate(time.Second)
	updated := make([]any, 0, len(ids))
	failed := make([]batchFail, 0)
	for _, id := range ids {
		row, err := h.editOwned(id, u, req, hash, now)
		if err != nil {
			failed = append(failed, failErr(id, err))
			continue
		}
		updated = append(updated, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": updated, "failed": failed})
}

func (h *handler) editOwned(id string, u users.User, req editSharesReq, hash string, now time.Time) (any, error) {
	if !store.ValidID(id) {
		return nil, store.ErrNotFound
	}
	sh, err := h.st.GetMeta(id)
	if err != nil {
		return nil, err
	}
	if sh.Owner != u.Username && !u.IsAdmin() {
		return nil, store.ErrNotFound
	}
	if sh.Receive && req.ExpiresInSeconds != nil {
		return nil, errReceiveExpiry
	}
	ownerTTL := u.MaxShareTTLSeconds
	if sh.Owner != u.Username {
		if ou, err := h.um.Get(sh.Owner); err == nil {
			ownerTTL = ou.MaxShareTTLSeconds
		} else {
			ownerTTL = 0
		}
	}
	opts := store.UpdateOptions{}
	if req.Password != nil {
		opts.SetPassword, opts.PasswordHash = true, hash
	}
	if req.ExpiresInSeconds != nil {
		opts.SetExpiry = true
		if *req.ExpiresInSeconds > 0 {
			exp := now.Add(time.Duration(*req.ExpiresInSeconds) * time.Second)
			opts.ExpiresAt = &exp
		}
		opts.ExpiresAt = clampExpiry(ownerTTL, opts.ExpiresAt, now)
	}
	updated, err := h.st.UpdateShare(id, opts)
	if err != nil {
		return nil, err
	}
	return h.resolvedRow(updated, u.IsAdmin()), nil
}

// A receive link takes no expiry: the same refusal PATCH uses, as an error
// value so a batch can fail that one id and still edit the rest.
var errReceiveExpiry = errors.New("a receive request takes no expiry")
