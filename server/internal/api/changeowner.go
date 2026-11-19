package api

import (
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

// errOwnerBusy refuses a change of owner while something is still writing
// into the share or copying it.
var errOwnerBusy = refuse(http.StatusConflict, "share-busy",
	"The share has an upload, a publish or a copy in progress. Try again once it has finished.")

// errNoNewOwner is the one answer for a new owner that is no account, one
// the caller does not see, and one that cannot sign in.
var errNoNewOwner = refuse(http.StatusNotFound, "not-found", "There is no one by that name to give this share to.")

// changeOwner is POST /api/shares/{id}/owner {"username"}, on a Teams
// server: the share's owner, or an administrator (a web session elevated),
// gives the share to another account, which must be able to sign in and be
// one the caller sees (an administrator sees every account).
//
// The refusals, in order: a body that is not {"username"} (400 invalid); a
// share the caller does not view, or a live share (404), and one they view
// without owning it (403 not-allowed), unless they are an administrator;
// the owner named as the new owner (400 invalid); a new owner the caller
// does not see, that is no account or that cannot sign in (404 not-found,
// one answer for the three); a share showing a server folder the new
// owner's allowlist does not cover (409 not-allowed); a share a copy is
// reading, or with an upload, a publish or a copy into it still under way
// (409 share-busy); and a new owner without room for it under their quota
// (507 quota, naming none of their figures). The change itself is
// metadb.ChangeOwner, made under the share's idle hold (sharefs.HoldIdle),
// so no write can start between the check that nothing is writing and the
// commit; once committed, the share's new owner is noted (NoteOwner, so a
// request that read the old owner asks again), its tiles and poster are
// counted to the new owner, and its sources are settled against the new
// owner's allowlist as it reads now (settleSources). The old owner keeps a
// grant with every switch, unless the share is a Receive Inbox, and the new
// owner is owed a notice unless they made the change. The answer is
// {"owner": "<username>"}.
func (h *handler) changeOwner(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
	if err == nil {
		err = decodeRequest(body, &req)
	}
	if err != nil || req.Username == "" {
		msg := `expected {"username": "<account>"}`
		if err != nil {
			if named := badJSONMessage(err); named != "invalid JSON" {
				msg = named
			}
		}
		writeErrorCode(w, http.StatusBadRequest, "invalid", msg)
		return
	}
	caller := reqUser(r)
	id := r.PathValue("id")
	v, _, err := h.shareFor(id, caller, rightOwner, h.viewMeta)
	if err != nil {
		if !caller.IsAdmin() {
			writeRefusal(w, err)
			return
		}
		if !h.adminElevated(w, r) {
			return
		}
		if !shareid.ValidID(id) {
			writeRefusal(w, metadb.ErrNotFound)
			return
		}
		if v, err = h.viewMeta(id); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if req.Username == v.Owner {
		writeErrorCode(w, http.StatusBadRequest, "invalid", "The share already belongs to "+v.Owner+".")
		return
	}
	p, err := h.db.VisiblePerson(caller, req.Username)
	if errors.Is(err, metadb.ErrNotFound) {
		writeRefusal(w, errNoNewOwner)
		return
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	to, err := h.db.User(p.Username)
	if errors.Is(err, metadb.ErrUserNotFound) {
		writeRefusal(w, errNoNewOwner)
		return
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	name := p.DisplayName
	if name == "" {
		name = p.Username
	}
	for _, src := range v.Sources {
		if !linked.Granted(to.IsAdmin(), to.SourceRoots, src.Path) {
			writeErrorCode(w, http.StatusConflict, "not-allowed", name+" can't use the server folder this share shows.")
			return
		}
	}
	if h.copies.reading(v.ID) {
		writeRefusal(w, errOwnerBusy)
		return
	}
	noRoom := refuse(http.StatusInsufficientStorage, "quota", name+" doesn't have room for this share.")
	if err := h.copyRoom(to, v); errors.Is(err, metadb.ErrQuota) {
		writeRefusal(w, noRoom)
		return
	} else if err != nil {
		writeRefusal(w, err)
		return
	}
	release, ok := h.fs.HoldIdle(v.ID)
	if !ok {
		writeRefusal(w, errOwnerBusy)
		return
	}
	defer release()
	err = h.db.ChangeOwner(metadb.OwnerChange{ShareID: v.ID, From: v.Owner, To: to.Username, By: caller.Username,
		KeepGrant: !v.Inbox, Notify: caller.Username != to.Username, Now: time.Now()})
	switch {
	case errors.Is(err, metadb.ErrShareBusy):
		err = errOwnerBusy
	case errors.Is(err, metadb.ErrQuota):
		err = noRoom
	case errors.Is(err, metadb.ErrUserNotFound):
		err = errNoNewOwner
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	h.fs.NoteOwner(v.ID, to.Username)
	h.fs.RecountSidecars(v.ID, to.Username)
	if len(v.Sources) > 0 {
		if err := h.settleSources(v.ID, to.Username); err != nil {
			log.Printf("share %s: settling its sources for %s: %v", v.ID, to.Username, err)
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"owner": to.Username})
}

// settleSources brings every source of the linked share to what owner's
// allowlist, read now, grants: a revoked source it grants is restored, and a
// source it does not grant is revoked. A change of owner checks each source
// against the allowlist its request read; an administrator's narrowing that
// committed after that read is caught here, and one that commits after this
// read finds the share in its own second pass (revokeLateSources). A share
// that has changed hands again since is the next change's to settle.
func (h *handler) settleSources(shareID, owner string) error {
	u, err := h.db.User(owner)
	if err != nil {
		return err
	}
	d, err := h.db.ShareCapped(shareID, 1)
	if err != nil {
		return err
	}
	var flips []metadb.SourceAccess
	for _, src := range d.Sources {
		granted := linked.Granted(u.IsAdmin(), u.SourceRoots, src.Path)
		switch {
		case granted && src.Revoked():
			flips = append(flips, metadb.SourceAccess{ShareID: d.ID, Source: src.Path})
		case !granted && !src.Revoked():
			flips = append(flips, metadb.SourceAccess{ShareID: d.ID, Source: src.Path, Revoke: true,
				Files: h.listedCount(d, src.Path)})
		}
	}
	if len(flips) == 0 {
		return nil
	}
	_, err = h.db.UpdateUserAccess(owner, metadb.Settings{}, flips, false)
	if errors.Is(err, metadb.ErrNotFound) {
		return nil
	}
	return err
}
