package api

import (
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"sync"
	"time"

	"hyperdrop/server/internal/auditlog"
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

// errRevokedSource refuses a non-administrator's change of owner of a share
// holding a server folder their allowlist no longer covers: handing it over
// must not bring the folder back, nor keep its owner a way to read it.
var errRevokedSource = refuse(http.StatusConflict, "not-allowed",
	"This share points at a server folder that was taken away from you. Ask an admin to hand it over.")

// changeOwner is POST /api/shares/{id}/owner {"username"}: the share's
// owner, or an administrator (a web session elevated), gives the share to
// another account, which must be able to sign in and be one the caller sees
// (an administrator sees every account).
//
// The refusals, in order, each before anything is held: a body that is not
// {"username"} (400 invalid); a share the caller does not view, or a live
// share (404), and one they view without owning it (403 not-allowed),
// unless they are an administrator; the owner named as the new owner (400
// invalid); a new owner the caller does not see, that is no account or that
// cannot sign in (404 not-found, one answer for the three); a server folder
// still shown that the new owner's allowlist does not cover (409
// not-allowed); a share holding a folder taken away from its owner, when the
// caller is no administrator (409 not-allowed, errRevokedSource); a share
// with a file still uploading, a publish open, a copy reading it or itself a
// copy still being made (409 share-busy); and a new owner without room for
// it under their quota (507 quota, naming none of their figures). Only then
// is an administrator who is not the owner asked for the web elevation (403
// web-elevation-required), so a refusal the request gets anyway spends none.
//
// The change itself is metadb.ChangeOwner, made under the share's idle hold
// (sharefs.HoldIdle), so no write can start between the check that nothing
// is writing and the commit; a hold refused is 409 share-busy and holds
// nothing. Once committed, and before the hold is released, the share's new
// owner is noted (NoteOwner, so a request that read the old owner asks
// again) and its tiles and poster are counted to the new owner. After the
// release, the share's sources are read again and any the new owner's
// allowlist does not grant is revoked (revokeUngrantedSources); a source
// already revoked stays revoked: only an edit of the new owner's allowlist
// restores it. The hold is also released if the change panics. The old owner
// keeps a grant of View alone, unless the share is a Receive Inbox, and
// the new owner is owed a notice unless they made the change. The answer is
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
		writeInvalidBody(w, err, `expected {"username": "<account>"}`)
		return
	}
	caller := reqUser(r)
	id := r.PathValue("id")
	v, _, err := h.shareFor(id, caller, rightOwner, h.viewMeta)
	asAdmin := false
	if err != nil {
		if !caller.IsAdmin() {
			writeRefusal(w, err)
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
		asAdmin = true
	}
	if req.Username == v.Owner {
		writeErrorCode(w, http.StatusBadRequest, "invalid", "The share already belongs to "+v.Owner+".")
		return
	}
	to, name, err := h.newOwner(caller, req.Username)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	// Storage is charged to a share's owner, so an owner held to a limit
	// does not move a share onto an account that has none: only an
	// administrator, who sets the limits, does that.
	if !caller.IsAdmin() && caller.QuotaBytes != 0 && to.QuotaBytes == 0 {
		writeRefusal(w, errNewOwnerUnlimited(name))
		return
	}
	if err := h.ownerChangeRefusal(caller, v, to, name); err != nil {
		writeRefusal(w, err)
		return
	}
	if asAdmin && !h.adminElevated(w, r) {
		return
	}
	hold, ok := h.fs.HoldIdle(v.ID)
	if !ok {
		writeRefusal(w, errOwnerBusy)
		return
	}
	var once sync.Once
	release := func() { once.Do(hold) }
	defer release()
	if h.ownerHeld != nil {
		h.ownerHeld(v.ID)
	}
	err = h.db.ChangeOwner(metadb.OwnerChange{ShareID: v.ID, From: v.Owner, To: to.Username, By: caller.Username,
		KeepGrant: !v.Inbox, Notify: caller.Username != to.Username, Now: time.Now(), MayUse: linked.Granted,
		Held: func() int64 { return h.heldByNewOwner(v.ID, to.Username) }})
	if err != nil {
		release()
		switch {
		case errors.Is(err, metadb.ErrShareBusy):
			err = errOwnerBusy
		case errors.Is(err, metadb.ErrQuota):
			err = noRoomFor(name)
		case errors.Is(err, metadb.ErrUserNotFound):
			err = errNoNewOwner
		}
		writeRefusal(w, err)
		return
	}
	h.fs.NoteOwner(v.ID, to.Username)
	h.fs.RecountSidecars(v.ID, to.Username)
	release()
	if h.auditOn() {
		h.auditShare(r, auditlog.ActOwnerChanged, v, auditlog.FieldChanged{Field: "owner", Old: v.Owner, New: to.Username})
	}
	if err := h.revokeUngrantedSources(v.ID, to.Username); err != nil {
		log.Printf("share %s: revoking the sources %s may not use: %v", v.ID, to.Username, err)
	}
	writeJSON(w, http.StatusOK, map[string]string{"owner": to.Username})
}

// revokeUngrantedSources revokes the sources the share holds now, read again
// after the change committed, that owner's allowlist does not grant. A source
// already revoked is left as it is.
func (h *handler) revokeUngrantedSources(shareID, owner string) error {
	d, err := h.db.ShareCapped(shareID, 1)
	if err != nil {
		return err
	}
	var paths []string
	for _, src := range d.Sources {
		if !src.Revoked() {
			paths = append(paths, src.Path)
		}
	}
	if len(paths) == 0 {
		return nil
	}
	return h.revokeUngranted(shareID, owner, paths)
}

// newOwner resolves the account named as a share's new owner as caller sees
// it, and the name a refusal calls them by (their name, the company login's
// when it gives one, else the one an administrator set, else their
// username): errNoNewOwner for a name caller does not see, that is no
// account or that cannot sign in, one answer after the same statement.
func (h *handler) newOwner(caller metadb.User, username string) (metadb.User, string, error) {
	p, err := h.db.VisiblePerson(caller, username)
	if errors.Is(err, metadb.ErrNotFound) {
		return metadb.User{}, "", errNoNewOwner
	}
	if err != nil {
		return metadb.User{}, "", err
	}
	to, err := h.db.User(p.Username)
	if errors.Is(err, metadb.ErrUserNotFound) {
		return metadb.User{}, "", errNoNewOwner
	}
	if err != nil {
		return metadb.User{}, "", err
	}
	name := p.DisplayName
	if name == "" {
		name = p.Username
	}
	return to, name, nil
}

// ownerChangeRefusal is what refuses giving v to the account to (called name)
// before anything is held, from the share as read and this process's own
// state: a server folder still shown that to's allowlist does not cover; a
// folder taken away from the owner, when caller is no administrator; a share
// still being written (a file uploading, a publish open, a copy reading it
// or itself a copy still being made); and, advisory, to's room for the
// share's bytes, tiles and poster beside what to's account and uploads hold,
// and for its files. The transaction and the idle hold decide again.
func (h *handler) ownerChangeRefusal(caller metadb.User, v shareView, to metadb.User, name string) error {
	revoked := false
	for _, src := range v.Sources {
		if src.Revoked() {
			revoked = true
			continue
		}
		if !linked.Granted(to.IsAdmin(), to.SourceRoots, src.Path) {
			return refuse(http.StatusConflict, "not-allowed", name+" can't use the server folder this share shows.")
		}
	}
	if revoked && !caller.IsAdmin() {
		return errRevokedSource
	}
	if v.CopyingFrom != "" || v.FileCount != v.Committed || h.fs.HasOpenPublish(v.ID) || h.copies.reading(v.ID) {
		return errOwnerBusy
	}
	if err := h.copyRoom(to, v); errors.Is(err, metadb.ErrQuota) {
		return noRoomFor(name)
	} else if err != nil {
		return err
	}
	return nil
}

// heldByNewOwner is what owner's quota charges beyond committed bytes once
// share id is theirs: what their account holds (sharefs.QuotaHeld, as
// copyRoom's ownerRoom counts it) and the share's own tiles and poster. The
// sum saturates.
func (h *handler) heldByNewOwner(id, owner string) int64 {
	held, own := h.fs.QuotaHeld(owner, ""), h.fs.ShareSidecarBytes(id)
	if own > math.MaxInt64-held {
		return math.MaxInt64
	}
	return held + own
}

// noRoomFor is the quota refusal of a change of owner, naming the new owner
// and none of their figures.
// errNewOwnerUnlimited refuses the hand-over of an owner with a storage
// limit to an account with none.
func errNewOwnerUnlimited(name string) error {
	return refuse(http.StatusForbidden, "not-allowed", "Only an admin can give a share to "+name+".")
}

func noRoomFor(name string) error {
	return refuse(http.StatusInsufficientStorage, "quota", name+" doesn't have room for this share.")
}
