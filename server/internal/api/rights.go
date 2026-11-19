package api

import (
	"errors"
	"log"
	"net/http"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

// shareRight is what a share route needs of its caller. View is every
// grant's; Add, Edit, Delete and Share are a grant's switches; Write is Add
// or Edit; Owner is the share's owner alone, whatever switches a grant
// carries.
type shareRight int

const (
	rightView shareRight = iota
	rightAdd
	rightEdit
	rightDelete
	rightShare
	rightWrite
	rightOwner
)

// shareAccess is what the caller may do on the share a route resolved:
// metadb's Access, the caller, and the share's owner, whose account every
// quota and ledger call names.
type shareAccess struct {
	metadb.Access
	Caller, OwnerUser metadb.User
}

// ownerAccess is what a share's owner holds on it.
var ownerAccess = metadb.Access{Owner: true, View: true,
	Rights: metadb.Rights{Add: true, Edit: true, Delete: true, Share: true}}

// has reports whether the access covers need.
func (a shareAccess) has(need shareRight) bool {
	if a.Owner {
		return true
	}
	if !a.View {
		return false
	}
	r := a.Rights
	switch need {
	case rightView:
		return true
	case rightAdd:
		return r.Add
	case rightEdit:
		return r.Edit
	case rightDelete:
		return r.Delete
	case rightShare:
		return r.Share
	case rightWrite:
		return r.Add || r.Edit
	}
	return false
}

// shareFor reads share id through read for the account u and answers what
// u may do on it, refusing a request that needs more. The owner passes for
// any need with the share read as it stands. Anyone else, an administrator
// included, holds only what grants give them (metadb.AccessOf): a share they
// do not view is metadb.ErrNotFound, the same answer as an id naming no
// share, and so is a share that has expired, a Receive Inbox, and a share
// whose owner's account is suspended or expired. A share they view without
// the right need asks for is metadb.ErrNotAllowed. It writes no response,
// since a batch cannot abort the whole request on one id.
func (h *handler) shareFor(id string, u metadb.User, need shareRight,
	read func(string) (shareView, error)) (shareView, shareAccess, error) {
	if !shareid.ValidID(id) {
		return shareView{}, shareAccess{}, metadb.ErrNotFound
	}
	v, err := read(id)
	if err != nil {
		return shareView{}, shareAccess{}, err
	}
	if v.Owner == u.Username {
		return v, shareAccess{Access: ownerAccess, Caller: u, OwnerUser: u}, nil
	}
	a, err := h.db.AccessOf(id, u.Username)
	switch {
	case errors.Is(err, metadb.ErrNotFound):
		return shareView{}, shareAccess{}, metadb.ErrNotFound
	case err != nil:
		return shareView{}, shareAccess{}, err
	case !a.View || v.Inbox || v.Expired():
		return shareView{}, shareAccess{}, metadb.ErrNotFound
	}
	owner, err := h.db.User(v.Owner)
	switch {
	case errors.Is(err, metadb.ErrUserNotFound):
		return shareView{}, shareAccess{}, metadb.ErrNotFound
	case err != nil:
		return shareView{}, shareAccess{}, err
	case !owner.Active(time.Now()):
		return shareView{}, shareAccess{}, metadb.ErrNotFound
	}
	acc := shareAccess{Access: a, Caller: u, OwnerUser: owner}
	if !acc.has(need) {
		return shareView{}, shareAccess{}, metadb.ErrNotAllowed
	}
	return v, acc, nil
}

// shareForReq is shareFor for the share the request's {id} names and the
// signed-in caller, writing the refusal itself. ok=false means the response
// has been written.
func (h *handler) shareForReq(w http.ResponseWriter, r *http.Request, need shareRight,
	read func(string) (shareView, error)) (shareView, shareAccess, bool) {
	v, a, err := h.shareFor(r.PathValue("id"), reqUser(r), need, read)
	if err != nil {
		writeRefusal(w, err)
		return shareView{}, shareAccess{}, false
	}
	return v, a, true
}

// rightsOut is the switches a share's reader holds beyond View; every one is
// always written inside the object.
type rightsOut struct {
	Add    bool `json:"add"`
	Edit   bool `json:"edit"`
	Delete bool `json:"delete"`
	Share  bool `json:"share"`
}

// rowFor is the share as the caller a route resolved reads it: the owner's
// full row (resolvedRow), or a grantee's (granteeRow).
func (h *handler) rowFor(v shareView, a shareAccess) shareOut {
	if a.Owner {
		return h.resolvedRow(v)
	}
	return h.granteeRow(v, a)
}

// granteeRow is a share as someone it is shared with reads it: the files,
// folders and how the share opens (contentRow, which carries no file's
// direct-link key: a key opens its file on the public /f/ route), with its
// owner and the caller's switches, and none of what is the owner's alone.
// The password and whether one is set, every scheduled change, the pin, an
// inbox's fields, the server folders a linked share serves and the visitor
// count are left out: an owner-only edit writes nothing to a grantee's feed,
// so a copy of them would go stale there.
func (h *handler) granteeRow(v shareView, a shareAccess) shareOut {
	so := h.contentRow(v)
	so.HasPassword, so.Password = false, ""
	so.Pending, so.PinnedAt = nil, nil
	so.Notify, so.SeenAt, so.Incoming = nil, nil, nil
	so.Source, so.Sources, so.Linked = "", nil, nil
	so.Visitors = 0
	so.Owner = v.Owner
	if id, err := h.db.IdentityOf(v.Owner); err == nil {
		so.OwnerName = id.DisplayName
	}
	so.Rights = &rightsOut{Add: a.Rights.Add, Edit: a.Rights.Edit, Delete: a.Rights.Delete, Share: a.Rights.Share}
	return so
}

// noteGranteeEvent appends a grantee's action to the share's history once
// the action has happened; the owner's own actions are not recorded. A
// history that cannot be written is logged: the action stands.
func (h *handler) noteGranteeEvent(a shareAccess, shareID, action, detail string) {
	if a.Owner {
		return
	}
	if err := h.db.RecordShareEvent(shareID, a.Caller.Username, action, detail, time.Now()); err != nil {
		log.Printf("share %s: recording %s by %s: %v", shareID, action, a.Caller.Username, err)
	}
}
