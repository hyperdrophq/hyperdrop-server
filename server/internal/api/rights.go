package api

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

// shareRight is what a share route needs of its caller. View is every
// grant's; Add and Edit are a grant's levels beyond View (Edit includes Add)
// and Share its switch; Write is Add or Edit; Owner is the share's owner
// alone, whatever switches a grant carries.
type shareRight int

const (
	rightView shareRight = iota
	rightAdd
	rightEdit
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
	Rights: metadb.Rights{Add: true, Edit: true, Share: true}}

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
	case rightShare:
		return r.Share
	case rightWrite:
		return r.Add || r.Edit
	}
	return false
}

// commitRights is what a commit of the caller's upload is held to: nil for
// the owner, and for anyone else the grant's switches naming the caller
// (metadb.CommitInput.Rights), so the commit's own transaction reads what
// the caller holds by then and a grant removed while the bytes arrived
// writes nothing.
func (a shareAccess) commitRights() *metadb.Rights {
	if a.Owner {
		return nil
	}
	r := a.Rights.HeldBy(a.Caller.Username)
	return &r
}

// shareFor reads share id through read for the account u and answers what
// u may do on it, refusing a request that needs more. The owner passes for
// any need with the share read as it stands. Anyone else, an administrator
// included, holds only what grants give them (granteeAccess): a share they
// do not view is metadb.ErrNotFound, the same answer as an id naming no
// share. A share they view without the right need asks for is
// metadb.ErrNotAllowed. It writes no response, since a batch cannot abort
// the whole request on one id.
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
	a, err := h.granteeAccess(v, u.Username)
	if err != nil {
		return shareView{}, shareAccess{}, err
	}
	acc := shareAccess{Access: a, Caller: u}
	if !acc.has(need) {
		return shareView{}, shareAccess{}, metadb.ErrNotAllowed
	}
	owner, err := h.db.User(v.Owner)
	if errors.Is(err, metadb.ErrUserNotFound) {
		return shareView{}, shareAccess{}, metadb.ErrNotFound
	}
	if err != nil {
		return shareView{}, shareAccess{}, err
	}
	acc.OwnerUser = owner
	return v, acc, nil
}

// granteeAccess is the one rule for what account name, who is not v's
// owner, holds on v: the union of the grants that reach name while sharing
// with people is not paused (metadb.AccessStanding), and nothing (ErrNotFound) when no grant gives
// View, when the share has expired or is a Receive Inbox, or when its
// owner's account is suspended, expired or gone. Every door a grantee comes
// through asks it: the share routes (shareFor), a grantee's bearer,
// download ticket and grant cookie on the public routes (views), the
// shareAdded push before it names the share (granteeAccessIn), and the
// grantee feed for each share it answers (grantAllows).
func (h *handler) granteeAccess(v shareView, name string) (metadb.Access, error) {
	return granteeAccessIn(h.db, v, name, time.Now())
}

// granteeAccessIn is granteeAccess read from db and judged at now.
func granteeAccessIn(db *metadb.DB, v shareView, name string, now time.Time) (metadb.Access, error) {
	a, err := db.AccessStanding(v.ID, name, now)
	if err != nil {
		return metadb.Access{}, err
	}
	return grantAllows(v, a, now)
}

// grantAllows is granteeAccess's judgement of a, read for v at now.
func grantAllows(v shareView, a metadb.GranteeAccess, now time.Time) (metadb.Access, error) {
	if !a.View || v.Inbox || v.ExpiredAt(now) || !a.OwnerStands {
		return metadb.Access{}, metadb.ErrNotFound
	}
	return a.Access, nil
}

// views reports whether account name may view share v, and whether as its
// owner: the owner always, anyone else by granteeAccess. A database that
// cannot answer is logged and views nothing.
func (h *handler) views(v shareView, name string) (owner, ok bool) {
	if v.Owner == name {
		return true, true
	}
	if _, err := h.granteeAccess(v, name); err != nil {
		if !errors.Is(err, metadb.ErrNotFound) {
			log.Printf("share %s: reading %s's access: %v", v.ID, name, err)
		}
		return false, false
	}
	return false, true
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

// noteGranteeFiles records that a grantee's upload, batch or publish
// committed n files (action upload) or deleted n (action delete): the path
// when n is one, else "N files". Nothing is recorded for none.
func (h *handler) noteGranteeFiles(a shareAccess, shareID, action string, n int, first string) {
	switch {
	case n == 1:
		h.noteGranteeEvent(a, shareID, action, first)
	case n > 1:
		h.noteGranteeEvent(a, shareID, action, strconv.Itoa(n)+" files")
	}
}
