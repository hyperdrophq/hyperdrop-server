package metadb

import (
	"database/sql"
	"errors"
)

// Rights are the switches a grant carries beyond View, which every grant
// implies.
type Rights struct{ Add, Edit, Delete, Share bool }

// Within reports whether every switch r sets, of sets too.
func (r Rights) Within(of Rights) bool {
	return (!r.Add || of.Add) && (!r.Edit || of.Edit) && (!r.Delete || of.Delete) && (!r.Share || of.Share)
}

// allRights is what a share's owner holds.
var allRights = Rights{Add: true, Edit: true, Delete: true, Share: true}

// Access is what one account may do on one share: Owner for its owner, View
// for the owner or anyone a grant reaches, and the switches.
type Access struct {
	Owner, View bool
	Rights      Rights
}

// AccessOf answers the account's access to the share, ErrNotFound for an id
// naming no share. The owner holds every right. Anyone else holds the union
// of their own grant and the grants of every enabled group they belong to,
// and only while Teams is on; an administrator holds nothing on another
// account's share. On a share with a server folder (a linked share) every
// switch of a grantee answers false: such a share is View only.
func (db *DB) AccessOf(shareID, username string) (a Access, err error) {
	err = db.read(func(tx *sql.Tx) error { a, err = accessOfTx(tx, shareID, username); return err })
	return a, err
}

// accessOfTx is AccessOf inside the caller's transaction: one statement that
// reads the owner, the Teams switch, whether the share is linked and the
// account's own grant and its enabled groups' grants together.
func accessOfTx(tx *sql.Tx, shareID, username string) (Access, error) {
	var owner, live, linked bool
	var grants int
	var r Rights
	err := tx.QueryRow(`WITH g(a, e, d, s) AS (
			SELECT can_add, can_edit, can_delete, can_share FROM share_user_grants WHERE share_id = ? AND username = ?
			UNION ALL
			SELECT gg.can_add, gg.can_edit, gg.can_delete, gg.can_share FROM share_group_grants gg
			JOIN group_members m ON m.group_id = gg.group_id AND m.username = ?
			JOIN groups gr ON gr.id = gg.group_id AND gr.enabled = 1
			WHERE gg.share_id = ?)
		SELECT sh.owner = ?, `+teamsLive+`, EXISTS (SELECT 1 FROM share_sources src WHERE src.share_id = sh.id),
			(SELECT count(*) FROM g), coalesce((SELECT max(a) FROM g), 0), coalesce((SELECT max(e) FROM g), 0),
			coalesce((SELECT max(d) FROM g), 0), coalesce((SELECT max(s) FROM g), 0)
		FROM shares sh WHERE sh.id = ?`,
		shareID, username, username, shareID, username, teamsKey(), shareID).
		Scan(&owner, &live, &linked, &grants, &r.Add, &r.Edit, &r.Delete, &r.Share)
	if errors.Is(err, sql.ErrNoRows) {
		return Access{}, ErrNotFound
	}
	if err != nil {
		return Access{}, err
	}
	switch {
	case owner:
		return Access{Owner: true, View: true, Rights: allRights}, nil
	case !live || grants == 0:
		return Access{}, nil
	case linked:
		return Access{View: true}, nil
	}
	return Access{View: true, Rights: r}, nil
}
