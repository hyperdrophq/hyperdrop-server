package metadb

import (
	"database/sql"
	"errors"

	"hyperdrop/server/internal/shareid"
)

// Rights are the switches a grant carries beyond View, which every grant
// implies. Rights a write is held to may name their holder (HeldBy): the
// write then reads what that account holds now, in its own transaction.
type Rights struct {
	Add, Edit, Delete, Share bool
	holder                   string
}

// HeldBy is r naming username as the account that holds it.
func (r Rights) HeldBy(username string) Rights {
	r.holder = username
	return r
}

// heldNow is what a write held to rights is held to inside tx: nil for nil
// (the owner). Rights naming their holder are read again, so access taken
// away while the bytes were arriving is taken from the write too: the
// holder who owns the share by now is held to nothing, one no grant
// reaches is ErrNotAllowed, and anyone else gets the switches they hold
// now. Rights naming nobody stand as given.
func heldNow(tx *sql.Tx, shareID string, rights *Rights) (*Rights, error) {
	if rights == nil || rights.holder == "" {
		return rights, nil
	}
	a, err := accessOfTx(tx, shareID, rights.holder)
	switch {
	case err != nil:
		return nil, err
	case a.Owner:
		return nil, nil
	case !a.View:
		return nil, ErrNotAllowed
	}
	return &a.Rights, nil
}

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

// grantsReaching is the SQL selecting every grant that reaches the account
// user, as rows (share_id, a, e, d, s, granted_by, granted_at): the
// account's own grant, and the grant of every enabled group it belongs to
// that another account made, since a group grant gives the account that
// made it nothing. share narrows it to one share; "" selects every share.
// user and share are SQL expressions; a placeholder is bound once per use,
// in the order user, share, user, share (share's only when given). It is
// the one definition of who a grant reaches that AccessOf, the grantee
// journal and Shared with me read.
func grantsReaching(user, share string) string {
	own := `SELECT ug.share_id, ug.can_add AS a, ug.can_edit AS e, ug.can_delete AS d, ug.can_share AS s,
			ug.granted_by, ug.granted_at
		FROM share_user_grants ug WHERE ug.username = ` + user
	group := `SELECT gg.share_id, gg.can_add, gg.can_edit, gg.can_delete, gg.can_share, gg.granted_by, gg.granted_at
		FROM group_members m JOIN groups gr ON gr.id = m.group_id AND gr.enabled = 1
		JOIN share_group_grants gg ON gg.group_id = m.group_id AND gg.granted_by <> m.username
		WHERE m.username = ` + user
	if share != "" {
		own += ` AND ug.share_id = ` + share
		group += ` AND gg.share_id = ` + share
	}
	return own + "\n\t\tUNION ALL\n\t\t" + group
}

// grantViews is the SQL condition true while the account user views the
// share share without owning it: Teams is on, a grant reaches it
// (grantsReaching) and it is not the share's owner, which is AccessOf's
// View for anyone but the owner. user and share are SQL expressions read
// more than once, so neither is a placeholder; its one placeholder is the
// Teams switch's key.
func grantViews(user, share string) string {
	return teamsLive + ` AND EXISTS (` + grantsReaching(user, share) + `)
		AND NOT EXISTS (SELECT 1 FROM shares so WHERE so.id = ` + share + ` AND so.owner = ` + user + `)`
}

// AccessOf answers the account's access to the share, ErrNotFound for an id
// naming no share. The owner holds every right. Anyone else holds the union
// of the grants that reach them (grantsReaching), and only while Teams is
// on; an administrator holds nothing on another account's share. On a share
// with a server folder (a linked share) every switch of a grantee answers
// false: such a share is View only.
func (db *DB) AccessOf(shareID, username string) (a Access, err error) {
	err = db.read(func(tx *sql.Tx) error { a, err = accessOfTx(tx, shareID, username); return err })
	return a, err
}

// accessOfTx is AccessOf inside the caller's transaction: one statement that
// reads the owner, the Teams switch, whether the share is linked and the
// grants that reach the account together.
func accessOfTx(tx *sql.Tx, shareID, username string) (Access, error) {
	if !shareid.ValidID(shareID) {
		return Access{}, ErrNotFound
	}
	var owner, live, linked bool
	var grants int
	var r Rights
	err := tx.QueryRow(`WITH g AS (`+grantsReaching("?", "?")+`)
		SELECT sh.owner = ?, `+teamsLive+`, EXISTS (SELECT 1 FROM share_sources src WHERE src.share_id = sh.id),
			(SELECT count(*) FROM g), coalesce((SELECT max(a) FROM g), 0), coalesce((SELECT max(e) FROM g), 0),
			coalesce((SELECT max(d) FROM g), 0), coalesce((SELECT max(s) FROM g), 0)
		FROM shares sh WHERE sh.id = ?`,
		username, shareID, username, shareID, username, teamsKey(), shareID).
		Scan(&owner, &live, &linked, &grants, &r.Add, &r.Edit, &r.Delete, &r.Share)
	if errors.Is(err, sql.ErrNoRows) {
		return Access{}, ErrNotFound
	}
	if err != nil {
		return Access{}, err
	}
	return accessFrom(owner, live, linked, grants, r), nil
}

// accessFrom is the access an account holds on a share it owns or not, with
// Teams live or not, the share linked or not, and grants grants reaching it
// whose union is r.
func accessFrom(owner, live, linked bool, grants int, r Rights) Access {
	switch {
	case owner:
		return Access{Owner: true, View: true, Rights: allRights}
	case !live || grants == 0:
		return Access{}
	case linked:
		return Access{View: true}
	}
	return Access{View: true, Rights: r}
}

// allowsWrite reports whether r lets its holder write a path that replaces
// nothing else: one with no committed file needs Add (create), one holding
// a committed file Edit (WriteNeeds).
func (r Rights) allowsWrite(create bool) bool {
	return WriteNeeds(create, ReplacingNothing).Within(r)
}

// Replacing is what an upload's ?replaces= names beside the upload's own
// path, as WriteNeeds judges it.
type Replacing int

const (
	// ReplacingNothing is no ?replaces=, or one naming the upload's own path.
	ReplacingNothing Replacing = iota
	// ReplacingFile is another path holding a committed file, which leaves
	// the share and gives the upload its link.
	ReplacingFile
	// ReplacingPending is another path whose row is still pending: a slot a
	// declared share holds for a file to come (whose slug may already be in
	// links), or another upload in flight. Its row goes and gives the upload
	// its link, taken from whoever was filling it.
	ReplacingPending
	// ReplacingNoFile is another path holding no row at all: nothing is
	// replaced, and the upload answers 400 once committed, as the owner's
	// does.
	ReplacingNoFile
)

// WriteNeeds is the switches someone a share is shared with needs for an
// upload to a path holding no committed file (create: new or pending) or
// holding one, replacing what r names:
//
//	path \ replaces   nothing   a committed file   a pending row     no row
//	new or pending     Add       Edit               Edit and Delete   Add
//	committed          Edit      Edit and Delete    Edit and Delete   Edit
//
// Replacing a committed file with a new path keeps the share's count of
// files, so it is Edit's (rename, move and replace) and needs no Add; over a
// committed path it leaves one file fewer, which is Delete's too. Replacing
// a pending row ends someone else's upload or takes a declared slot, a
// delete of what they were filling, so it takes Delete beside Edit
// whatever the path holds. The share's owner, who declares slots and fills
// them this way, needs nothing.
func WriteNeeds(create bool, r Replacing) Rights {
	switch {
	case r == ReplacingPending:
		return Rights{Edit: true, Delete: true}
	case r == ReplacingFile && create:
		return Rights{Edit: true}
	case r == ReplacingFile:
		return Rights{Edit: true, Delete: true}
	case create:
		return Rights{Add: true}
	}
	return Rights{Edit: true}
}

// replacingTx is what replaces names beside path in share id, read inside
// tx (WriteNeeds).
func replacingTx(tx *sql.Tx, id, path, replaces string) (Replacing, error) {
	if replaces == "" || replaces == path {
		return ReplacingNothing, nil
	}
	f, err := scanFile(tx, id, replaces)
	return replacingOf(f, err)
}

// ReplacingOf classifies the row a ?replaces= names from what reading it
// answered (WriteNeeds): a committed file, a pending row, or none
// (ErrNotFound). Any other error is passed on.
func ReplacingOf(f File, err error) (Replacing, error) {
	return replacingOf(f, err)
}

func replacingOf(f File, err error) (Replacing, error) {
	switch {
	case err == nil && f.Pending:
		return ReplacingPending, nil
	case err == nil:
		return ReplacingFile, nil
	case errors.Is(err, ErrNotFound):
		return ReplacingNoFile, nil
	}
	return ReplacingNothing, err
}
