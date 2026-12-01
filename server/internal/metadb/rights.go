package metadb

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"hyperdrop/server/internal/shareid"
)

// Rights are the switches a grant carries beyond View, which every grant
// implies: its level (View alone, Add, or Edit, which includes Add and is
// renaming, moving, replacing and removing files) and Share with others.
// Rights a write is held to may name their holder (HeldBy): the write then
// reads what that account holds now, in its own transaction.
type Rights struct {
	Add, Edit, Share bool
	holder           string
}

// Leveled is r with Add set wherever Edit is: Edit includes Add, so a grant
// stores no Edit without it.
func (r Rights) Leveled() Rights {
	if r.Edit {
		r.Add = true
	}
	return r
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
	return (!r.Add || of.Add) && (!r.Edit || of.Edit) && (!r.Share || of.Share)
}

// allRights is what a share's owner holds.
var allRights = Rights{Add: true, Edit: true, Share: true}

// Access is what one account may do on one share: Owner for its owner, View
// for the owner or anyone a grant reaches, and the switches.
type Access struct {
	Owner, View bool
	Rights      Rights
}

// grantsReaching is the SQL selecting every grant that reaches the account
// user, as rows (share_id, a, e, s, granted_by, granted_at): the
// account's own grant, and the grant of every enabled group it belongs to
// that another account made, since a group grant gives the account that
// made it nothing. share narrows it to one share; "" selects every share.
// Narrowed, it reads the share's group grants and looks the account up in
// each group, so its work grows with the grants on the share and not with
// the groups the account belongs to; for every share it reads the
// account's groups and each one's grants.
// user and share are SQL expressions; a placeholder is bound once per use,
// in the order user, share, user, share (share's only when given). It is
// the one definition of who a grant reaches that AccessOf, the grantee
// journal and Shared with me read.
func grantsReaching(user, share string) string {
	own := `SELECT ug.share_id, ug.can_add AS a, ug.can_edit AS e, ug.can_share AS s,
			ug.granted_by, ug.granted_at
		FROM share_user_grants ug WHERE ug.username = ` + user
	const cols = `SELECT gg.share_id, gg.can_add, gg.can_edit, gg.can_share, gg.granted_by, gg.granted_at`
	if share == "" {
		return own + "\n\t\tUNION ALL\n\t\t" + cols + `
		FROM group_members m JOIN groups gr ON gr.id = m.group_id AND gr.enabled = 1
		JOIN share_group_grants gg ON gg.group_id = m.group_id AND gg.granted_by <> m.username
		WHERE m.username = ` + user
	}
	return own + ` AND ug.share_id = ` + share + "\n\t\tUNION ALL\n\t\t" + cols + `
		FROM share_group_grants gg CROSS JOIN group_members m ON m.group_id = gg.group_id
			AND m.username = ` + user + ` AND gg.granted_by <> m.username
		JOIN groups gr ON gr.id = gg.group_id AND gr.enabled = 1
		WHERE gg.share_id = ` + share
}

// grantViews is the SQL condition true while the account user views the
// share share without owning it: sharing with people is not paused
// (sharingLive), a grant reaches it (grantsReaching) and it is not the
// share's owner, which is AccessOf's View for anyone but the owner. user and
// share are SQL expressions read more than once, so neither is a
// placeholder, and it binds nothing.
func grantViews(user, share string) string {
	return sharingLive + ` AND EXISTS (` + grantsReaching(user, share) + `)
		AND NOT EXISTS (SELECT 1 FROM shares so WHERE so.id = ` + share + ` AND so.owner = ` + user + `)`
}

// AccessOf answers the account's access to the share, ErrNotFound for an id
// naming no share. The owner holds every right. Anyone else holds the union
// of the grants that reach them (grantsReaching), and only while sharing
// with people is not paused; an administrator holds nothing on another
// account's share. On a share with a server folder (a linked share) every
// switch of a grantee answers false: such a share is View only.
func (db *DB) AccessOf(shareID, username string) (a Access, err error) {
	err = db.read(func(tx *sql.Tx) error { a, err = accessOfTx(tx, shareID, username); return err })
	return a, err
}

// accessOfTx is AccessOf inside the caller's transaction (accessStandingTx).
func accessOfTx(tx *sql.Tx, shareID, username string) (Access, error) {
	a, _, err := accessStandingTx(tx, shareID, username, time.Now())
	return a, err
}

// ownerStands is the SQL condition true while the owner of the share sh is an
// account neither suspended nor expired at now (standsTx); its one
// placeholder is the time now.
const ownerStands = `EXISTS (SELECT 1 FROM users o WHERE o.username = sh.owner AND o.disabled = 0
	AND (o.account_expires_at IS NULL OR o.account_expires_at > ?))`

// accessStandingTx is AccessOf inside the caller's transaction, with whether
// the share's owner stands at now (ownerStands): one statement that reads
// the owner, whether sharing is live (sharingLive), whether the share is
// linked, the grants that reach the account and the owner's standing
// together.
func accessStandingTx(tx *sql.Tx, shareID, username string, now time.Time) (Access, bool, error) {
	if !shareid.ValidID(shareID) {
		return Access{}, false, ErrNotFound
	}
	var owner, live, linked, stands bool
	var grants int
	var r Rights
	err := tx.QueryRow(`WITH g AS (`+grantsReaching("?", "?")+`)
		SELECT sh.owner = ?, `+sharingLive+`, EXISTS (SELECT 1 FROM share_sources src WHERE src.share_id = sh.id),
			(SELECT count(*) FROM g), coalesce((SELECT max(a) FROM g), 0), coalesce((SELECT max(e) FROM g), 0),
			coalesce((SELECT max(s) FROM g), 0), `+ownerStands+`
		FROM shares sh WHERE sh.id = ?`,
		username, shareID, username, shareID, username, toNS(now), shareID).
		Scan(&owner, &live, &linked, &grants, &r.Add, &r.Edit, &r.Share, &stands)
	if errors.Is(err, sql.ErrNoRows) {
		return Access{}, false, ErrNotFound
	}
	if err != nil {
		return Access{}, false, err
	}
	return accessFrom(owner, live, linked, grants, r), stands, nil
}

// GranteeAccess is what an account holds on a share (Access) and whether
// the share's owner stands: is an account neither suspended nor expired.
type GranteeAccess struct {
	Access
	OwnerStands bool
}

// AccessStanding is AccessOf with whether the share's owner stands at now,
// read in the same statement.
func (db *DB) AccessStanding(shareID, username string, now time.Time) (a GranteeAccess, err error) {
	err = db.read(func(tx *sql.Tx) error {
		a.Access, a.OwnerStands, err = accessStandingTx(tx, shareID, username, now)
		return err
	})
	return a, err
}

// AccessesStanding is AccessStanding for every share ids names, in one
// statement, keyed by share id; an id naming no share is absent. It reads
// the grants reaching the account share by share, so its work grows with
// ids and not with what is shared with the account.
func (db *DB) AccessesStanding(ids []string, username string, now time.Time) (out map[string]GranteeAccess, err error) {
	out = map[string]GranteeAccess{}
	var valid []string
	for _, id := range ids {
		if shareid.ValidID(id) {
			valid = append(valid, id)
		}
	}
	if len(valid) == 0 {
		return out, nil
	}
	err = db.read(func(tx *sql.Tx) error {
		g := ` FROM (` + grantsReaching("?2", "sh.id") + `) g)`
		rows, err := tx.Query(`WITH ids(id) AS (SELECT DISTINCT value FROM json_each(?1))
			SELECT sh.id, sh.owner = ?2, `+sharingLive+`, EXISTS (SELECT 1 FROM share_sources src WHERE src.share_id = sh.id),
				(SELECT count(*)`+g+`, coalesce((SELECT max(g.a)`+g+`, 0), coalesce((SELECT max(g.e)`+g+`, 0),
				coalesce((SELECT max(g.s)`+g+`, 0), `+strings.Replace(ownerStands, "?", "?3", 1)+`
			FROM ids JOIN shares sh ON sh.id = ids.id`,
			idSet(valid), username, toNS(now))
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var id string
			var owner, live, linked, stands bool
			var grants int
			var r Rights
			if err := rows.Scan(&id, &owner, &live, &linked, &grants, &r.Add, &r.Edit, &r.Share, &stands); err != nil {
				return err
			}
			out[id] = GranteeAccess{Access: accessFrom(owner, live, linked, grants, r), OwnerStands: stands}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// accessFrom is the access an account holds on a share it owns or not, with
// sharing with people live (not paused) or not, the share linked or not,
// and grants grants reaching it whose union is r.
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
// nothing else: a new path, or a pending row the holder declared, needs Add
// (create), any other path Edit (WriteNeeds).
func (r Rights) allowsWrite(create bool) bool {
	return WriteNeeds(create, ReplacingNothing).Within(r)
}

// PendingDeclaredBy reports whether f is a pending row the account user
// declared: the one existing row an upload by someone the share is shared
// with creates rather than replaces (WriteNeeds), so a holder of Add goes
// on filling their own upload. A row the share's owner declared, a
// stranger's inbox upload, a copy's and one recording no declarer name
// nobody, and each of them is written as a committed file is.
//
// Only a pending row is ever asked, and every pending row is born by an
// INSERT: no statement of this release or of the previous one turns a
// committed row pending again, the previous release's INSERT names no
// declared_by (so a row it declares after a rollback names nobody, the
// owner's), and none of its statements changes the column. A declarer on a
// pending row is therefore always the account whose request inserted that
// row here.
func (f File) PendingDeclaredBy(user string) bool {
	return f.Pending && user != "" && f.declaredBy == user
}

// recordDeclarer records user as the declarer of the pending row at path,
// which tx has just inserted; "" records nobody.
func recordDeclarer(tx *sql.Tx, shareID, path, user string) error {
	if user == "" {
		return nil
	}
	_, err := tx.Exec(`UPDATE files SET declared_by = ? WHERE share_id = ? AND path = ? AND pending = 1`, user, shareID, path)
	return err
}

// holderOf is the account rights name as their holder, "" for nil (the
// owner) and for rights naming nobody.
func holderOf(rights *Rights) string {
	if rights == nil {
		return ""
	}
	return rights.holder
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
// upload to a path it creates (create: a new path, or a pending row the
// writer declared, PendingDeclaredBy) or to any other (a committed file, or
// a pending row someone else declared), replacing what r names:
//
//	path \ replaces           nothing   a committed file   a pending row   no row
//	new, or pending and own   Add       Edit               Edit            Add
//	any other                 Edit      Edit               Edit            Edit
//
// Only a write that leaves every file the share holds as it is (a new path,
// or the writer's own upload resumed, replacing nothing) is Add's. Changing
// a committed file, replacing one under another path, writing a pending row
// someone else declared (a new upload session discards what they staged,
// and the commit keeps the slug the owner's links may already carry) and
// replacing a pending row under another path (ending someone else's upload
// or taking a declared slot) are Edit's. The share's owner, who declares
// slots and fills them this way, needs nothing.
func WriteNeeds(create bool, r Replacing) Rights {
	if create && (r == ReplacingNothing || r == ReplacingNoFile) {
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
	return ReplacingOf(f, err)
}

// ReplacingOf classifies the row a ?replaces= names from what reading it
// answered (WriteNeeds): a committed file, a pending row, or none
// (ErrNotFound). Any other error is passed on.
func ReplacingOf(f File, err error) (Replacing, error) {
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
