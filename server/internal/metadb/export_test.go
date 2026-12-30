package metadb

import (
	"database/sql"
	"time"
)

// Sees reports whether viewer sees the account other (seesTx).
func (db *DB) Sees(viewer User, other string) (ok bool, err error) {
	err = db.read(func(tx *sql.Tx) error { ok, err = seesTx(tx, viewer, other); return err })
	return ok, err
}

// SeesGroup reports whether viewer may name the group (seesGroupTx).
func (db *DB) SeesGroup(viewer User, groupID string) (ok bool, err error) {
	err = db.read(func(tx *sql.Tx) error { ok, err = seesGroupTx(tx, viewer, groupID); return err })
	return ok, err
}

// GroupMembers answers the group's accounts by username, or ErrNotFound.
func (db *DB) GroupMembers(id string) ([]Person, error) {
	_, out, err := db.GroupMembersPage(id, "", -1)
	return out, err
}

// SetGroupMembers makes the group's members exactly usernames, in one
// transaction (replaceMembers): an unknown group is ErrNotFound, a group
// that follows a user group ErrGroupFollows and an unknown account
// ErrUserNotFound, with nothing written. It answers how many joined and
// left.
func (db *DB) SetGroupMembers(id string, usernames []string, by string, now time.Time) (added, removed int, err error) {
	var joined, left []string
	err = db.commit(func(tx *sql.Tx) error {
		g, err := loadGroup(tx, id)
		if err != nil {
			return err
		}
		if err := refuseFollowed(g); err != nil {
			return err
		}
		joined, left, err = replaceMembers(tx, g, usernames, by, now)
		return err
	})
	return len(joined), len(left), err
}

// UpdateGrant sets every switch of an existing grant (PatchGrant).
func (db *DB) UpdateGrant(shareID, kind, name string, r Rights, by string, now time.Time) (Grant, error) {
	return db.PatchGrant(shareID, kind, name, RightsPatch{Add: &r.Add, Edit: &r.Edit, Share: &r.Share}, by, now)
}

// DropPendingCredentials discards the credentials waiting for the
// administrator.
func (db *DB) DropPendingCredentials(id string) error {
	return db.updateProvider(id, `UPDATE login_providers SET pending_credentials_sealed = NULL WHERE id = ?`, id)
}

// lowerSCIMBounds sets the most SCIM users and groups one login of db keeps,
// for a test that reaches the bound without pushing 250,000 rows.
func (db *DB) lowerSCIMBounds(users, groups int) {
	db.scimMaxUsers, db.scimMaxGroups = users, groups
}
