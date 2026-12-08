package metadb

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// A group can follow a user group of a company login (provider_id,
// external_id: "<team id>/<user group id>"): the login's syncs then write
// its members (SyncGroupMembers), and no hand edit may. Following is a link
// only; it moves no member until the next sync.

var (
	// ErrGroupFollows is a hand edit of the members of a group that follows
	// a user group, or such a group named as a default group for new
	// accounts.
	ErrGroupFollows = errors.New("this group follows a company login's user group")
	// ErrNotFollowable is the Everyone group asked to follow a user group.
	ErrNotFollowable = errors.New("the Everyone group cannot follow a user group")
	// ErrNotFollowing is a sync for a group that does not follow that user
	// group of that login.
	ErrNotFollowing = errors.New("this group does not follow that user group")
)

// FollowUserGroup links the group to the login's user group externalID
// whose handle is label, and takes the group out of the server's default
// groups and every login's, in one transaction. Following the user group it
// already follows changes only the label; following another one replaces the
// link and clears the last sync and its error, and the members stay as they
// are until the next sync. It refuses ErrNotFound for an unknown group,
// ErrNotFollowable for the Everyone group, ErrGroupManaged for a group a SCIM
// directory manages (IsSCIMGroup), ErrNoSuchProvider for an unknown login and
// ErrBadRequest for an empty externalID or one naming a pushed group
// (SCIMGroupPrefix), which only the directory's own writes link.
func (db *DB) FollowUserGroup(groupID, providerID, externalID, label string) error {
	if externalID == "" || strings.HasPrefix(externalID, SCIMGroupPrefix) {
		return ErrBadRequest
	}
	return db.write(func(tx *sql.Tx) error {
		if err := refuseManaged(tx, groupID); err != nil {
			return err
		}
		return followUserGroupTx(tx, groupID, providerID, externalID, label)
	})
}

// followUserGroupTx is FollowUserGroup inside the caller's transaction,
// taking any externalID but an empty one and linking a managed group too.
func followUserGroupTx(tx *sql.Tx, groupID, providerID, externalID, label string) error {
	if externalID == "" {
		return ErrBadRequest
	}
	g, err := loadGroup(tx, groupID)
	if err != nil {
		return err
	}
	if g.Builtin != "" {
		return ErrNotFollowable
	}
	if err := providerExists(tx, providerID); err != nil {
		return err
	}
	if g.ProviderID == providerID && g.ExternalID == externalID {
		_, err = tx.Exec(`UPDATE groups SET external_label = ? WHERE id = ?`, nullIfEmpty(label), groupID)
	} else {
		_, err = tx.Exec(`UPDATE groups SET provider_id = ?, external_id = ?, external_label = ?, synced_at = NULL,
			sync_error = NULL WHERE id = ?`, providerID, externalID, nullIfEmpty(label), groupID)
	}
	if err != nil {
		return err
	}
	return dropDefaultGroup(tx, groupID)
}

// UnfollowUserGroup removes the group's link with its last sync and error,
// keeping its members; a group that follows nothing is left as it is. An
// unknown group is ErrNotFound, a group a SCIM directory manages
// (IsSCIMGroup) ErrGroupManaged.
func (db *DB) UnfollowUserGroup(groupID string) error {
	return db.write(func(tx *sql.Tx) error {
		if err := refuseManaged(tx, groupID); err != nil {
			return err
		}
		_, err := tx.Exec(`UPDATE groups SET `+unlinked+` WHERE id = ?`, groupID)
		return err
	})
}

// unlinked is the SET list that leaves a group following nothing.
const unlinked = `provider_id = NULL, external_id = NULL, external_label = NULL, synced_at = NULL, sync_error = NULL`

// unlinkProviderGroups leaves every group following a user group of the
// provider following nothing, members kept. Runs inside tx.
func unlinkProviderGroups(tx *sql.Tx, providerID string) error {
	_, err := tx.Exec(`UPDATE groups SET `+unlinked+` WHERE provider_id = ?`, providerID)
	return err
}

// RecordGroupSync records a sync of the group's user group at at, while the
// group still follows the user group externalID of providerID: with
// syncErr "" it stamps synced_at and clears the error, otherwise it records
// syncErr and keeps the last sync that worked. A group that follows nothing,
// or another user group (a link replaced or removed while the sync read the
// directory), is left as it is; an unknown group is ErrNotFound.
func (db *DB) RecordGroupSync(groupID, providerID, externalID string, at time.Time, syncErr string) error {
	return db.write(func(tx *sql.Tx) error {
		if err := groupExists(tx, groupID); err != nil {
			return err
		}
		var err error
		if syncErr == "" {
			_, err = tx.Exec(`UPDATE groups SET synced_at = ?, sync_error = NULL WHERE id = ? AND provider_id = ? AND external_id = ?`,
				toNS(at), groupID, providerID, externalID)
		} else {
			_, err = tx.Exec(`UPDATE groups SET sync_error = ? WHERE id = ? AND provider_id = ? AND external_id = ?`,
				syncErr, groupID, providerID, externalID)
		}
		return err
	})
}

// RelabelFollowedGroup records label as the handle of the user group the
// group follows, while it still follows the user group externalID of
// providerID: a sync that found the user group renamed in the directory. A
// group that follows nothing, or another user group, is left as it is; an
// unknown group is ErrNotFound.
func (db *DB) RelabelFollowedGroup(groupID, providerID, externalID, label string) error {
	return db.write(func(tx *sql.Tx) error {
		if err := groupExists(tx, groupID); err != nil {
			return err
		}
		_, err := tx.Exec(`UPDATE groups SET external_label = ? WHERE id = ? AND provider_id = ? AND external_id = ?`,
			nullIfEmpty(label), groupID, providerID, externalID)
		return err
	})
}

// FollowingGroups answers the groups that follow a user group of the
// provider, in Groups' order.
func (db *DB) FollowingGroups(providerID string) (out []Group, err error) {
	err = db.read(func(tx *sql.Tx) error {
		out, err = queryGroups(tx, `SELECT `+groupCols+` FROM groups g WHERE g.provider_id = ?`+groupOrder, providerID)
		return err
	})
	return out, err
}

// SyncGroupMembers is every sync's writer of a followed group's members:
// it makes them exactly usernames (replaceMembers), recorded as added by
// "provider:<providerID>", and answers the accounts that joined, in
// usernames' order, and those that left, by username. The group
// must follow the user group externalID of providerID (ErrNotFollowing, so a
// link replaced or removed while the sync read the directory is not
// overwritten); an unknown group is ErrNotFound and an unknown account
// ErrUserNotFound, with nothing written.
func (db *DB) SyncGroupMembers(id, providerID, externalID string, usernames []string, now time.Time) (joined, left []string, err error) {
	err = db.commit(func(tx *sql.Tx) error {
		g, err := loadGroup(tx, id)
		if err != nil {
			return err
		}
		if g.ProviderID == "" || g.ProviderID != providerID || g.ExternalID != externalID {
			return ErrNotFollowing
		}
		joined, left, err = replaceMembers(tx, g, usernames, "provider:"+providerID, now)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return joined, left, nil
}

// refuseFollowed answers ErrGroupFollows when the group follows a user
// group: its members are the sync's to write.
func refuseFollowed(g Group) error {
	if g.ProviderID != "" {
		return ErrGroupFollows
	}
	return nil
}

// checkDefaultGroups is checkGroups for a list of default groups: a group
// that follows a user group is refused with ErrGroupFollows, since its
// members are the sync's.
func checkDefaultGroups(tx *sql.Tx, ids []string) ([]string, error) {
	ids, err := checkGroups(tx, ids)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		g, err := loadGroup(tx, id)
		if err != nil {
			return nil, err
		}
		if err := refuseFollowed(g); err != nil {
			return nil, err
		}
	}
	return ids, nil
}
