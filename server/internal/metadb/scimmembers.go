package metadb

import (
	"database/sql"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	"hyperdrop/server/internal/scim"
)

// groupMemberReads counts the reads of a whole group's member list
// (scimMembersTx, scimGroupAccountsTx, memberNamesTx), the reads whose cost
// follows the group's size, in every database of the process.
var groupMemberReads atomic.Int64

// SCIMPatchGroupMembers applies p, a PATCH that only adds and removes members
// (scim.GroupMemberPatch), to the group id of the login at now and answers
// the group, with its members when members is set, the effect and the
// refusals SCIMUpdateGroup answers for the same PATCH. It writes only the
// member rows p changes and, while the directory is active, moves the
// group's HyperDrop group by the same members (keepSCIMGroupMembersTx), so
// the work of the write follows p's size; counting the members and reading
// the answer's are the steps that follow the group's.
func (db *DB) SCIMPatchGroupMembers(providerID, id string, p scim.MemberPatch, members bool, now time.Time, held SCIMHeld) (g SCIMGroup, eff SCIMEffect, err error) {
	if !scim.ValidID(id) {
		return SCIMGroup{}, SCIMEffect{}, ErrNoSuchSCIM
	}
	err = db.write(func(tx *sql.Tx) error {
		login, err := loadSCIMLoginHeld(tx, providerID, held)
		if err != nil {
			return err
		}
		prev, err := scimGroupTx(tx, providerID, id, false)
		if err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(`SELECT count(*) FROM scim_group_members WHERE provider_id = ? AND scim_group_id = ?`,
			providerID, id).Scan(&count); err != nil {
			return err
		}
		stored := map[string]bool{}
		for _, m := range p.IDs() {
			if !scim.ValidID(m) {
				continue
			}
			var in bool
			if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM scim_group_members
				WHERE provider_id = ? AND scim_group_id = ? AND scim_user_id = ?)`, providerID, id, m).Scan(&in); err != nil {
				return err
			}
			stored[m] = in
		}
		add, remove, err := p.Apply(scim.Group{DisplayName: prev.DisplayName, ExternalID: prev.ExternalID}, count,
			func(m string) bool { return stored[m] })
		if err != nil {
			return err
		}
		if err := scimGroupTaken(tx, providerID, id, prev.DisplayName); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE scim_groups SET modified_at = ? WHERE provider_id = ? AND id = ?`,
			toNS(now), providerID, id); err != nil {
			return err
		}
		for _, m := range remove {
			if _, err := tx.Exec(`DELETE FROM scim_group_members WHERE provider_id = ? AND scim_group_id = ? AND scim_user_id = ?`,
				providerID, id, m); err != nil {
				return err
			}
		}
		var added []string
		for _, m := range add {
			res, err := tx.Exec(`INSERT INTO scim_group_members(provider_id, scim_group_id, scim_user_id)
				SELECT ?1, ?2, id FROM scim_users WHERE provider_id = ?1 AND id = ?3`, providerID, id, m)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n > 0 {
				added = append(added, m)
			}
		}
		if login.state == DirectoryActive {
			c, changed, err := keepSCIMGroupMembersTx(tx, providerID, id, added, remove, now)
			if err != nil {
				return err
			}
			if changed {
				eff.Groups = []SCIMGroupChange{c}
			}
		}
		g, err = scimGroupTx(tx, providerID, id, members)
		return err
	})
	if err != nil {
		return SCIMGroup{}, SCIMEffect{}, err
	}
	db.notifyEffect(eff)
	return g, eff, nil
}

// keepSCIMGroupMembersTx is keepSCIMGroupTx for a write that added the
// members added to the pushed group id of the login and removed the members
// removed, reading only those members: the account bound to an added
// member that lets its person in joins the HyperDrop group, and the account
// of a removed one leaves it unless another member of the group still
// brings it in, written as replaceMembers writes them; the accounts of the
// members it does not name stay as they are. A group whose
// HyperDrop group keepSCIMGroupTx would make, take back or rename is kept by
// keepSCIMGroupTx in full. It answers the change, and whether there was any.
// Runs inside tx.
func keepSCIMGroupMembersTx(tx *sql.Tx, providerID, id string, added, removed []string, now time.Time) (c SCIMGroupChange, changed bool, err error) {
	sg, err := scimGroupTx(tx, providerID, id, false)
	if err != nil {
		return SCIMGroupChange{}, false, err
	}
	g, found, err := scimHyperDropGroupTx(tx, providerID, sg)
	if err != nil {
		return SCIMGroupChange{}, false, err
	}
	if !found || g.ExternalLabel != sg.DisplayName {
		return keepSCIMGroupTx(tx, providerID, id, now)
	}
	var joining, leaving []string
	for _, m := range added {
		u, err := scimAdmittedAccountTx(tx, providerID, m)
		if err != nil {
			return SCIMGroupChange{}, false, err
		}
		if u == "" || slices.Contains(joining, u) {
			continue
		}
		var in bool
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM group_members WHERE group_id = ? AND username = ?)`,
			g.ID, u).Scan(&in); err != nil {
			return SCIMGroupChange{}, false, err
		}
		if !in {
			joining = append(joining, u)
		}
	}
	for _, m := range removed {
		u, err := scimAdmittedAccountTx(tx, providerID, m)
		if err != nil {
			return SCIMGroupChange{}, false, err
		}
		if u == "" || slices.Contains(leaving, u) {
			continue
		}
		var stays, in bool
		if err := tx.QueryRow(scimBringsInSQL, providerID, u, id).Scan(&stays); err != nil {
			return SCIMGroupChange{}, false, err
		}
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM group_members WHERE group_id = ? AND username = ?)`,
			g.ID, u).Scan(&in); err != nil {
			return SCIMGroupChange{}, false, err
		}
		if in && !stays {
			leaving = append(leaving, u)
		}
	}
	slices.Sort(joining)
	slices.Sort(leaving)
	if err := removeMembers(tx, g, leaving, now); err != nil {
		return SCIMGroupChange{}, false, err
	}
	for _, u := range joining {
		ok, err := insertMember(tx, g.ID, u, scimBy(providerID), now)
		if err != nil {
			return SCIMGroupChange{}, false, err
		}
		if ok {
			c.Added = append(c.Added, u)
		}
	}
	if err := announceGroupShares(tx, g.ID, c.Added, now); err != nil {
		return SCIMGroupChange{}, false, err
	}
	c.Removed = leaving
	c.GroupID, c.Name = g.ID, g.Name
	return c, len(c.Added) > 0 || len(c.Removed) > 0, nil
}

// scimAdmittedAccountTx answers the account bound at the login to the
// subject of the pushed user id when the row lets its person in (active, in
// SCIMStateOK), as scimGroupAccountsTx reads it; "" otherwise. Runs inside
// tx.
func scimAdmittedAccountTx(tx *sql.Tx, providerID, id string) (string, error) {
	var u string
	err := tx.QueryRow(`SELECT i.username FROM scim_users s
		JOIN user_identities i ON i.provider_id = s.provider_id AND i.subject = s.subject
		WHERE s.provider_id = ? AND s.id = ? AND s.active = 1 AND s.state IS NULL`, providerID, id).Scan(&u)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return u, err
}

// scimBringsInSQL answers whether the account ?2, bound at the login ?1,
// is brought into the HyperDrop group of the pushed group ?3 by a member of
// it (scimGroupAccountsTx). The read of scim_users by subject names
// scim_users_subject (scimUserFromBy says why).
const scimBringsInSQL = `SELECT EXISTS (SELECT 1 FROM user_identities i
	JOIN scim_users s INDEXED BY scim_users_subject ON s.provider_id = i.provider_id AND s.subject = i.subject
	JOIN scim_group_members m ON m.provider_id = s.provider_id AND m.scim_group_id = ?3 AND m.scim_user_id = s.id
	WHERE i.provider_id = ?1 AND i.username = ?2 AND s.active = 1 AND s.state IS NULL)`
