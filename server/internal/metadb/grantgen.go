package metadb

import "database/sql"

// A share's grant_gen is the generation its named-access cookies are bound
// to: adding 1 ends every such cookie at once. These helpers run inside the
// transaction that takes access away.

// bumpGrantGen adds 1 to the share's grant_gen.
func bumpGrantGen(tx *sql.Tx, shareID string) error {
	_, err := tx.Exec(`UPDATE shares SET grant_gen = coalesce(grant_gen, 0) + 1 WHERE id = ?`, shareID)
	return err
}

// bumpGrantGenForGroup adds 1 to the grant_gen of every share granted to the
// group.
func bumpGrantGenForGroup(tx *sql.Tx, groupID string) error {
	_, err := tx.Exec(`UPDATE shares SET grant_gen = coalesce(grant_gen, 0) + 1
		WHERE id IN (SELECT share_id FROM share_group_grants WHERE group_id = ?)`, groupID)
	return err
}

// bumpGrantGensOf adds 1 to the grant_gen of every share the account reaches
// through a grant of its own or a grant to a group it belongs to.
func bumpGrantGensOf(tx *sql.Tx, username string) error {
	_, err := tx.Exec(`UPDATE shares SET grant_gen = coalesce(grant_gen, 0) + 1
		WHERE id IN (SELECT share_id FROM share_user_grants WHERE username = ?
			UNION SELECT g.share_id FROM share_group_grants g JOIN group_members m ON m.group_id = g.group_id
			WHERE m.username = ?)`, username, username)
	return err
}
