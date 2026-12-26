package metadb

import "database/sql"

// A share's grant_gen is the generation its named-access cookies are bound
// to: adding 1 ends every such cookie at once. A change to one share's
// grants adds it in the transaction that takes the access away. A change to
// an account or a group moves none: the cookie's session and the access
// rule are checked on each request (api's grantHolderViews), and a bump of
// every share the account or group reaches would end every other viewer's
// cookie of those shares too.

// bumpGrantGen adds 1 to the share's grant_gen.
func bumpGrantGen(tx *sql.Tx, shareID string) error {
	_, err := tx.Exec(`UPDATE shares SET grant_gen = coalesce(grant_gen, 0) + 1 WHERE id = ?`, shareID)
	return err
}
