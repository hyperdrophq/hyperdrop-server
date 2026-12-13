package metadb

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"hyperdrop/core/loginnotice"
)

// loginTrustChangesSetting is the settings row holding the SAML logins'
// recent trust changes (loginnotice.TrustChange) as a JSON list, oldest
// first.
const loginTrustChangesSetting = "loginTrustChanges"

// recordLoginTrustChange appends c to the remembered trust changes inside
// tx, dropping the ones older than loginnotice.TrustChangeShownFor at c.At
// and keeping the newest loginnotice.TrustChangesKept. An unreadable stored
// value starts the list afresh.
func recordLoginTrustChange(tx *sql.Tx, c loginnotice.TrustChange) error {
	var raw string
	err := tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, settingPrefix+loginTrustChangesSetting).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	out, err := json.Marshal(loginnotice.RecordTrustChange(decodeLoginTrustChanges(raw), c, c.At))
	if err != nil {
		return err
	}
	return setMeta(tx, settingPrefix+loginTrustChangesSetting, string(out))
}

// LoginTrustChanges answers the remembered trust changes younger than
// loginnotice.TrustChangeShownFor at now, oldest first, whether or not their
// login still exists. A missing or unreadable value reads as none.
func (db *DB) LoginTrustChanges(now time.Time) ([]loginnotice.TrustChange, error) {
	raw, ok, err := db.Setting(loginTrustChangesSetting)
	if err != nil || !ok {
		return nil, err
	}
	return loginnotice.TrustChangesShown(decodeLoginTrustChanges(raw), now), nil
}

func decodeLoginTrustChanges(raw string) []loginnotice.TrustChange {
	var list []loginnotice.TrustChange
	if raw == "" || json.Unmarshal([]byte(raw), &list) != nil {
		return nil
	}
	return list
}
