package metadb

import (
	"database/sql"
	"errors"
)

// settingPrefix keeps a server setting apart from the keys the database
// keeps for itself in the same meta table.
const settingPrefix = "setting:"

// Setting answers a server setting; ok is false when it was never set. A
// setting is not share state: none of these writes wakes Subscribe.
func (db *DB) Setting(key string) (value string, ok bool, err error) {
	err = db.read(func(tx *sql.Tx) error {
		value, ok, err = settingTx(tx, key)
		return err
	})
	return value, ok, err
}

// settingTx is Setting inside the caller's transaction.
func settingTx(tx *sql.Tx, key string) (value string, ok bool, err error) {
	err = tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, settingPrefix+key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

// SetSetting stores a server setting.
func (db *DB) SetSetting(key, value string) error {
	return db.write(func(tx *sql.Tx) error { return setMeta(tx, settingPrefix+key, value) })
}

// setMeta stores one meta row, replacing the value the key held.
func setMeta(tx *sql.Tx, key, value string) error {
	_, err := tx.Exec(`INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// ReplaceSettings stores every setting in set and forgets every key in del,
// in one transaction.
func (db *DB) ReplaceSettings(set map[string]string, del ...string) error {
	return db.write(func(tx *sql.Tx) error {
		for k, v := range set {
			if err := setMeta(tx, settingPrefix+k, v); err != nil {
				return err
			}
		}
		for _, k := range del {
			if _, err := tx.Exec(`DELETE FROM meta WHERE key = ?`, settingPrefix+k); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteSetting forgets a server setting; forgetting an absent one is not an error.
func (db *DB) DeleteSetting(key string) error {
	return db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM meta WHERE key = ?`, settingPrefix+key)
		return err
	})
}
