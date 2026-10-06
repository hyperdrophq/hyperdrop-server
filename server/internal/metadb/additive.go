package metadb

import (
	"database/sql"
	"fmt"
)

// additiveColumns and additiveObjects are the columns and objects added at
// stamp 1 after the first release of that stamp was published. Each is one
// the previous release provably ignores (it names its columns in every
// statement and never names a table or index it did not create;
// TestThePreviousReleaseServesThisVolume pins it against prevrelease), so a
// rollback to that release serves the volume. Every added column is
// nullable, so a row that release inserts holds NULL there. schemaSQL places
// each column last in its table, where ADD COLUMN puts it, and holds every
// object, so a fresh volume and an added one have one shape
// (TestAnAddedVolumeHasTheFreshShape). Only the serving open adds them;
// OpenAsIs never alters a volume another server may be serving.
var additiveColumns = []struct{ table, column, decl string }{
	{"shares", "password_sealed", "BLOB"},
	{"scheduled", "password_sealed", "BLOB"},
	{"tokens", "push_relay", "TEXT"},
	{"tokens", "push_handle", "TEXT"},
	{"tokens", "push_key", "BLOB"},
	{"tokens", "push_tag", "TEXT"},
	{"tokens", "push_muted", "TEXT"},
	{"tokens", "active_at", "INTEGER"},
}

// additiveObjects run after additiveColumns; each is idempotent.
var additiveObjects = []string{
	`CREATE INDEX IF NOT EXISTS tokens_push ON tokens(username) WHERE push_handle IS NOT NULL`,
	`CREATE INDEX IF NOT EXISTS files_committed ON files(share_id, committed_at) WHERE pending = 0`,
	`CREATE TABLE IF NOT EXISTS push_state (owner TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
  PRIMARY KEY (owner, kind)) STRICT, WITHOUT ROWID`,
}

// ensureAdditive adds every additive column and object the volume lacks,
// inside the caller's transaction, so a crash leaves all of them or none;
// one already there is left alone, which makes it safe on every boot.
func ensureAdditive(tx *sql.Tx) error {
	for _, c := range additiveColumns {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`,
			c.table, c.column).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := tx.Exec(`ALTER TABLE ` + c.table + ` ADD COLUMN ` + c.column + ` ` + c.decl); err != nil {
				return fmt.Errorf("add %s.%s: %w", c.table, c.column, err)
			}
		}
	}
	for _, q := range additiveObjects {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("add object: %w", err)
		}
	}
	return nil
}
