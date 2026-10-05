package metadb

import (
	"database/sql"
	"fmt"
)

// additiveColumns are columns added at stamp 1 after the first release of
// that stamp was published. Each is one the previous release provably
// ignores (it names its columns in every statement;
// TestThePreviousReleaseServesThisVolume pins it against prevrelease), so a
// rollback to that release serves the volume. schemaSQL places each one last
// in its table, where ADD COLUMN puts it, so a fresh volume and an added one
// have one shape (TestAnAddedVolumeHasTheFreshShape). Only the serving open
// adds them; OpenAsIs never alters a volume another server may be serving.
var additiveColumns = []struct{ table, column, decl string }{
	{"shares", "password_sealed", "BLOB"},
	{"scheduled", "password_sealed", "BLOB"},
}

// ensureAdditive adds every additive column the volume lacks, inside the
// caller's transaction, so a crash leaves all of them or none; a column
// already there is left alone, which makes it safe on every boot.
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
	return nil
}
