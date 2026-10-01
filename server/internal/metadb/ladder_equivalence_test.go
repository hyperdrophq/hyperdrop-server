package metadb

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// shape lists every table's columns (name, type, notnull, default, pk) plus
// every index and trigger, sorted, so two databases compare as sets.
func shape(t *testing.T, path string) []string {
	t.Helper()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	rows, err := raw.Query(`SELECT type, name, tbl_name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name`)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	var tables []string
	for rows.Next() {
		var typ, name, tbl string
		if err := rows.Scan(&typ, &name, &tbl); err != nil {
			t.Fatal(err)
		}
		out = append(out, typ+" "+name+" on "+tbl)
		if typ == "table" {
			tables = append(tables, name)
		}
	}
	rows.Close()
	for _, tbl := range tables {
		cols, err := raw.Query(fmt.Sprintf(`PRAGMA table_info(%q)`, tbl))
		if err != nil {
			t.Fatal(err)
		}
		for cols.Next() {
			var cid int
			var name, typ string
			var notnull, pk int
			var dflt sql.NullString
			if err := cols.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprintf("column %s.%s %s notnull=%d default=%q pk=%d", tbl, name, typ, notnull, dflt.String, pk))
		}
		cols.Close()
	}
	sort.Strings(out)
	return out
}

func TestALadderedVolumeHasTheFreshSchemaShape(t *testing.T) {
	fresh := t.TempDir()
	db, err := Open(fresh)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	laddered := t.TempDir()
	db, err = Open(laddered)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	raw, err := sql.Open("sqlite", filepath.Join(laddered, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`ALTER TABLE shares DROP COLUMN pinned_at;
		ALTER TABLE users DROP COLUMN invite_hash; ALTER TABLE users DROP COLUMN invite_expires_at;
		PRAGMA user_version = 7`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	db, err = Open(laddered)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	a, b := shape(t, filepath.Join(fresh, FileName)), shape(t, filepath.Join(laddered, FileName))
	if strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("shapes differ:\nfresh:\n%s\n\nladdered:\n%s", strings.Join(a, "\n"), strings.Join(b, "\n"))
	}
}
