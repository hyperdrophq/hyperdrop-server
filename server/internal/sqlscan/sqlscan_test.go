package sqlscan

import (
	"database/sql"
	"slices"
	"testing"
)

func TestPlaceholdersCountsAsSQLiteDoes(t *testing.T) {
	for query, want := range map[string]int{
		`SELECT 1`:                              0,
		`SELECT ?, ?`:                           2,
		`SELECT ?2, ?1, ?2`:                     2,
		`SELECT ?3, ?`:                          4,
		`SELECT '?', 'it''s ?', ?`:              1,
		`SELECT ? WHERE a = ?1 AND b = ?5 OR ?`: 6,
	} {
		if got := placeholders(query); got != want {
			t.Errorf("placeholders(%q) = %d, want %d", query, got, want)
		}
	}
}

func TestScansNamesTheTablesReadWhole(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE users (name TEXT PRIMARY KEY, role TEXT) WITHOUT ROWID;
		CREATE TABLE tokens (id TEXT PRIMARY KEY, username TEXT, via TEXT);
		CREATE INDEX tokens_user ON tokens(username);
		CREATE INDEX tokens_via ON tokens(via);
		CREATE TABLE files (id TEXT PRIMARY KEY, by TEXT);
		CREATE INDEX files_by ON files(by) WHERE by IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	tables, err := Tables(db)
	if err != nil || !slices.Equal(tables, []string{"files", "tokens", "users"}) {
		t.Fatalf("Tables = %v, %v", tables, err)
	}
	for query, want := range map[string][]string{
		`SELECT * FROM users WHERE name = ?`:                                             nil,
		`SELECT * FROM users WHERE role = ?`:                                             {"users"},
		`SELECT u.name FROM users u WHERE u.role = ?`:                                    {"users"},
		`SELECT u.name FROM users AS u ORDER BY u.name LIMIT ?`:                          {"users"},
		`SELECT count(*) FROM tokens`:                                                    {"tokens"},
		`SELECT t.id FROM tokens t JOIN users u ON u.name = t.username WHERE u.role = ?`: {"users"},
		`SELECT j.value FROM json_each(?) j`:                                             nil,
		`SELECT x FROM (SELECT ?1 AS x UNION ALL SELECT ?2) s`:                           nil,
		`UPDATE tokens SET via = NULL WHERE via = ?`:                                     nil,
		`UPDATE tokens SET via = NULL WHERE username <> ?`:                               {"tokens"},
		`DELETE FROM tokens WHERE id IN (WITH RECURSIVE ended(id) AS (
			SELECT p.id FROM tokens p WHERE p.username = ?1
			UNION SELECT c.id FROM tokens c JOIN ended e ON c.via = e.id) SELECT id FROM ended)`: nil,
		`INSERT INTO users(name, role) VALUES (?, ?), (?, ?), (?, ?)`:           nil,
		`SELECT count(*) FROM (SELECT 1 FROM users LIMIT 3)`:                    {"users"},
		`UPDATE files SET by = NULL WHERE by IS NOT NULL AND substr(by, 2) = ?`: nil,
		`SELECT id FROM files WHERE substr(by, 2) = ?`:                          {"files"},
	} {
		scans, err := Scans(db, Statement{SQL: query}, tables)
		var got []string
		for _, sc := range scans {
			got = append(got, sc.Table)
		}
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("Scans(%q) = %v, %v; want %v", query, got, err, want)
		}
	}
	if _, err := Scans(db, Statement{SQL: `SELECT * FROM nothing`}, tables); err == nil {
		t.Error("a statement SQLite cannot plan answered no error")
	}
}

func TestReadsLeavesOutWhatIsNoRowStatement(t *testing.T) {
	for query, want := range map[string]bool{
		"SELECT 1": true, "  \n\tWITH x AS (SELECT 1) SELECT * FROM x": true, "update t set a = 1": true,
		"PRAGMA user_version": false, "CREATE TABLE t (a)": false, "BEGIN": false, "ANALYZE": false,
	} {
		if Reads(query) != want {
			t.Errorf("Reads(%q) = %v", query, !want)
		}
	}
}
