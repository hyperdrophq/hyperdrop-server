package metadb

import (
	"database/sql"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb/prevrelease"
)

// unindexedForeignKeys is the foreign keys accepted without an index on the
// referring columns, each with why. Deleting or renaming a referenced row
// makes SQLite look for the rows that refer to it, and without such an index
// that is a read of the whole referring table inside the write.
var unindexedForeignKeys = map[string]string{}

// Every foreign key's referring columns lead an index of their table (its
// primary key counts), so a delete of the row they name reads only the rows
// that name it. A partial index does not count: it does not hold every row.
func TestEveryForeignKeyHasAnIndex(t *testing.T) {
	db := openTest(t)
	type fk struct{ table, parent, cols string }
	var keys []fk
	leading := map[string][]string{} // table -> the column lists its indexes start with
	err := db.read(func(tx *sql.Tx) error {
		tables, err := queryStrings(tx, `SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
		if err != nil {
			return err
		}
		for _, table := range tables {
			rows, err := tx.Query(`SELECT "table", group_concat("from", ',' ORDER BY seq) FROM pragma_foreign_key_list(?) GROUP BY id ORDER BY id`, table)
			if err != nil {
				return err
			}
			if err := eachRow(rows, func() error {
				k := fk{table: table}
				if err := rows.Scan(&k.parent, &k.cols); err != nil {
					return err
				}
				keys = append(keys, k)
				return nil
			}); err != nil {
				return err
			}
			pk, err := queryStrings(tx, `SELECT coalesce(group_concat(name, ',' ORDER BY pk), '') FROM pragma_table_info(?) WHERE pk > 0`, table)
			if err != nil {
				return err
			}
			leading[table] = append(leading[table], pk...)
			cols, err := queryStrings(tx, `SELECT (SELECT group_concat(name, ',' ORDER BY seqno) FROM pragma_index_info(l.name))
				FROM pragma_index_list(?) l WHERE l.partial = 0`, table)
			if err != nil {
				return err
			}
			leading[table] = append(leading[table], cols...)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) < 20 {
		t.Fatalf("read %d foreign keys, which is not the schema's", len(keys))
	}
	sorted := func(cols []string) []string {
		out := slices.Clone(cols)
		slices.Sort(out)
		return out
	}
	seen := map[string]bool{}
	for _, k := range keys {
		want := sorted(strings.Split(k.cols, ","))
		led := false
		for _, cols := range leading[k.table] {
			have := strings.Split(cols, ",")
			if len(have) >= len(want) && slices.Equal(sorted(have[:len(want)]), want) {
				led = true
				break
			}
		}
		name := k.table + "(" + k.cols + ")"
		seen[name] = true
		if _, accepted := unindexedForeignKeys[name]; accepted == led {
			if led {
				t.Errorf("%s is accepted without an index and has one: take it off unindexedForeignKeys", name)
			} else {
				t.Errorf("%s refers to %s and no index of %s starts with it: a delete in %s reads %s whole. Add the index, or accept it in unindexedForeignKeys with the reason",
					name, k.parent, k.table, k.parent, k.table)
			}
		}
	}
	for name := range unindexedForeignKeys {
		if !seen[name] {
			t.Errorf("unindexedForeignKeys names %s, which is no foreign key of the schema", name)
		}
	}
}

// Users answers each account exactly as User does, whether it reads them in
// its four statements or, on a volume opened as is that predates a column
// they name, account by account.
func TestUsersAnswersEachAccountAsUserDoes(t *testing.T) {
	check := func(t *testing.T, db *DB, want int) {
		t.Helper()
		all, err := db.Users()
		if err != nil {
			t.Fatal(err)
		}
		if len(all) != want {
			t.Fatalf("Users answers %d accounts, want %d", len(all), want)
		}
		if !slices.IsSortedFunc(all, func(a, b User) int { return strings.Compare(a.Username, b.Username) }) {
			t.Fatal("Users is not in username order")
		}
		for _, u := range all {
			one, err := db.User(u.Username)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(u, one) {
				t.Errorf("Users answers %s as\n%+v\nand User as\n%+v", u.Username, u, one)
			}
		}
	}
	t.Run("a serving volume", func(t *testing.T) {
		db := teamsServer(t, true)
		for i, name := range []string{"alice", "alice", "carol", "alice"} {
			if _, err := db.MintTokenCreatedAt(name, fmt.Sprintf("device %d", i), at.Add(-time.Duration(i)*time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := db.MintWebSession("carol", "browser", false, at); err != nil {
			t.Fatal(err)
		}
		roots := []string{"media", "archive"}
		display := "Bob Stone"
		if _, err := db.UpdateUser("bob", Settings{SourceRoots: &roots, DisplayName: &display}); err != nil {
			t.Fatal(err)
		}
		off := true
		if _, err := db.UpdateUser("carol", Settings{Disabled: &off}); err != nil {
			t.Fatal(err)
		}
		enrol(t, db, "alice")
		check(t, db, 4)
		all, _ := db.Users()
		byName := map[string]User{}
		for _, u := range all {
			byName[u.Username] = u
		}
		if a := byName["alice"]; len(a.Tokens) != 3 || a.RecoveryCodesLeft == 0 || !a.TwoFactorEnabled() {
			t.Fatalf("alice = %d tokens, %d codes, two-factor %v", len(a.Tokens), a.RecoveryCodesLeft, a.TwoFactorEnabled())
		}
		if b := byName["bob"]; !slices.Equal(b.SourceRoots, []string{"archive", "media"}) || len(b.Tokens) != 0 || b.RecoveryCodesLeft != 0 || b.DisplayName != display {
			t.Fatalf("bob = roots %q, %d tokens, %d codes, name %q", b.SourceRoots, len(b.Tokens), b.RecoveryCodesLeft, b.DisplayName)
		}
		if c := byName["carol"]; len(c.Tokens) != 2 || !c.Disabled {
			t.Fatalf("carol = %d tokens, disabled %v", len(c.Tokens), c.Disabled)
		}
	})
	t.Run("an older volume opened as is", func(t *testing.T) {
		dir, _ := olderVolume(t)
		db, err := OpenAsIs(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		check(t, db, 2)
	})
}

// The pusher's question of one account reads that account's row by its
// key, and the admin and one-time sign-in reads their partial indexes.
func TestTheAccountReadsUseTheirIndexes(t *testing.T) {
	db := openTest(t)
	for _, c := range []struct{ name, query, want string }{
		{"a device's account", `SELECT 1 FROM tokens WHERE username = ? AND ` + pushable, "SEARCH pu EXISTS USING PRIMARY KEY (username=?)"},
		{"the admins", `SELECT count(*) FROM users WHERE ` + isAdmin + ` AND disabled = 0`, "users_admins"},
		{"a one-time sign-in", `SELECT username, invite_expires_at FROM users WHERE invite_hash = ?`, "users_invite"},
		{"a deleted account's uploads", forgetCommitter, "files USING INDEX files_grantee"},
		{"a deleted account's pending rows", forgetDeclarer, "files_grantee (declared_by=?)"},
		{"an account's groups", `SELECT g.id FROM group_members mine CROSS JOIN groups g ON g.id = mine.group_id WHERE mine.username = ?`, "group_members_user (username=?)"},
	} {
		args := make([]any, strings.Count(c.query, "?"))
		// A walk of a partial index reads the rows it was made for.
		plan := planOf(t, db, c.query, args...)
		if !strings.Contains(plan, c.want) || strings.Contains(strings.ReplaceAll(plan, "SCAN files USING INDEX files_grantee", ""), "SCAN") {
			t.Errorf("%s: the plan lacks %q or reads a table whole:\n%s", c.name, c.want, plan)
		}
	}
}

// accountIndexes are the deferred indexes a deleted account's name is found
// through.
var accountIndexes = []string{"files_grantee", "share_user_grants_by", "share_group_grants_by", "group_members_by"}

// The previous release names none of the indexes a deleted account's name
// is found through, so SQLite keeps each for that release's writes as for
// this tree's: the grants, members and uploads the previous release writes
// on a volume this tree wrote are the ones this tree's delete then finds. A
// volume that release served without them (one this tree's background build
// had not reached) deletes an account the same, by longer reads, and gets
// them built whole from the rows.
func TestThePreviousReleaseKeepsTheAccountIndexesRight(t *testing.T) {
	for _, built := range []bool{true, false} {
		name := "the indexes built before the rollback"
		if !built {
			name = "the indexes not built before the rollback"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			db, err := Open(dir)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if _, _, err := db.CreateUser("root", "pw-root", RoleAdmin, Settings{}); err != nil {
				t.Fatal(err)
			}
			seedUsers(t, db, "alice", "bob", "carol", "dave")
			if err := db.SetSetting(whoSeesWhomSetting, string(WhoEveryone)); err != nil {
				t.Fatal(err)
			}
			team := mustGroup(t, db, "team", "bob")
			if err := db.AddGroupMember(team.ID, "carol", "bob", at); err != nil {
				t.Fatal(err)
			}
			s := mustShare(t, db, CreateOptions{Name: "report", Owner: "alice"})
			put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true, Share: true}))
			put(t, db, s.ID, by("bob"), person("carol", Rights{}), toGroup(team.ID, Rights{}))
			bob := Rights{Add: true}.HeldBy("bob")
			for _, p := range []string{"pending.txt", "committed.txt", "later.txt"} {
				if _, err := db.DeclareFileAs(s.ID, p, 1, &bob); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, err := db.CommitUpload(CommitInput{ShareID: s.ID, Path: "committed.txt", Size: 1, SHA256: "x", Mime: "text/plain", Rights: &bob}); err != nil {
				t.Fatal(err)
			}
			if !built {
				for _, ix := range accountIndexes {
					if _, err := db.w.Exec(`DROP INDEX ` + ix); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}

			prev, err := prevrelease.Open(dir)
			if err != nil {
				t.Fatalf("server %s serving open: %v", prevrelease.Version, err)
			}
			if err := prev.AddGroupMember(team.ID, "dave", "bob", at); err != nil {
				t.Fatalf("server %s adds a member: %v", prevrelease.Version, err)
			}
			if _, _, _, err := prev.PutGrants(s.ID, []prevrelease.GrantInput{{Kind: prevrelease.GrantUser, Name: "dave"}},
				prevrelease.GrantOpts{By: "bob", Now: at}); err != nil {
				t.Fatalf("server %s grants: %v", prevrelease.Version, err)
			}
			prevBob := prevrelease.Rights{Add: true}.HeldBy("bob")
			if _, _, err := prev.CommitUpload(prevrelease.CommitInput{ShareID: s.ID, Path: "later.txt", Size: 1, SHA256: "x", Mime: "text/plain", Rights: &prevBob}); err != nil {
				t.Fatalf("server %s commits a grantee's upload: %v", prevrelease.Version, err)
			}
			if _, err := prev.DeclareFileAs(s.ID, "prev.txt", 1, &prevBob); err != nil {
				t.Fatalf("server %s declares a grantee's upload: %v", prevrelease.Version, err)
			}
			if err := prev.Close(); err != nil {
				t.Fatal(err)
			}

			db, err = Open(dir)
			if err != nil {
				t.Fatalf("Open after the previous release: %v", err)
			}
			defer db.Close()
			naming := func() map[string]int {
				t.Helper()
				out := map[string]int{}
				for what, q := range map[string]string{
					"grants to people": `SELECT count(*) FROM share_user_grants WHERE granted_by = 'bob'`,
					"grants to groups": `SELECT count(*) FROM share_group_grants WHERE granted_by = 'bob'`,
					"members":          `SELECT count(*) FROM group_members WHERE added_by = 'bob'`,
					"declared":         `SELECT count(*) FROM files WHERE declared_by = 'bob'`,
					"committed":        `SELECT count(*) FROM files WHERE committed_by LIKE '% bob'`,
				} {
					var n int
					if err := db.w.QueryRow(q).Scan(&n); err != nil {
						t.Fatal(err)
					}
					out[what] = n
				}
				return out
			}
			want := map[string]int{"grants to people": 2, "grants to groups": 1, "members": 2, "declared": 2, "committed": 2}
			if got := naming(); !reflect.DeepEqual(got, want) {
				t.Fatalf("the rows naming bob after the previous release = %v, want %v", got, want)
			}
			if !built {
				// The delete finds every row by its longer read.
				if err := db.DeleteUser("bob"); err != nil {
					t.Fatal(err)
				}
				if got := naming(); !reflect.DeepEqual(got, map[string]int{"grants to people": 0, "grants to groups": 0, "members": 0, "declared": 0, "committed": 0}) {
					t.Fatalf("after the delete without the indexes, rows still name bob: %v", got)
				}
			}
			wantBuilt := len(accountIndexes)
			if built {
				wantBuilt = 0
			}
			if n, left, err := db.BuildDeferred(); err != nil || n != wantBuilt || len(left) != 0 {
				t.Fatalf("BuildDeferred = %d, %v, %v, want %d", n, left, err, wantBuilt)
			}
			if built {
				if err := db.DeleteUser("bob"); err != nil {
					t.Fatal(err)
				}
				if got := naming(); !reflect.DeepEqual(got, map[string]int{"grants to people": 0, "grants to groups": 0, "members": 0, "declared": 0, "committed": 0}) {
					t.Fatalf("after the delete, rows still name bob: %v", got)
				}
			}
			// The grants bob added are the owner's, the members added by no one.
			var owners, nobody int
			if err := db.w.QueryRow(`SELECT (SELECT count(*) FROM share_user_grants WHERE granted_by = 'alice' AND username IN ('carol', 'dave'))
				+ (SELECT count(*) FROM share_group_grants WHERE granted_by = 'alice'),
				(SELECT count(*) FROM group_members WHERE group_id = ? AND added_by = '')`, team.ID).Scan(&owners, &nobody); err != nil {
				t.Fatal(err)
			}
			if owners != 3 || nobody != 2 {
				t.Fatalf("after the delete %d grants are the owner's and %d members nobody's, want 3 and 2", owners, nobody)
			}
			var verdict string
			if err := db.w.QueryRow(`PRAGMA integrity_check`).Scan(&verdict); err != nil || verdict != "ok" {
				t.Fatalf("integrity_check after the previous release = %q, %v", verdict, err)
			}
		})
	}
}

// A deferred index on files is left unbuilt on a database at or past its
// size: the build would hold every write for as long as reading every file
// takes. The other deferred indexes are built, a later call leaves it again,
// and deleting an account takes its name off its uploads all the same.
func TestALargeDatabaseKeepsItsFilesIndexUnbuilt(t *testing.T) {
	at := slices.IndexFunc(deferredObjects, func(o struct {
		name, create string
		under        int64
	}) bool {
		return o.name == "files_grantee"
	})
	if at < 0 || deferredObjects[at].under != deferredFilesUnder {
		t.Fatalf("files_grantee is not deferred under deferredFilesUnder: %d", at)
	}
	for _, o := range deferredObjects {
		if strings.Contains(o.create, " ON files(") != (o.under > 0) {
			t.Errorf("%s: an index on files is built under a size, and only one on files", o.name)
		}
	}
	dir, _ := olderVolume(t)
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	seedUsers(t, db, "bob")
	if err := db.SetSetting(whoSeesWhomSetting, string(WhoEveryone)); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := db.w.QueryRow(`SELECT id FROM shares LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	put(t, db, id, by("alice"), person("bob", Rights{Add: true}))
	bob := Rights{Add: true}.HeldBy("bob")
	for _, p := range []string{"pending.txt", "committed.txt"} {
		if _, err := db.DeclareFileAs(id, p, 1, &bob); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := db.CommitUpload(CommitInput{ShareID: id, Path: "committed.txt", Size: 1, SHA256: "x", Mime: "text/plain", Rights: &bob}); err != nil {
		t.Fatal(err)
	}

	deferredObjects[at].under = 1
	defer func() { deferredObjects[at].under = deferredFilesUnder }()
	for round := 1; round <= 2; round++ {
		wantBuilt := len(deferredObjects) - 1
		if round == 2 {
			wantBuilt = 0
		}
		n, left, err := db.BuildDeferred()
		if err != nil || n != wantBuilt || !slices.Equal(left, []string{"files_grantee"}) {
			t.Fatalf("round %d: BuildDeferred = %d, %v, %v; want %d and files_grantee left", round, n, left, err, wantBuilt)
		}
	}
	if hasObject(t, dir, "index", "files_grantee") {
		t.Fatal("files_grantee was built on a database past its size")
	}
	if err := db.DeleteUser("bob"); err != nil {
		t.Fatal(err)
	}
	var naming, kept int
	if err := db.w.QueryRow(`SELECT count(*) FILTER (WHERE declared_by IS NOT NULL OR committed_by IS NOT NULL), count(*)
		FROM files WHERE share_id = ?`, id).Scan(&naming, &kept); err != nil {
		t.Fatal(err)
	}
	if naming != 0 || kept != 2 {
		t.Fatalf("after the delete %d of the share's %d files name an uploader, want 0 of 2", naming, kept)
	}

	deferredObjects[at].under = deferredFilesUnder
	if n, left, err := db.BuildDeferred(); err != nil || n != 1 || len(left) != 0 {
		t.Fatalf("under its size BuildDeferred = %d, %v, %v; want the one index built", n, left, err)
	}
}
