package metadb

import (
	"database/sql"
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"
)

// people is People's accounts, read with the groups' members split between
// the sorted head and the walked tail at head members a group.
func (db *DB) people(viewer User, q string, limit, head int) (people []Person, err error) {
	if limit <= 0 || limit > peopleLimit {
		limit = peopleLimit
	}
	q = strings.ToLower(strings.TrimSpace(q))
	err = db.read(func(tx *sql.Tx) error {
		people, err = peopleTx(tx, viewer, q, limit, time.Now(), head)
		return err
	})
	return people, err
}

// prefixEnd answers the smallest string greater than every string that
// starts with prefix, and false when there is none (an empty prefix, or
// one of 0xFF bytes alone).
func prefixEnd(prefix string) (string, bool) {
	b := []byte(prefix)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] < 0xFF {
			b[i]++
			return string(b[:i+1]), true
		}
	}
	return "", false
}

// unionMates is People's accounts under "people in their groups" read by
// another statement: each of the viewer's groups' first limit members whose
// username starts with q, united with every mate whose name has a word that
// does, then filtered and ordered as a whole. It reads every mate's names on
// every query; the test holds People to its answers.
func unionMates(db *DB, viewer User, q string, limit int, now time.Time) (people []Person, err error) {
	if limit <= 0 || limit > peopleLimit {
		limit = peopleLimit
	}
	q = strings.ToLower(strings.TrimSpace(q))
	ns := toNS(now)
	first := `SELECT b.username AS n FROM group_members b CROSS JOIN users u ON u.username = b.username
		WHERE b.group_id = a.group_id AND b.username <> ? AND ` + activeCond
	args := []any{viewer.Username, ns}
	if q != "" {
		first += ` AND b.username >= ? AND substr(b.username, 1, length(?)) = ?`
		args = append(args, q, q, q)
		if end, ok := prefixEnd(q); ok {
			first += ` AND b.username < ?`
			args = append(args, end)
		}
	}
	byName := ` j.value AS name FROM ` + matesGroups + `,
		json_each((SELECT json_group_array(n) FROM (` + first + ` ORDER BY b.username LIMIT ?))) j
		WHERE a.username = ?`
	args = append(args, limit, viewer.Username)
	mates := `SELECT DISTINCT` + byName
	if q != "" {
		mates = `SELECT` + byName + ` UNION SELECT b.username ` + groupMates + ` AND (EXISTS (SELECT 1 FROM user_identities i
			WHERE i.username = b.username AND ` + wordStart("i.display_name") + `)
			OR EXISTS (SELECT 1 FROM users n WHERE n.username = b.username AND ` + wordStart("n.display_name") + `))`
		args = append(args, viewer.Username, q, q)
	}
	named := `(substr(u.username, 1, length(?)) = ? OR EXISTS (SELECT 1 FROM user_identities i
		WHERE i.username = u.username AND ` + wordStart("i.display_name") + `)
		OR ` + wordStart("u.display_name") + `)`
	err = db.read(func(tx *sql.Tx) error {
		people, err = queryPeople(tx, `SELECT u.username, `+displayNameOf+` FROM (`+mates+`) s
			CROSS JOIN users u ON u.username = s.name
			WHERE u.username <> ? AND `+activeCond+` AND `+named+`
			ORDER BY s.name LIMIT ?`, append(args, viewer.Username, ns, q, q, q, q, limit)...)
		return err
	})
	return people, err
}

// matesWorld fills db with accounts whose usernames share prefixes, some that
// cannot sign in, names an administrator set and names from one or two
// company logins (in either order of binding, some empty), and groups of
// every size: three of hundreds of members and many of a few, and Everyone
// holding every account. It answers the usernames, and puts the
// first account in every group.
func matesWorld(t *testing.T, db *DB, r *rand.Rand, now time.Time) []string {
	t.Helper()
	pool := []string{"Anna Petrova", "anna", "ANNA P", "Peter Antonov", "Zoë Carter", "Émile Zola", "ÉMILE", "Alan B", "B",
		"100% Kate", "under_score", "\u212Aate Kelvin", "\u0130lker Ay", "\u01C5emal", "a%b_c", "Ab", "u0 Ray", ""}
	var names []string
	seen := map[string]bool{}
	for len(names) < 1500 {
		var n string
		switch r.IntN(3) {
		case 0:
			n = fmt.Sprintf("u%04d", r.IntN(3000))
		case 1:
			n = fmt.Sprintf("%c%c%d", 'a'+rune(r.IntN(3)), 'a'+rune(r.IntN(3)), r.IntN(50))
		default:
			n = fmt.Sprintf("p%03d", r.IntN(1000))
		}
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	err := db.write(func(tx *sql.Tx) error {
		for _, p := range []string{"p1", "p2"} {
			if _, err := tx.Exec(`INSERT INTO login_providers(id, kind, label, issuer, default_quota_bytes, created_at)
				VALUES(?, 'slack', ?, '', 0, 1)`, p, p); err != nil {
				return err
			}
		}
		for i, n := range names {
			var expires, off, dn any
			switch r.IntN(10) {
			case 0:
				expires = toNS(now.Add(-time.Hour))
			case 1:
				expires = toNS(now.Add(time.Hour))
			}
			if r.IntN(10) == 0 {
				off = toNS(now)
			}
			if r.IntN(2) == 0 {
				dn = pool[r.IntN(len(pool))]
			}
			if _, err := tx.Exec(`INSERT INTO users(username, password_hash, role, created_at, disabled, account_expires_at, sign_in_off_at, display_name)
				VALUES(?, 'x', ?, 1, ?, ?, ?, ?)`, n, RoleUser, r.IntN(10) == 0, expires, off, dn); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO group_members(group_id, username, added_at, added_by) VALUES(?, ?, 1, '')`, EveryoneID, n); err != nil {
				return err
			}
			for k, p := range []string{"p1", "p2"} {
				if r.IntN(3) != 0 {
					continue
				}
				var name any
				if r.IntN(5) != 0 {
					name = pool[r.IntN(len(pool))]
				}
				if _, err := tx.Exec(`INSERT INTO user_identities(provider_id, subject, username, display_name, bound_at)
					VALUES(?, ?, ?, ?, ?)`, p, fmt.Sprintf("S%d", i), n, name, r.IntN(3)+k); err != nil {
					return err
				}
			}
		}
		member := func(g, n string) error {
			_, err := tx.Exec(`INSERT OR IGNORE INTO group_members(group_id, username, added_at, added_by) VALUES(?, ?, 1, '')`, g, n)
			return err
		}
		for g := range 40 {
			id := fmt.Sprintf("g%02d", g)
			if _, err := tx.Exec(`INSERT INTO groups(id, name, name_fold, created_by, created_at) VALUES(?, ?, ?, '', 1)`,
				id, id, id); err != nil {
				return err
			}
			size := 3 + r.IntN(25)
			if g < 3 {
				size = 300 + r.IntN(600)
			}
			for range size {
				if err := member(id, names[r.IntN(len(names))]); err != nil {
					return err
				}
			}
			if err := member(id, names[0]); err != nil {
				return err
			}
		}
		_, err := tx.Exec(`ANALYZE`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return names
}

func TestPeopleAmongGroupMatesAnswersAsReadingEveryMateDoes(t *testing.T) {
	queries := append([]string{"u", "u0", "u01", "U012", "p", "p9", "ab", "aa1", "c", "u0 r", "0"}, peopleQueries...)
	for seed := uint64(1); seed <= 2; seed++ {
		r := rand.New(rand.NewPCG(seed, 11))
		db := openTest(t)
		now := time.Now()
		names := matesWorld(t, db, r, now)
		viewers := []string{names[0]}
		for range 9 {
			viewers = append(viewers, names[r.IntN(len(names))])
		}
		for _, mode := range []string{"group", "everyone", "nobody"} {
			if err := db.SetSetting(whoSeesWhomSetting, mode); err != nil {
				t.Fatal(err)
			}
			for _, n := range viewers {
				viewer := mustUserRow(t, db, n)
				for _, q := range queries {
					for _, limit := range []int{3, 50} {
						var want []Person
						var err error
						if mode == "group" {
							want, err = unionMates(db, viewer, q, limit, now)
						} else {
							want, err = scanPeople(db, viewer, q, limit, now)
						}
						if err != nil {
							t.Fatal(err)
						}
						got, _, err := db.People(viewer, q, limit)
						if err != nil || !reflect.DeepEqual(got, want) {
							t.Fatalf("seed %d mode %s: People(%s, %q, %d) = %+v, %v; want %+v", seed, mode, n, q, limit, got, err, want)
						}
						if mode != "group" {
							continue
						}
						for _, head := range []int{0, 7} {
							got, err := db.people(viewer, q, limit, head)
							if err != nil || !reflect.DeepEqual(got, want) {
								t.Fatalf("seed %d: people(%s, %q, %d, head %d) = %+v, %v; want %+v", seed, n, q, limit, head, got, err, want)
							}
						}
					}
				}
			}
		}
	}
}

// TestThePickerReadsGroupMatesByRanges pins the plan of the statement People
// reads group mates with: the viewer's groups from its memberships, each
// group's head and tail as ranges of the group's key, the heads read in the
// order their sort gives with no sort of their own before the limit, and
// names read by key for the answer's rows.
func TestThePickerReadsGroupMatesByRanges(t *testing.T) {
	db := openTest(t)
	seedPeopleScale(t, db, true, 1000)
	query, args := matesPeople("u000004", "pet", toNS(time.Now()), 50, matesHead)
	want := []string{
		"CO-ROUTINE s", "MERGE (UNION)", "LEFT", "CO-ROUTINE (subquery-7)", "CO-ROUTINE heads", "MERGE (UNION)", "LEFT",
		"MATERIALIZE mg",
		"SEARCH a USING COVERING INDEX group_members_user (username=?)",
		"SEARCH g USING PRIMARY KEY (id=?)",
		"CORRELATED SCALAR SUBQUERY 1", "SEARCH c USING PRIMARY KEY (group_id=?)",
		"SCAN mg", "SEARCH b USING PRIMARY KEY (group_id=?)", "USE TEMP B-TREE FOR ORDER BY",
		"RIGHT", "SCAN mg", "SEARCH b USING PRIMARY KEY (group_id=? AND username<?)", "USE TEMP B-TREE FOR ORDER BY",
		"SCAN h", "SEARCH u USING PRIMARY KEY (username=?)",
		"CORRELATED SCALAR SUBQUERY 6", "SEARCH i USING COVERING INDEX user_identities_name (username=?)",
		"SCAN (subquery-7)", "USE TEMP B-TREE FOR ORDER BY",
		"RIGHT", "SCAN mg", "SCAN j VIRTUAL TABLE INDEX 1:",
		"CORRELATED SCALAR SUBQUERY 11", "CO-ROUTINE (subquery-10)",
		"SEARCH b USING PRIMARY KEY (group_id=? AND username>?)", "SEARCH u USING PRIMARY KEY (username=?)",
		"CORRELATED SCALAR SUBQUERY 9", "SEARCH i USING COVERING INDEX user_identities_name (username=?)",
		"SCAN (subquery-10)", "USE TEMP B-TREE FOR ORDER BY",
		"SCAN s", "SEARCH u USING PRIMARY KEY (username=?)",
		"CORRELATED SCALAR SUBQUERY 5", "SEARCH i USING INDEX user_identities_name (username=?)", "USE TEMP B-TREE FOR ORDER BY",
	}
	if got := queryPlan(t, db, query, args...); !reflect.DeepEqual(got, want) {
		t.Fatalf("plan:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
