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

// scanSeenCond is who sees whom as one condition on the account %s names,
// read row by row: the definition the test holds People's and SeesAnyone's
// statements, which drive from the viewer's memberships, to.
const scanSeenCond = `(` + whoEveryoneLive + ` OR (` + whoGroupLive + ` AND EXISTS (SELECT 1 FROM group_members a
	JOIN group_members b ON a.group_id = b.group_id
	JOIN groups g ON g.id = a.group_id AND g.enabled = 1 AND g.builtin IS NOT 'everyone'
	WHERE a.username = ? AND b.username = %s)))`

// scanPeople is People's accounts by a scan of every account.
func scanPeople(db *DB, viewer User, q string, limit int, now time.Time) (people []Person, err error) {
	if limit <= 0 || limit > peopleLimit {
		limit = peopleLimit
	}
	q = strings.ToLower(strings.TrimSpace(q))
	err = db.read(func(tx *sql.Tx) error {
		people, err = queryPeople(tx, `SELECT u.username, `+displayNameOf+` FROM users u
			WHERE u.username <> ? AND `+activeCond+` AND (? OR `+strings.Replace(scanSeenCond, "%s", "u.username", 1)+`)
			AND (substr(u.username, 1, length(?)) = ? OR EXISTS (SELECT 1 FROM user_identities i
				WHERE i.username = u.username AND instr(' ' || hd_lower(i.display_name), ' ' || ?) > 0)
				OR instr(' ' || hd_lower(u.display_name), ' ' || ?) > 0)
			ORDER BY u.username LIMIT ?`,
			viewer.Username, toNS(now), viewer.IsAdmin(), viewer.Username, q, q, q, q, limit)
		return err
	})
	return people, err
}

// scanSeesAnyone is SeesAnyone by a scan of every account.
func scanSeesAnyone(db *DB, viewer User, now time.Time) (ok bool, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM users u
			WHERE u.username <> ? AND `+activeCond+` AND (? OR `+strings.Replace(scanSeenCond, "%s", "u.username", 1)+`))`,
			viewer.Username, toNS(now), viewer.IsAdmin(), viewer.Username).Scan(&ok)
	})
	return ok, err
}

// peopleWorld fills db with accounts whose names share prefixes (some
// suspended, expired or with sign-in off, some administrators), groups with
// random members, and display names in mixed case, two for some accounts.
func peopleWorld(t *testing.T, db *DB, r *rand.Rand, now time.Time) []string {
	t.Helper()
	letters := []string{"a", "b", "é", "z", "0"}
	seen := map[string]bool{}
	var names []string
	for len(names) < 70 {
		n := ""
		for range 1 + r.IntN(4) {
			n += letters[r.IntN(len(letters))]
		}
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	display := []string{"Zoë Carter", "ZOË", "zoë b", "Émile", "ÉMILE Z", "alan", "Alan B", "ab", "B", "", "0x",
		"100% Kate", "under_score", "\u212Aate Kelvin", "\u0130lker", "\u01C5emal", "a%b_c"}
	err := db.write(func(tx *sql.Tx) error {
		for _, p := range []string{"p1", "p2"} {
			if _, err := tx.Exec(`INSERT INTO login_providers(id, kind, label, issuer, default_quota_bytes, created_at)
				VALUES(?, 'slack', ?, '', 0, 1)`, p, p); err != nil {
				return err
			}
		}
		for i, n := range names {
			role := RoleUser
			if r.IntN(12) == 0 {
				role = RoleAdmin
			}
			var expires, off any
			switch r.IntN(8) {
			case 0:
				expires = toNS(now.Add(-time.Hour))
			case 1:
				expires = toNS(now.Add(time.Hour))
			}
			if r.IntN(8) == 0 {
				off = toNS(now)
			}
			if _, err := tx.Exec(`INSERT INTO users(username, password_hash, role, created_at, disabled, account_expires_at, sign_in_off_at)
				VALUES(?, 'x', ?, 1, ?, ?, ?)`, n, role, r.IntN(8) == 0, expires, off); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO group_members(group_id, username, added_at, added_by) VALUES(?, ?, 1, '')`, EveryoneID, n); err != nil {
				return err
			}
			if r.IntN(4) == 0 {
				if _, err := tx.Exec(`UPDATE users SET display_name = ? WHERE username = ?`, display[r.IntN(len(display))], n); err != nil {
					return err
				}
			}
			for k, p := range []string{"p1", "p2"} {
				if r.IntN(3) != 0 {
					continue
				}
				var name any
				if r.IntN(6) != 0 {
					name = display[r.IntN(len(display))]
				}
				if _, err := tx.Exec(`INSERT INTO user_identities(provider_id, subject, username, display_name, bound_at)
					VALUES(?, ?, ?, ?, ?)`, p, fmt.Sprintf("S%d", i), n, name, r.IntN(3)+k); err != nil {
					return err
				}
			}
		}
		for g := range 9 {
			id := fmt.Sprintf("g%d", g)
			if _, err := tx.Exec(`INSERT INTO groups(id, name, name_fold, enabled, created_by, created_at) VALUES(?, ?, ?, 1, '', 1)`,
				id, id, id); err != nil {
				return err
			}
			for _, n := range names {
				if r.IntN(100) < []int{0, 3, 3, 10, 10, 10, 30, 30, 60}[g] {
					if _, err := tx.Exec(`INSERT INTO group_members(group_id, username, added_at, added_by) VALUES(?, ?, 1, '')`, id, n); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// peopleQueries are the picker queries the equivalence tests ask: empty,
// short and long, both cases, non-ASCII letters (some whose lower case is
// ASCII or longer than the letter), LIKE's wildcards, and spaces inside and
// around.
var peopleQueries = []string{"", "a", "A", "ab", " b ", "é", "É", "zo", "ZOË", "zoë c", "émile z", "0", "z", "ala", "alan b", "q",
	"aé", "éé", "b", "carter", "ÉMILE", "x", "a b", "%", "_", "a%", "%a", "_b", "a_b", "a%b_c", "100%", "100% k", "under_",
	"k", "kate", "KATE KELVIN", "\u212A", "i\u0307", "\u0130lker", "\u01C6", "\u01C5emal", "zoë carter alan b émile 0x",
	"alan b alan b alan b alan b alan b alan b alan b alan b"}

func TestPeopleAndSeesAnyoneAnswerAsAScanOfEveryAccountDoes(t *testing.T) {
	t.Parallel()
	limits := []int{0, 1, 3, 50, 1000}
	t.Run("seeds", func(t *testing.T) {
		for seed := uint64(1); seed <= 6; seed++ {
			t.Run(fmt.Sprintf("seed %d", seed), func(t *testing.T) {
				t.Parallel()
				r := rand.New(rand.NewPCG(seed, 9))
				db := openTest(t)
				now := time.Now()
				names := peopleWorld(t, db, r, now)
				for _, mode := range []string{"", "nobody", "group", "everyone", "anything"} {
					if mode == "" {
						execRaw(t, db, `DELETE FROM meta WHERE key = ?`, settingPrefix+whoSeesWhomSetting)
					} else if err := db.SetSetting(whoSeesWhomSetting, mode); err != nil {
						t.Fatal(err)
					}
					for _, n := range names {
						viewer := mustUserRow(t, db, n)
						want, err := scanSeesAnyone(db, viewer, now)
						if err != nil {
							t.Fatal(err)
						}
						if got, err := db.SeesAnyone(viewer); err != nil || got != want {
							t.Fatalf("seed %d mode %q: SeesAnyone(%s) = %v, %v; a scan answers %v", seed, mode, n, got, err, want)
						}
						for _, q := range peopleQueries {
							// About half the queries for each viewer, a different
							// half each time.
							if r.IntN(2) == 0 {
								continue
							}
							limit := limits[r.IntN(len(limits))]
							want, err := scanPeople(db, viewer, q, limit, now)
							if err != nil {
								t.Fatal(err)
							}
							got, _, err := db.People(viewer, q, limit)
							if err != nil || !reflect.DeepEqual(got, want) {
								t.Fatalf("seed %d mode %q: People(%s, %q, %d) = %+v, %v; a scan answers %+v", seed, mode, n, q, limit, got, err, want)
							}
							if mode != "group" {
								continue
							}
							// Every split of the groups' members between the
							// sorted head and the walked tail answers the same.
							for _, head := range []int{0, 3} {
								got, err := db.people(viewer, q, limit, head)
								if err != nil || !reflect.DeepEqual(got, want) {
									t.Fatalf("seed %d mode %q: people(%s, %q, %d, head %d) = %+v, %v; a scan answers %+v", seed, mode, n, q, limit, head, got, err, want)
								}
							}
						}
					}
				}
			})
		}
	})
}
