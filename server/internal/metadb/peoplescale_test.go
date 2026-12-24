package metadb

import (
	"database/sql"
	"fmt"
	"math/rand/v2"
	"os"
	"sort"
	"testing"
	"time"
)

// TestPeopleSearchLatencies measures the people picker (`People`, limit 50)
// and `SeesAnyone` on generated volumes, logs the median and the worst of
// nine runs, and pins each median under a budget several times what a busy
// machine measures. Run with HYPERDROP_SCALE_TEST=1.
//
// The volumes (seedPeopleScale): 100,000 accounts u000000..u099999, 10,000
// groups of 20 random members, u000001 in 1,000 of those groups, and one
// group "big" holding every even account (50,000 members), once with names
// and once with none, so the difference between the two is what reading the
// names costs; and 1,000 accounts with names, the same shape a hundred times
// smaller (u000001 in 10 groups, "big" of 500).
func TestPeopleSearchLatencies(t *testing.T) {
	if os.Getenv("HYPERDROP_SCALE_TEST") == "" {
		t.Skip("set HYPERDROP_SCALE_TEST=1 to run the 100k-account people search measurement")
	}
	t.Run("names", func(t *testing.T) { measurePeopleSearch(t, true, 100000) })
	t.Run("no names", func(t *testing.T) { measurePeopleSearch(t, false, 100000) })
	t.Run("1,000 accounts", func(t *testing.T) { measurePeopleSearch(t, true, 1000) })
}

func measurePeopleSearch(t *testing.T, names bool, accounts int) {
	db := openTest(t)
	seedPeopleScale(t, db, names, accounts)
	median := func(label, q string, budget time.Duration, fn func() error) {
		t.Helper()
		var ds []time.Duration
		for k := 0; k < 9; k++ {
			s := time.Now()
			if err := fn(); err != nil {
				t.Fatal(err)
			}
			ds = append(ds, time.Since(s))
		}
		sort.Slice(ds, func(a, b int) bool { return ds[a] < ds[b] })
		m, worst := ds[len(ds)/2], ds[len(ds)-1]
		t.Logf("%-32s q=%-7q median %8v worst %8v (budget %v)", label, q, m.Round(10*time.Microsecond), worst.Round(10*time.Microsecond), budget)
		if m > budget {
			t.Errorf("%s q=%q: median %v exceeds %v", label, q, m, budget)
		}
	}
	people := func(label string, viewer User, budgets map[string]time.Duration) {
		t.Helper()
		for _, q := range []string{"", "a", "pet", "u0999", "zzz"} {
			median(label, q, budgets[q], func() error {
				_, _, err := db.People(viewer, q, 50)
				return err
			})
		}
	}
	ms := func(d ...int) map[string]time.Duration {
		m := map[string]time.Duration{}
		for k, q := range []string{"", "a", "pet", "u0999", "zzz"} {
			m[q] = time.Duration(d[k]) * time.Millisecond
		}
		return m
	}
	// Under everyone the walk of users stops at the 50th match: a start many
	// names share ("a", "pet") stops early, and a query that fewer than 50
	// accounts match ("u0999", "zzz", and every name start on the volume
	// with no names) reads every account.
	walk := ms(30, 15, 15, 200, 200)
	// Under "people in their groups" a query stops at the 50th match too: in
	// the group of 50,000 once its walk has passed 50 that match, in 1,000
	// groups of 20 after the sort of their 20,000 members. A query fewer than
	// 50 mates match tests every mate.
	inMany, inBig := ms(50, 40, 40, 150, 150), ms(40, 20, 20, 150, 150)
	if !names {
		walk["a"], walk["pet"] = 200*time.Millisecond, 200*time.Millisecond
		inMany["a"], inMany["pet"] = 150*time.Millisecond, 150*time.Millisecond
		inBig["a"], inBig["pet"] = 150*time.Millisecond, 150*time.Millisecond
	}
	if accounts < 10000 {
		walk, inMany, inBig = ms(10, 10, 10, 10, 10), ms(10, 10, 10, 10, 10), ms(10, 10, 10, 10, 10)
	}

	people("admin (sees everyone)", User{Username: "u000000", Role: RoleAdmin}, walk)
	if err := db.SetSetting(whoSeesWhomSetting, "everyone"); err != nil {
		t.Fatal(err)
	}
	people("everyone, a user", User{Username: "u000003", Role: RoleUser}, walk)
	if err := db.SetSetting(whoSeesWhomSetting, "group"); err != nil {
		t.Fatal(err)
	}
	people(fmt.Sprintf("their groups, in %d groups", accounts/100), User{Username: "u000001", Role: RoleUser}, inMany)
	people(fmt.Sprintf("their groups, in a %d group", accounts/2), User{Username: "u000004", Role: RoleUser}, inBig)
	median(fmt.Sprintf("SeesAnyone, in %d groups", accounts/100), "", 5*time.Millisecond, func() error {
		_, err := db.SeesAnyone(User{Username: "u000001", Role: RoleUser})
		return err
	})
}

// seedPeopleScale fills db with accounts u000000.. of the given number,
// one group of 20 random members for every 10 accounts, u000001 in a tenth of
// those groups, and one group "big" holding every even account; with names,
// an administrator's name on every even account and a company login's on
// every third.
func seedPeopleScale(t *testing.T, db *DB, names bool, accounts int) {
	t.Helper()
	r := rand.New(rand.NewPCG(7, 7))
	firsts := []string{"Anna", "Dan", "Maria", "Peter", "Olga", "Ivan", "Sofia", "Lena", "Mark", "Nina", "Oleg", "Paul", "Rita", "Sam", "Tom", "Vera", "Yuri", "Zoe", "Alan", "Emma"}
	lasts := []string{"Petrova", "Antonov", "Smith", "Ray", "Carter", "Ivanova", "Brown", "Klein", "Novak", "Orlov", "Lund", "Moreau", "Rossi", "Silva", "Weber", "Young", "Hale", "Jones", "Kurz", "Dahl"}
	person := func() string { return firsts[r.IntN(len(firsts))] + " " + lasts[r.IntN(len(lasts))] }
	name := func(i int) string { return fmt.Sprintf("u%06d", i) }
	err := db.write(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO login_providers(id, kind, label, issuer, default_quota_bytes, created_at, enabled) VALUES ('p1', 'slack', 'Slack', 'x', 0, 1, 1)`); err != nil {
			return err
		}
		u, err := tx.Prepare(`INSERT INTO users(username, password_hash, role, created_at, display_name) VALUES (?, 'x', 'user', 1, ?)`)
		if err != nil {
			return err
		}
		id, err := tx.Prepare(`INSERT INTO user_identities(provider_id, subject, username, display_name, bound_at) VALUES ('p1', ?, ?, ?, 1)`)
		if err != nil {
			return err
		}
		for i := 0; i < accounts; i++ {
			var dn any
			if names && i%2 == 0 {
				dn = person()
			}
			if _, err := u.Exec(name(i), dn); err != nil {
				return err
			}
			if names && i%3 == 0 {
				if _, err := id.Exec(fmt.Sprintf("s%d", i), name(i), person()); err != nil {
					return err
				}
			}
		}
		g, err := tx.Prepare(`INSERT INTO groups(id, name, name_fold, created_by, created_at) VALUES (?, ?, ?, 'u000000', 1)`)
		if err != nil {
			return err
		}
		m, err := tx.Prepare(`INSERT OR IGNORE INTO group_members(group_id, username, added_at, added_by) VALUES (?, ?, 1, 'u000000')`)
		if err != nil {
			return err
		}
		for k := 0; k < accounts/10; k++ {
			gid := fmt.Sprintf("g%05d", k)
			if _, err := g.Exec(gid, gid, gid); err != nil {
				return err
			}
			for j := 0; j < 20; j++ {
				if _, err := m.Exec(gid, name(2+r.IntN(accounts-2))); err != nil {
					return err
				}
			}
			if k < accounts/100 {
				if _, err := m.Exec(gid, name(1)); err != nil {
					return err
				}
			}
		}
		if _, err := g.Exec("big", "big", "big"); err != nil {
			return err
		}
		for i := 2; i < accounts; i += 2 {
			if _, err := m.Exec("big", name(i)); err != nil {
				return err
			}
		}
		_, err = tx.Exec(`ANALYZE`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
