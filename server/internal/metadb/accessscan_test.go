package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"testing"
	"time"

	"hyperdrop/server/internal/shareid"
)

// scanID is the n-th share id of a generated world.
func scanID(n int) string {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	b := []byte("Sxxxxxxxxxxxxxxx")
	for i := len(b) - 1; i >= 1; i-- {
		b[i] = alphabet[n%len(alphabet)]
		n /= len(alphabet)
	}
	return string(b)
}

// sharedWorld fills db with accounts (some suspended or expired), groups
// with random members beside Everyone, one account in forty groups and some
// in none but Everyone, shares (some expired, some inboxes, some linked) and
// grants to people and to groups whose times repeat, so a share is reached
// several ways and many shares tie. It answers the accounts.
func sharedWorld(t *testing.T, db *DB, r *rand.Rand, now time.Time) []string {
	t.Helper()
	if !shareid.ValidID(scanID(0)) {
		t.Fatal("the generated ids are no share ids")
	}
	var names []string
	for i := range 30 {
		names = append(names, fmt.Sprintf("u%02d", i))
	}
	someone := func() string { return names[r.IntN(len(names))] }
	stamp := func() int64 { return toNS(now) - int64(r.IntN(14)) }
	err := db.write(func(tx *sql.Tx) error {
		for _, n := range names {
			var expires any
			switch r.IntN(10) {
			case 0:
				expires = toNS(now.Add(-time.Hour))
			case 1:
				expires = toNS(now.Add(time.Hour))
			}
			if _, err := tx.Exec(`INSERT INTO users(username, password_hash, role, created_at, disabled, account_expires_at)
				VALUES(?, 'x', 'user', 1, ?, ?)`, n, r.IntN(10) == 0, expires); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO group_members(group_id, username, added_at, added_by) VALUES(?, ?, 1, '')`, EveryoneID, n); err != nil {
				return err
			}
		}
		groups := []string{EveryoneID}
		for g := range 48 {
			id := fmt.Sprintf("g%02d", g)
			groups = append(groups, id)
			if _, err := tx.Exec(`INSERT INTO groups(id, name, name_fold, enabled, created_by, created_at) VALUES(?, ?, ?, 1, '', 1)`,
				id, id, id); err != nil {
				return err
			}
			for i, n := range names {
				in := r.IntN(100) < []int{3, 3, 10, 10, 30, 30, 60, 0}[min(g, 7)]
				if i == 0 && g >= 8 {
					in = true
				}
				if i >= 25 {
					in = false
				}
				if !in {
					continue
				}
				if _, err := tx.Exec(`INSERT INTO group_members(group_id, username, added_at, added_by) VALUES(?, ?, 1, '')`, id, n); err != nil {
					return err
				}
			}
		}
		const shares = 160
		for i := range shares {
			var expires any
			switch r.IntN(10) {
			case 0:
				expires = toNS(now.Add(-time.Hour))
			case 1:
				expires = toNS(now.Add(time.Hour))
			}
			if _, err := tx.Exec(`INSERT INTO shares(id, owner, name, name_lower, created_at, modified_at, inbox, expires_at)
				VALUES(?, ?, 's', 's', 1, 1, ?, ?)`, scanID(i), someone(), r.IntN(12) == 0, expires); err != nil {
				return err
			}
			if r.IntN(8) == 0 {
				if _, err := tx.Exec(`INSERT INTO share_sources(share_id, source, position) VALUES(?, 'folder', 0)`, scanID(i)); err != nil {
					return err
				}
			}
		}
		for range 700 {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO share_user_grants(share_id, username, can_add, can_edit, can_share, granted_by, granted_at)
				VALUES(?, ?, ?, ?, ?, ?, ?)`, scanID(r.IntN(shares)), someone(), r.IntN(2), r.IntN(2), r.IntN(2), someone(), stamp()); err != nil {
				return err
			}
		}
		for range 900 {
			group := groups[r.IntN(len(groups))]
			if r.IntN(6) == 0 {
				group = EveryoneID
			}
			if _, err := tx.Exec(`INSERT OR IGNORE INTO share_group_grants(share_id, group_id, can_add, can_edit, can_share, granted_by, granted_at)
				VALUES(?, ?, ?, ?, ?, ?, ?)`, scanID(r.IntN(shares)), group, r.IntN(2), r.IntN(2), r.IntN(2), someone(), stamp()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// AccessesStanding answers for a set of shares what AccessStanding answers
// for each, on a random volume, for every account and for no account.
func TestAccessesStandingAnswersAsAccessStandingDoesForEach(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 17))
	db := openTest(t)
	now := time.Now()
	names := sharedWorld(t, db, r, now)
	ids := []string{scanID(999999), "no id"}
	for i := range 160 {
		ids = append(ids, scanID(i))
	}
	viewing := 0
	for _, n := range append([]string{"nobody"}, names...) {
		got, err := db.AccessesStanding(ids, n, now)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]GranteeAccess{}
		for _, id := range ids {
			a, err := db.AccessStanding(id, n, now)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			want[id] = a
			if a.View && !a.Owner {
				viewing++
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("AccessesStanding for %s = %+v; share by share it is %+v", n, got, want)
		}
	}
	if viewing < 500 {
		t.Fatalf("the world gives %d views to compare: too few", viewing)
	}
}
