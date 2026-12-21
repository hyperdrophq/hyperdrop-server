package metadb

import (
	"database/sql"
	"fmt"
	"math/rand/v2"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// scanShared is the definition of Shared with me, read whole: every grant
// reaching the account (grantsReaching), one row per share with the newest
// grant's time and the union of the switches, the rows Shared with me lists
// (sharingLive, sharedCond). SharedWithMe and SharedCount answer from the
// grant indexes; the test holds the statements that read every grant to
// them.
const scanShared = `WITH r AS (%s),
	best AS (SELECT share_id, max(granted_at) AS at, max(a) AS a, max(e) AS e, max(s) AS s
		FROM r GROUP BY share_id)`

var scanSharedWhere = sharingLive + ` AND ` + sharedCond("?", "b.share_id")

// scanSharedWithMe is one page of SharedWithMe by a read of every grant
// reaching the account: each row's share id, access, time and granter, and
// the next cursor.
func scanSharedWithMe(db *DB, q SharedQuery, now time.Time) (rows []SharedRow, next string, err error) {
	args := []any{q.Grantee, q.Grantee, q.Grantee, toNS(now), toNS(now)}
	after := ""
	if q.After != "" {
		at, id, err := parseSharedCursor(q.After)
		if err != nil {
			return nil, "", err
		}
		after = ` AND (b.at, b.share_id) < (?, ?)`
		args = append(args, at, id)
	}
	args = append(args, q.Limit)
	err = db.read(func(tx *sql.Tx) error {
		res, err := tx.Query(fmt.Sprintf(scanShared, grantsReaching("?", ""))+`
			SELECT b.share_id, b.at,
				(SELECT r.granted_by FROM r WHERE r.share_id = b.share_id ORDER BY r.granted_at DESC, r.granted_by LIMIT 1),
				b.a, b.e, b.s, EXISTS (SELECT 1 FROM share_sources src WHERE src.share_id = b.share_id)
			FROM best b WHERE `+scanSharedWhere+after+`
			ORDER BY b.at DESC, b.share_id DESC LIMIT ?`, args...)
		if err != nil {
			return err
		}
		return eachRow(res, func() error {
			var row SharedRow
			var when int64
			var r Rights
			var linked bool
			if err := res.Scan(&row.Share.ID, &when, &row.GrantedBy, &r.Add, &r.Edit, &r.Share, &linked); err != nil {
				return err
			}
			row.GrantedAt = fromNS(when)
			row.Access = accessFrom(false, true, linked, 1, r)
			rows = append(rows, row)
			return nil
		})
	})
	if err != nil {
		return nil, "", err
	}
	if len(rows) == q.Limit {
		last := rows[len(rows)-1]
		next = strconv.FormatInt(toNS(last.GrantedAt), 10) + "." + last.Share.ID
	}
	return rows, next, nil
}

// scanSharedCount is how many shares Shared with me lists to the account,
// by a read of every grant reaching it.
func scanSharedCount(db *DB, grantee string, now time.Time) (n int, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(fmt.Sprintf(scanShared, grantsReaching("?", ""))+`
			SELECT count(*) FROM best b WHERE `+scanSharedWhere,
			grantee, grantee, grantee, toNS(now), toNS(now)).Scan(&n)
	})
	return n, err
}

// sharedLines is what a page says of each row beside the share itself.
func sharedLines(rows []SharedRow) []string {
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, fmt.Sprintf("%s at %d by %s %+v", r.Share.ID, toNS(r.GrantedAt), r.GrantedBy, r.Access))
	}
	return out
}

// Every page of every account's Shared with me, at several page sizes (one
// share a page for some accounts), and its count are what a read of every grant reaching the account answers, on
// random volumes: with Everyone enabled and not, and with sharing paused.
func TestSharedWithMeAnswersAsAReadOfEveryGrantDoes(t *testing.T) {
	t.Parallel()
	var listed, pages atomic.Int64
	t.Run("seeds", func(t *testing.T) {
		for seed := uint64(1); seed <= 4; seed++ {
			t.Run(fmt.Sprintf("seed %d", seed), func(t *testing.T) {
				t.Parallel()
				r := rand.New(rand.NewPCG(seed, 17))
				db := openTest(t)
				now := time.Now()
				names := sharedWorld(t, db, r, now)
				for _, state := range []string{"", "everyone off", "paused"} {
					switch state {
					case "everyone off":
						execRaw(t, db, `UPDATE groups SET enabled = 0 WHERE id = ?`, EveryoneID)
					case "paused":
						execRaw(t, db, `UPDATE groups SET enabled = 1 WHERE id = ?`, EveryoneID)
						if err := db.PauseSharing(now); err != nil {
							t.Fatal(err)
						}
					}
					for i, n := range append([]string{"nobody"}, names...) {
						want, err := scanSharedCount(db, n, now)
						if err != nil {
							t.Fatal(err)
						}
						got, more, err := db.SharedCount(n)
						if err != nil || got != want || more {
							t.Fatalf("seed %d %q: SharedCount(%s) = %d, %v, %v; a read of every grant answers %d", seed, state, n, got, more, err, want)
						}
						listed.Add(int64(want))
						limits := []int{2, 7, 16, 17, 100}
						if i < 7 {
							limits = append(limits, 1)
						}
						for _, limit := range limits {
							after, seen := "", 0
							for {
								q := SharedQuery{Grantee: n, After: after, Limit: limit}
								want, wantNext, err := scanSharedWithMe(db, q, now)
								if err != nil {
									t.Fatal(err)
								}
								got, next, err := db.SharedWithMe(q)
								if err != nil || next != wantNext || !reflect.DeepEqual(sharedLines(got), sharedLines(want)) {
									t.Fatalf("seed %d %q: SharedWithMe(%s, after %q, limit %d) = %v, %q, %v; a read of every grant answers %v, %q",
										seed, state, n, after, limit, sharedLines(got), next, err, sharedLines(want), wantNext)
								}
								for _, row := range got {
									if row.Share.Owner == "" {
										t.Fatalf("seed %d: the row of %s carries no share", seed, row.Share.ID)
									}
								}
								pages.Add(1)
								seen += len(got)
								if after = next; after == "" {
									break
								}
							}
							if seen != want {
								t.Fatalf("seed %d %q: the pages of %s at limit %d hold %d shares, the count says %d", seed, state, n, limit, seen, want)
							}
						}
					}
				}
			})
		}
	})
	if t.Failed() {
		return
	}
	t.Logf("%d shares listed over %d pages", listed.Load(), pages.Load())
	if listed.Load() < 5000 || pages.Load() < 10000 {
		t.Fatalf("the worlds list %d shares over %d pages: too few to compare", listed.Load(), pages.Load())
	}
}

// SharedCount counts no further than SharedCountCap, each share once however
// many grants reach the account on it.
func TestSharedCountStopsAtItsCap(t *testing.T) {
	db := openTest(t)
	for _, n := range []string{"alice", "bob"} {
		if _, _, err := db.CreateUser(n, "pw", RoleUser, Settings{}); err != nil {
			t.Fatal(err)
		}
	}
	grant := func(from, to int) {
		t.Helper()
		err := db.write(func(tx *sql.Tx) error {
			for i := from; i < to; i++ {
				if _, err := tx.Exec(`INSERT INTO shares(id, owner, name, name_lower, created_at, modified_at)
					VALUES(?, 'alice', 's', 's', 1, 1)`, scanID(i)); err != nil {
					return err
				}
				if _, err := tx.Exec(`INSERT INTO share_user_grants(share_id, username, can_add, can_edit, can_share, granted_by, granted_at)
					VALUES(?, 'bob', 0, 0, 0, 'alice', ?)`, scanID(i), i); err != nil {
					return err
				}
				if _, err := tx.Exec(`INSERT INTO share_group_grants(share_id, group_id, can_add, can_edit, can_share, granted_by, granted_at)
					VALUES(?, ?, 0, 0, 0, 'alice', ?)`, scanID(i), EveryoneID, i); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	grant(0, SharedCountCap)
	if n, more, err := db.SharedCount("bob"); err != nil || n != SharedCountCap || more {
		t.Fatalf("SharedCount at the cap = %d, %v, %v", n, more, err)
	}
	grant(SharedCountCap, SharedCountCap+5)
	if n, more, err := db.SharedCount("bob"); err != nil || n != SharedCountCap || !more {
		t.Fatalf("SharedCount past the cap = %d, %v, %v", n, more, err)
	}
	if n, more, err := db.SharedCount("alice"); err != nil || n != 0 || more {
		t.Fatalf("the owner's SharedCount = %d, %v, %v", n, more, err)
	}
}

// A page of Shared with me reads ranges of the two grant indexes in their
// own order and looks each share's grants up by the share: no statement of
// it scans a grant table, reads a group's members or sorts a stream.
func TestSharedWithMeReadsTheGrantIndexesInOrder(t *testing.T) {
	db := openTest(t)
	plans := map[string]string{
		"own":   planOf(t, db, sharedOwnRun, "bob", 5, "x", 8),
		"group": planOf(t, db, sharedGroupRun, "g", 5, "x", 8, "bob"),
		"heads": planOf(t, db, sharedHeads, "bob", 5, "x"),
		"best":  planOf(t, db, sharedBest, "bob", "[]", 5),
	}
	for name, want := range map[string]string{
		"own":   "SEARCH ug USING COVERING INDEX share_user_grants_user (username=? AND (granted_at,share_id)<(?,?))",
		"group": "SEARCH gg USING INDEX share_group_grants_group (group_id=? AND (granted_at,share_id)<(?,?))",
		"heads": "SEARCH x USING INDEX share_group_grants_group (group_id=? AND (granted_at,share_id)<(?,?))",
		"best":  "SEARCH gg USING PRIMARY KEY (share_id=?)\nSEARCH gr USING PRIMARY KEY (id=?)\nSEARCH m USING PRIMARY KEY (group_id=? AND username=?)",
	} {
		if !strings.Contains(plans[name], want) {
			t.Errorf("%s does not %s:\n%s", name, want, plans[name])
		}
	}
	for name, plan := range plans {
		for _, line := range strings.Split(plan, "\n") {
			for _, table := range []string{"ug", "gg", "x", "m", "gr", "sh", "o"} {
				if strings.HasPrefix(line, "SCAN "+table) {
					t.Errorf("%s scans a table: %s", name, line)
				}
			}
			if name != "best" && strings.Contains(line, "TEMP B-TREE") {
				t.Errorf("%s sorts its rows, so a read costs the grants behind it: %s", name, line)
			}
		}
	}
}
