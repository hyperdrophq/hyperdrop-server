package metadb

import (
	"database/sql"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// scanGrantSince is GrantSince reading the journal's whole tail in seq
// order and keeping the grantee's rows and the content rows: the statement
// the test holds the two indexed searches (grantFeed) to.
func scanGrantSince(db *DB, cursor, grantee string, limit int) (b GrantBatch, err error) {
	if limit <= 0 {
		limit = 500
	}
	now := toNS(time.Now())
	err = db.read(func(tx *sql.Tx) error {
		head, err := headSeq(tx, "grant_changes", grantPrunedKey)
		if err != nil {
			return err
		}
		if grantee == "" {
			b = GrantBatch{Next: strconv.FormatInt(head, 10)}
			return nil
		}
		pruned, err := prunedThrough(tx, grantPrunedKey)
		if err != nil {
			return err
		}
		since, ok := cursorWithin(cursor, pruned, head)
		if !ok {
			b = GrantBatch{Reset: true, Next: strconv.FormatInt(head, 10)}
			return nil
		}
		rows, err := tx.Query(`WITH p(u) AS (SELECT ?),
			w AS (SELECT c.seq, c.share_id, c.kind, c.grantee, `+grantViews("p.u", "c.share_id")+` AS views
				FROM p JOIN grant_changes c ON c.grantee IN (p.u, '*') WHERE c.seq > ?)
			SELECT w.seq, w.share_id, w.kind, w.views AND `+sharedCond("p.u", "w.share_id")+`,
				m.at, coalesce(m.actor, '')
			FROM w CROSS JOIN p LEFT JOIN grant_changes m ON m.seq = (SELECT max(n.seq) FROM grant_changes n
				WHERE n.grantee = p.u AND n.share_id = w.share_id AND n.kind = 'grant' AND n.notify = 1
				AND n.seq > ? AND n.seq <= w.seq) WHERE (w.grantee = p.u OR w.views)
			AND NOT EXISTS (SELECT 1 FROM grant_changes n WHERE n.share_id = w.share_id AND n.seq > w.seq
				AND (n.grantee = p.u OR (n.grantee = '*' AND w.views)))
			ORDER BY w.seq LIMIT ?`, grantee, since, now, now, since, limit+1)
		if err != nil {
			return err
		}
		err = eachRow(rows, func() error {
			var c GrantChange
			var kind string
			var listed bool
			var notifyAt sql.NullInt64
			var actor string
			if err := rows.Scan(&c.Seq, &c.ShareID, &kind, &listed, &notifyAt, &actor); err != nil {
				return err
			}
			c.Reset = kind == grantChangeReset
			c.Removed = !c.Reset && (kind == grantChangeRemove || !listed)
			c.Notify = notifyAt.Valid && !c.Reset && !c.Removed
			if c.Notify {
				c.At, c.Actor = fromNS(notifyAt.Int64), actor
			}
			b.Changes = append(b.Changes, c)
			return nil
		})
		if err != nil {
			return err
		}
		if len(b.Changes) > limit {
			b.Changes = b.Changes[:limit]
			b.More = true
			b.Next = strconv.FormatInt(b.Changes[limit-1].Seq, 10)
			return nil
		}
		b.Next = strconv.FormatInt(head, 10)
		return nil
	})
	return
}

func TestTheFeedByTwoSearchesIsTheFeedByAScanOfTheJournal(t *testing.T) {
	t.Parallel()
	var compared, entries atomic.Int64
	t.Run("seeds", func(t *testing.T) {
		for seed := uint64(11); seed <= 14; seed++ {
			t.Run(fmt.Sprintf("seed %d", seed), func(t *testing.T) {
				t.Parallel()
				w := newGrantWorld(t, seed)
				for round := range 5 {
					for range 60 {
						w.step(t)
					}
					if round == 3 {
						// A prune moves the watermark, so cursors below it reset.
						if _, err := w.db.PruneChanges(w.now.Add(-150 * time.Second)); err != nil {
							t.Fatal(err)
						}
					}
					head := journalHead(t, w.db)
					cursors := []string{"0", "", "x", strconv.Itoa(head), strconv.Itoa(head + 1)}
					for range 10 {
						cursors = append(cursors, strconv.Itoa(w.r.IntN(head+1)))
					}
					for _, grantee := range append([]string{"", "*", "nobody"}, w.users...) {
						for _, cursor := range cursors {
							for _, limit := range []int{1, 3, 0} {
								want, err := scanGrantSince(w.db, cursor, grantee, limit)
								if err != nil {
									t.Fatal(err)
								}
								got, err := w.db.GrantSince(cursor, grantee, limit)
								if err != nil || !reflect.DeepEqual(got, want) {
									t.Fatalf("seed %d: GrantSince(%q, %q, %d) = %+v, %v; a scan answers %+v", seed, cursor, grantee, limit, got, err, want)
								}
								compared.Add(1)
								entries.Add(int64(len(got.Changes)))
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
	t.Logf("%d feeds compared holding %d entries", compared.Load(), entries.Load())
	if compared.Load() < 10000 || entries.Load() < 10000 {
		t.Fatalf("%d feeds compared holding %d entries", compared.Load(), entries.Load())
	}
}

func TestTheFeedSearchesTheJournalByGrantee(t *testing.T) {
	db := openTest(t)
	rows, err := db.r.Query(`EXPLAIN QUERY PLAN `+grantFeed, "bob", 0, 0, 501)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	all := strings.Join(plan, "\n")
	if n := strings.Count(all, "SEARCH c USING INDEX grant_changes_grantee (grantee=? AND seq>?)"); n != 2 {
		t.Errorf("the feed searches grant_changes_grantee from the cursor %d times, want 2", n)
	}
	for _, line := range plan {
		if strings.HasPrefix(line, "SCAN c") || strings.HasPrefix(line, "SCAN n") || strings.HasPrefix(line, "SCAN m") {
			t.Errorf("the feed scans the journal: %s", line)
		}
		if strings.Contains(line, "TEMP B-TREE FOR ORDER BY") {
			t.Errorf("the feed sorts its rows, so a page reads the whole window: %s", line)
		}
	}
	if t.Failed() {
		t.Logf("plan:\n%s", all)
	}
}
