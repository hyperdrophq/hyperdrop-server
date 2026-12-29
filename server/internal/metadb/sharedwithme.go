package metadb

import (
	"container/heap"
	"database/sql"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"hyperdrop/server/internal/shareid"
)

// DefaultSharedLimit is the page SharedWithMe answers when asked for none.
const DefaultSharedLimit = 100

// SharedRow is one share in a person's Shared with me: the share, what the
// person may do on it, and when and by whom the newest grant reaching them
// was made.
type SharedRow struct {
	Share     Share
	Access    Access
	GrantedAt time.Time
	GrantedBy string
}

// SharedQuery asks for one page of Grantee's Shared with me. After is the
// previous page's next cursor; Limit <= 0 is DefaultSharedLimit, capped at
// MaxListLimit; MaxFiles is each share's files window, <= 0 being
// DefaultMaxFilesPerShare, and a page holds at most DefaultMaxFilesPerPage
// files in all, as a List page does.
type SharedQuery struct {
	Grantee, After  string
	Limit, MaxFiles int
}

// sharedCond is the SQL condition true while Shared with me lists the share
// share to the account user, beyond user viewing it (grantViews): user does
// not own it, it is no Receive Inbox, it has not expired, and its owner is
// active and not expired. user and share are SQL expressions; its two
// placeholders are the time now.
func sharedCond(user, share string) string {
	return `EXISTS (SELECT 1 FROM shares sh JOIN users o ON o.username = sh.owner
		WHERE sh.id = ` + share + ` AND sh.owner <> ` + user + ` AND sh.inbox = 0
		AND (sh.expires_at IS NULL OR sh.expires_at > ?)
		AND o.disabled = 0 AND (o.account_expires_at IS NULL OR o.account_expires_at > ?))`
}

// sharedKey is where a grant, and a share, stands in Shared with me: the
// grant's time and the share's id. A cursor is the key of a page's last row.
type sharedKey struct {
	at int64
	id string
}

// listsBefore reports whether k stands before o: a newer time, then a
// greater id.
func (k sharedKey) listsBefore(o sharedKey) bool {
	return k.at > o.at || (k.at == o.at && k.id > o.id)
}

// sharedStream is one ordered run of grants that reach an account: its own
// grants (group ""), or the grants of one enabled group it belongs to that
// another account made. buf holds the keys read and not yet taken, in order;
// chunk is how many the next read asks for; dry says the last read answered
// fewer than it asked, so the run holds nothing after buf.
type sharedStream struct {
	group string
	buf   []sharedKey
	chunk int
	dry   bool
}

// The keys a stream reads at a time: sharedChunk first, four times as many
// at each further read, up to sharedChunkMax.
const (
	sharedChunk    = 8
	sharedChunkMax = 512
)

// sharedHeads selects, for each enabled group the account ?1 belongs to that
// holds one, the first grant after the key (?2, ?3) that another account
// made, as (group_id, granted_at, share_id): one search of
// share_group_grants_group per group.
const sharedHeads = `SELECT m.group_id, gg.granted_at, gg.share_id
	FROM group_members m CROSS JOIN groups gr ON gr.id = m.group_id AND gr.enabled = 1
	CROSS JOIN share_group_grants gg ON gg.group_id = m.group_id AND gg.share_id =
		(SELECT x.share_id FROM share_group_grants x
			WHERE x.group_id = m.group_id AND x.granted_by <> m.username AND (x.granted_at, x.share_id) < (?2, ?3)
			ORDER BY x.granted_at DESC, x.share_id DESC LIMIT 1)
	WHERE m.username = ?1`

// sharedOwnRun and sharedGroupRun select the next ?4 keys after (?2, ?3) of
// the account ?1's own grants, and of the grants of the group ?1 that the
// account ?5 did not make, in order: a range of share_user_grants_user and
// of share_group_grants_group, which end in the share's id.
const (
	sharedOwnRun = `SELECT ug.granted_at, ug.share_id FROM share_user_grants ug
		WHERE ug.username = ?1 AND (ug.granted_at, ug.share_id) < (?2, ?3)
		ORDER BY ug.granted_at DESC, ug.share_id DESC LIMIT ?4`
	sharedGroupRun = `SELECT gg.granted_at, gg.share_id FROM share_group_grants gg
		WHERE gg.group_id = ?1 AND gg.granted_by <> ?5 AND (gg.granted_at, gg.share_id) < (?2, ?3)
		ORDER BY gg.granted_at DESC, gg.share_id DESC LIMIT ?4`
)

// sharedMerge reads the grants reaching an account (grantsReaching, every
// share) newest first, then by share id, as the merge of its streams: a
// read costs the keys it takes and one search per group, never the grants
// behind them. streams is a heap by each stream's first key.
type sharedMerge struct {
	tx         *sql.Tx
	grantee    string
	own, group *sql.Stmt
	streams    []*sharedStream
	last       sharedKey
	any        bool
}

func (m *sharedMerge) Len() int { return len(m.streams) }
func (m *sharedMerge) Less(i, j int) bool {
	return m.streams[i].buf[0].listsBefore(m.streams[j].buf[0])
}
func (m *sharedMerge) Swap(i, j int) { m.streams[i], m.streams[j] = m.streams[j], m.streams[i] }
func (m *sharedMerge) Push(x any)    { m.streams = append(m.streams, x.(*sharedStream)) }
func (m *sharedMerge) Pop() any {
	s := m.streams[len(m.streams)-1]
	m.streams = m.streams[:len(m.streams)-1]
	return s
}

// newSharedMerge opens the merge of the grants reaching grantee after the
// key after, inside tx. The caller closes it.
func newSharedMerge(tx *sql.Tx, grantee string, after sharedKey) (m *sharedMerge, err error) {
	m = &sharedMerge{tx: tx, grantee: grantee}
	defer func() {
		if err != nil {
			m.close()
		}
	}()
	if m.own, err = tx.Prepare(sharedOwnRun); err != nil {
		return nil, err
	}
	if m.group, err = tx.Prepare(sharedGroupRun); err != nil {
		return nil, err
	}
	own := &sharedStream{chunk: sharedChunk}
	if err := m.fill(own, after); err != nil {
		return nil, err
	}
	if len(own.buf) > 0 {
		m.streams = append(m.streams, own)
	}
	rows, err := tx.Query(sharedHeads, grantee, after.at, after.id)
	if err != nil {
		return nil, err
	}
	err = eachRow(rows, func() error {
		s := &sharedStream{chunk: sharedChunk, buf: make([]sharedKey, 1)}
		m.streams = append(m.streams, s)
		return rows.Scan(&s.group, &s.buf[0].at, &s.buf[0].id)
	})
	if err != nil {
		return nil, err
	}
	heap.Init(m)
	return m, nil
}

// close releases the merge's statements.
func (m *sharedMerge) close() {
	for _, st := range []*sql.Stmt{m.own, m.group} {
		if st != nil {
			st.Close()
		}
	}
}

// fill reads the stream's next chunk, the keys after the key after.
func (m *sharedMerge) fill(s *sharedStream, after sharedKey) error {
	var rows *sql.Rows
	var err error
	if s.group == "" {
		rows, err = m.own.Query(m.grantee, after.at, after.id, s.chunk)
	} else {
		rows, err = m.group.Query(s.group, after.at, after.id, s.chunk, m.grantee)
	}
	if err != nil {
		return err
	}
	s.buf = s.buf[:0]
	err = eachRow(rows, func() error {
		var k sharedKey
		s.buf = append(s.buf, k)
		return rows.Scan(&s.buf[len(s.buf)-1].at, &s.buf[len(s.buf)-1].id)
	})
	s.dry = len(s.buf) < s.chunk
	s.chunk = min(s.chunk*4, sharedChunkMax)
	return err
}

// take answers up to n keys, the next in order, each once however many
// grants carry it; fewer than n means the merge is at its end.
func (m *sharedMerge) take(n int) ([]sharedKey, error) {
	var keys []sharedKey
	for len(keys) < n && len(m.streams) > 0 {
		s := m.streams[0]
		k := s.buf[0]
		s.buf = s.buf[1:]
		if len(s.buf) == 0 && !s.dry {
			if err := m.fill(s, k); err != nil {
				return nil, err
			}
		}
		if len(s.buf) == 0 {
			heap.Pop(m)
		} else {
			heap.Fix(m, 0)
		}
		if m.any && k == m.last {
			continue
		}
		m.last, m.any = k, true
		keys = append(keys, k)
	}
	return keys, nil
}

// sharedBest selects, for each share of the JSON array ?2 that Shared with
// me lists to the account ?1 at the time ?3 (sharedCond), what the grants
// reaching the account on it (grantsReaching) give: the newest grant's time
// and granter, the union of their switches, and whether the share is
// linked. A share no grant reaches answers a NULL time.
var sharedBest = func() string {
	r := `(` + grantsReaching("?1", "c.value") + `) r`
	return `SELECT c.value, (SELECT max(r.granted_at) FROM ` + r + `),
		(SELECT r.granted_by FROM ` + r + ` ORDER BY r.granted_at DESC, r.granted_by LIMIT 1),
		(SELECT max(r.a) FROM ` + r + `), (SELECT max(r.e) FROM ` + r + `), (SELECT max(r.s) FROM ` + r + `),
		EXISTS (SELECT 1 FROM share_sources src WHERE src.share_id = c.value)
	FROM json_each(?2) c WHERE ` + strings.NewReplacer("?", "?3", "@u", "?1").Replace(sharedCond("@u", "c.value"))
}()

// SharedWithMe takes from the merge the keys its page still lacks, and never
// fewer than sharedBatch, doubled each time it takes again, up to
// sharedBatchMax: a run of grants that list nothing (older grants of shares
// already listed, expired shares) is passed over in ever larger steps.
const (
	sharedBatch    = 16
	sharedBatchMax = 2048
)

// SharedWithMe answers one page of the shares Grantee views without owning
// them (grantsReaching) that Shared with me lists (sharedCond), newest
// grant first, then by id, and the cursor of the next page, "" after the
// last. Each row carries the union of the grants' switches (none on a
// linked share) and the newest grant's time and granter. While sharing
// with people is paused it answers nothing. An After that is no cursor is
// ErrBadRequest. A share leaves the list the moment it or its owner
// expires; its grantees' feeds learn of that from the share's next row or a
// reset, since an expiry that simply passes writes nothing.
//
// A page is read from the grant indexes in order (sharedMerge) and stops at
// its limit: a share stands at its newest grant, so of the grants taken, the
// one whose time is the newest reaching the account on its share (sharedBest)
// is that share's row, and every older one is passed over.
func (db *DB) SharedWithMe(q SharedQuery) (rows []SharedRow, next string, err error) {
	if q.Limit <= 0 {
		q.Limit = DefaultSharedLimit
	}
	q.Limit = min(q.Limit, MaxListLimit)
	if q.MaxFiles <= 0 {
		q.MaxFiles = DefaultMaxFilesPerShare
	}
	now := toNS(time.Now())
	after := sharedKey{at: math.MaxInt64}
	if q.After != "" {
		if after.at, after.id, err = parseSharedCursor(q.After); err != nil {
			return nil, "", err
		}
	}
	err = db.read(func(tx *sql.Tx) error {
		paused, err := sharingPausedTx(tx)
		if err != nil || paused {
			return err
		}
		m, err := newSharedMerge(tx, q.Grantee, after)
		if err != nil {
			return err
		}
		defer m.close()
		for batch := sharedBatch; len(rows) < q.Limit; batch = min(batch*2, sharedBatchMax) {
			keys, err := m.take(max(q.Limit-len(rows), batch))
			if err != nil {
				return err
			}
			if len(keys) == 0 {
				break
			}
			if rows, err = appendShared(tx, rows, q.Grantee, keys, now); err != nil {
				return err
			}
		}
		if len(rows) == 0 {
			return nil
		}
		rows = rows[:min(len(rows), q.Limit)]
		ids := make([]string, len(rows))
		for i := range rows {
			ids[i] = rows[i].Share.ID
		}
		shares, err := fetchPage(tx, ids, q.MaxFiles, DefaultMaxFilesPerPage)
		if err != nil {
			return err
		}
		byID := make(map[string]Share, len(shares))
		for _, d := range shares {
			byID[d.ID] = d
		}
		for i := range rows {
			rows[i].Share = byID[rows[i].Share.ID]
		}
		return nil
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

// appendShared appends to rows, in the order of keys, a row for each key
// that is its share's place in grantee's Shared with me at now: the share
// is listed and the key's time is its newest grant's (sharedBest). The row's
// share carries its id alone.
func appendShared(tx *sql.Tx, rows []SharedRow, grantee string, keys []sharedKey, now int64) ([]SharedRow, error) {
	ids := make([]string, len(keys))
	for i, k := range keys {
		ids[i] = k.id
	}
	res, err := tx.Query(sharedBest, grantee, idSet(ids), now)
	if err != nil {
		return nil, err
	}
	type best struct {
		at     sql.NullInt64
		by     sql.NullString
		r      Rights
		linked bool
	}
	found := make(map[string]best, len(keys))
	err = eachRow(res, func() error {
		var id string
		var b best
		var a, e, s sql.NullBool
		if err := res.Scan(&id, &b.at, &b.by, &a, &e, &s, &b.linked); err != nil {
			return err
		}
		b.r = Rights{Add: a.Bool, Edit: e.Bool, Share: s.Bool}
		found[id] = b
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		b, ok := found[k.id]
		if !ok || !b.at.Valid || b.at.Int64 != k.at {
			continue
		}
		row := SharedRow{GrantedAt: fromNS(k.at), GrantedBy: b.by.String, Access: accessFrom(false, true, b.linked, 1, b.r)}
		row.Share.ID = k.id
		rows = append(rows, row)
	}
	return rows, nil
}

// parseSharedCursor reads a Shared with me cursor, "<granted_at>.<id>".
func parseSharedCursor(c string) (at int64, id string, err error) {
	ns, id, ok := strings.Cut(c, ".")
	if !ok || !shareid.ValidID(id) {
		return 0, "", fmt.Errorf("%w: cursor", ErrBadRequest)
	}
	at, err = strconv.ParseInt(ns, 10, 64)
	if err != nil {
		return 0, "", fmt.Errorf("%w: cursor", ErrBadRequest)
	}
	return at, id, nil
}

// SharedCountCap is the most shares SharedCount counts.
const SharedCountCap = 1000

// SharedCount answers how many shares Grantee's Shared with me lists, 0
// while sharing with people is paused, counting no further than
// SharedCountCap: more reports that the list holds more than that many, and
// n is then SharedCountCap. The count reads the grants reaching the account
// (grantsReaching) until it has met that many listed shares, each share once.
func (db *DB) SharedCount(grantee string) (n int, more bool, err error) {
	now := toNS(time.Now())
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM (SELECT DISTINCT r.share_id FROM (`+grantsReaching("?", "")+`) r
			WHERE `+sharingLive+` AND `+sharedCond("?", "r.share_id")+` LIMIT ?)`,
			grantee, grantee, grantee, now, now, SharedCountCap+1).Scan(&n)
	})
	if n > SharedCountCap {
		n, more = SharedCountCap, true
	}
	return n, more, err
}
