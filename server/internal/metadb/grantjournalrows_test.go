package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// The journal written row by row: each function below records a change for
// everyone a grant reaches by reading the accounts into memory and writing
// one row per account (recordGrantChange). The tests hold the statements
// that write the same rows at once (recordGrantChanges) to them.

func rowsReachedBy(tx *sql.Tx, s grantShare, kind, name, grantedBy string, signInAt *time.Time) ([]string, error) {
	q := `SELECT u.username FROM users u WHERE u.username = ? AND u.username <> ?`
	args := []any{name, s.owner}
	if kind == GrantGroup {
		q = `SELECT u.username FROM group_members m JOIN groups g ON g.id = m.group_id AND g.enabled = 1
			JOIN users u ON u.username = m.username
			WHERE m.group_id = ? AND u.username <> ? AND u.username <> ?`
		args = append(args, grantedBy)
	}
	if signInAt != nil {
		q += ` AND ` + activeCond
		args = append(args, toNS(*signInAt))
	}
	return queryStrings(tx, q+` ORDER BY u.username`, args...)
}

func rowsGranteesOf(tx *sql.Tx, shareID string) ([]string, error) {
	return queryStrings(tx, `WITH p(id) AS (SELECT ?),
		c(u) AS (SELECT ug.username FROM p JOIN share_user_grants ug ON ug.share_id = p.id
			UNION SELECT m.username FROM p JOIN share_group_grants gg ON gg.share_id = p.id
			JOIN group_members m ON m.group_id = gg.group_id)
		SELECT c.u FROM c, p WHERE `+grantViews("c.u", "p.id")+` ORDER BY c.u`, shareID)
}

func rowsAddGrant(tx *sql.Tx, s grantShare, kind, name, label string, r Rights, o GrantOpts, now time.Time) error {
	table, col, err := grantTable(kind)
	if err != nil {
		return err
	}
	reach, err := rowsReachedBy(tx, s, kind, name, o.By, nil)
	if err != nil {
		return err
	}
	var fresh []string
	if o.Notify {
		owed, err := rowsReachedBy(tx, s, kind, name, o.By, &now)
		if err != nil {
			return err
		}
		for _, u := range owed {
			a, err := accessOfTx(tx, s.id, u)
			if err != nil {
				return err
			}
			if !a.View {
				fresh = append(fresh, u)
			}
		}
	}
	if _, err := tx.Exec(`INSERT INTO `+table+`(share_id, `+col+`, can_add, can_edit, can_share, granted_by, granted_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)`, s.id, name, r.Add, r.Edit, r.Share, o.By, toNS(now)); err != nil {
		return err
	}
	for _, u := range reach {
		if err := recordGrantChangeBy(tx, u, s.id, grantChangeGrant, slices.Contains(fresh, u), o.By, now); err != nil {
			return err
		}
	}
	for _, u := range fresh {
		if err := oweNotice(tx, s.id, u, NoticeAdded, o.By, o.Slack, now); err != nil {
			return err
		}
	}
	return recordEvent(tx, s.id, o.By, ShareEventGrant, label, now)
}

func rowsChangeGrant(tx *sql.Tx, s grantShare, kind, name, grantedBy string, old, r Rights, by string, now time.Time) error {
	if old == r {
		return nil
	}
	if err := setGrantRights(tx, s.id, kind, name, r); err != nil {
		return err
	}
	if !old.Within(r) {
		if err := bumpGrantGen(tx, s.id); err != nil {
			return err
		}
	}
	reach, err := rowsReachedBy(tx, s, kind, name, grantedBy, nil)
	if err != nil {
		return err
	}
	for _, u := range reach {
		if err := recordGrantChange(tx, u, s.id, grantChangeGrant, false, now); err != nil {
			return err
		}
	}
	label, err := grantLabel(tx, kind, name)
	if err != nil {
		return err
	}
	return recordEvent(tx, s.id, by, ShareEventChange, label+" ("+switchesOn(r)+")", now)
}

// rowsRemoveGrant is what RemoveGrant writes to the grant tables, the
// journal and the notices for a grant that exists.
func rowsRemoveGrant(tx *sql.Tx, s grantShare, kind, name string, now time.Time) error {
	_, grantedBy, _, err := readGrant(tx, s.id, kind, name)
	if err != nil {
		return err
	}
	reach, err := rowsReachedBy(tx, s, kind, name, grantedBy, nil)
	if err != nil {
		return err
	}
	table, col, _ := grantTable(kind)
	if _, err := tx.Exec(`DELETE FROM `+table+` WHERE share_id = ? AND `+col+` = ?`, s.id, name); err != nil {
		return err
	}
	if err := bumpGrantGen(tx, s.id); err != nil {
		return err
	}
	for _, u := range reach {
		a, err := accessOfTx(tx, s.id, u)
		if err != nil {
			return err
		}
		if a.View {
			if err := recordGrantChange(tx, u, s.id, grantChangeGrant, false, now); err != nil {
				return err
			}
			continue
		}
		if err := recordGrantChange(tx, u, s.id, grantChangeRemove, false, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM share_notices WHERE share_id = ? AND username = ? AND kind = ?`,
			s.id, u, NoticeAdded); err != nil {
			return err
		}
	}
	return recordChange(tx, s.owner, s.id, false, now)
}

// rowsChangeOwner is what ChangeOwner writes to the share's owner, the
// grant tables, both journals and the notices.
func rowsChangeOwner(tx *sql.Tx, s grantShare, c OwnerChange, now time.Time) error {
	before, err := rowsGranteesOf(tx, c.ShareID)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE shares SET owner = ?, grant_gen = coalesce(grant_gen, 0) + 1, pinned_at = NULL
		WHERE id = ?`, c.To, c.ShareID); err != nil {
		return err
	}
	if err := recordChange(tx, c.From, c.ShareID, true, now); err != nil {
		return err
	}
	if err := recordChange(tx, c.To, c.ShareID, false, now); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM share_user_grants WHERE share_id = ? AND username = ?`, c.ShareID, c.To); err != nil {
		return err
	}
	if c.KeepGrant && !s.inbox {
		r := grantShare{linked: s.linked}.storeRights(allRights)
		if _, err := tx.Exec(`INSERT INTO share_user_grants(share_id, username, can_add, can_edit, can_share, granted_by, granted_at)
			VALUES(?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(share_id, username) DO UPDATE SET can_add = excluded.can_add, can_edit = excluded.can_edit,
				can_share = excluded.can_share,
				granted_by = excluded.granted_by, granted_at = excluded.granted_at`,
			c.ShareID, c.From, r.Add, r.Edit, r.Share, c.To, toNS(now)); err != nil {
			return err
		}
	}
	after, err := rowsGranteesOf(tx, c.ShareID)
	if err != nil {
		return err
	}
	for _, u := range after {
		if err := recordGrantChange(tx, u, c.ShareID, grantChangeGrant, false, now); err != nil {
			return err
		}
	}
	for _, u := range before {
		if slices.Contains(after, u) {
			continue
		}
		if err := recordGrantChange(tx, u, c.ShareID, grantChangeRemove, false, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM share_notices WHERE share_id = ? AND username = ? AND kind = ?`,
			c.ShareID, u, NoticeAdded); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM share_notices WHERE share_id = ? AND username = ? AND kind = ?`,
		c.ShareID, c.From, NoticeOwner); err != nil {
		return err
	}
	if c.Notify {
		return oweNotice(tx, c.ShareID, c.To, NoticeOwner, c.By, false, now)
	}
	return nil
}

func rowsResetGrantees(tx *sql.Tx, now time.Time) error {
	names, err := queryStrings(tx, `SELECT username FROM group_members UNION SELECT username FROM share_user_grants ORDER BY 1`)
	if err != nil {
		return err
	}
	return rowsResets(tx, names, now)
}

func rowsResets(tx *sql.Tx, names []string, now time.Time) error {
	for _, u := range names {
		if err := recordGrantChange(tx, u, "", grantChangeReset, false, now); err != nil {
			return err
		}
	}
	return nil
}

func rowsAnnounceGroupShares(tx *sql.Tx, groupID string, usernames []string, now time.Time) error {
	rows, err := tx.Query(`SELECT gg.share_id, s.owner, gg.granted_by FROM share_group_grants gg
		JOIN groups g ON g.id = gg.group_id AND g.enabled = 1
		JOIN shares s ON s.id = gg.share_id
		WHERE gg.group_id = ? ORDER BY gg.share_id`, groupID)
	if err != nil {
		return err
	}
	type granted struct{ id, owner, by string }
	var shares []granted
	if err := eachRow(rows, func() error {
		var x granted
		if err := rows.Scan(&x.id, &x.owner, &x.by); err != nil {
			return err
		}
		shares = append(shares, x)
		return nil
	}); err != nil {
		return err
	}
	for _, u := range usernames {
		for _, x := range shares {
			if x.owner == u || x.by == u {
				continue
			}
			if err := recordGrantChange(tx, u, x.id, grantChangeGrant, false, now); err != nil {
				return err
			}
		}
	}
	return nil
}

func rowsResetMembers(tx *sql.Tx, g Group, usernames []string, now time.Time) error {
	if !g.Enabled || len(usernames) == 0 {
		return nil
	}
	var holds bool
	if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM share_group_grants WHERE group_id = ?)`, g.ID).Scan(&holds); err != nil {
		return err
	}
	if !holds {
		return nil
	}
	return rowsResets(tx, usernames, now)
}

func rowsShareGone(tx *sql.Tx, shareID string, now time.Time) error {
	names, err := rowsGranteesOf(tx, shareID)
	if err != nil {
		return err
	}
	for _, u := range names {
		if err := recordGrantChange(tx, u, shareID, grantChangeRemove, false, now); err != nil {
			return err
		}
	}
	return nil
}

func rowsOwnersShares(tx *sql.Tx, owner string, now time.Time) error {
	ids, err := queryStrings(tx, `SELECT id FROM shares WHERE owner = ? ORDER BY id`, owner)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := recordContentChange(tx, id, now); err != nil {
			return err
		}
	}
	return nil
}

// grantWorld is a small random server: accounts (some that cannot sign in),
// groups with random members, shares, and a clock that moves a second per
// step.
type grantWorld struct {
	db                    *DB
	r                     *rand.Rand
	users, groups, shares []string
	now                   time.Time
	compared              map[string]int
}

func newGrantWorld(t *testing.T, seed uint64) *grantWorld {
	t.Helper()
	w := &grantWorld{db: openTest(t), r: rand.New(rand.NewPCG(seed, 7)), now: time.Now().Add(-time.Hour), compared: map[string]int{}}
	for i := range 14 {
		w.users = append(w.users, fmt.Sprintf("u%02d", i))
	}
	for i := range 5 {
		w.groups = append(w.groups, fmt.Sprintf("g%d", i))
	}
	err := w.db.write(func(tx *sql.Tx) error {
		for i, n := range w.users {
			var expires, off any
			if i%7 == 5 {
				expires = toNS(w.now.Add(-24 * time.Hour))
			}
			if i%11 == 4 {
				off = toNS(w.now)
			}
			if _, err := tx.Exec(`INSERT INTO users(username, password_hash, role, created_at, disabled, account_expires_at, sign_in_off_at)
				VALUES(?, 'x', 'user', 1, ?, ?, ?)`, n, i%7 == 3, expires, off); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO group_members(group_id, username, added_at, added_by) VALUES(?, ?, 1, '')`, EveryoneID, n); err != nil {
				return err
			}
		}
		for _, g := range w.groups {
			if _, err := tx.Exec(`INSERT INTO groups(id, name, name_fold, enabled, created_by, created_at) VALUES(?, ?, ?, 1, '', 1)`,
				g, g, g); err != nil {
				return err
			}
			for _, n := range w.users {
				if w.r.IntN(3) == 0 {
					if _, err := tx.Exec(`INSERT INTO group_members(group_id, username, added_at, added_by) VALUES(?, ?, 1, '')`, g, n); err != nil {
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
	w.groups = append(w.groups, EveryoneID)
	for i := range 8 {
		w.shares = append(w.shares, mustShare(t, w.db, CreateOptions{Name: fmt.Sprintf("share %d", i), Owner: w.pick(w.users)}).ID)
	}
	return w
}

func (w *grantWorld) pick(from []string) string { return from[w.r.IntN(len(from))] }

func (w *grantWorld) some(from []string) []string {
	var out []string
	for _, x := range from {
		if w.r.IntN(3) == 0 {
			out = append(out, x)
		}
	}
	w.r.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

func (w *grantWorld) rights() Rights {
	return Rights{Add: w.r.IntN(2) == 0, Edit: w.r.IntN(3) == 0, Share: w.r.IntN(2) == 0}.Leveled()
}

func (w *grantWorld) share(t *testing.T, id string) (s grantShare) {
	t.Helper()
	s.id = id
	if err := w.db.w.QueryRow(`SELECT owner, inbox, EXISTS (SELECT 1 FROM share_sources WHERE share_id = shares.id)
		FROM shares WHERE id = ?`, id).Scan(&s.owner, &s.inbox, &s.linked); err != nil {
		t.Fatal(err)
	}
	return s
}

// grantsDump is the grantee journal, the owed notices and the journal's
// sequence as text, read inside tx.
func grantsDump(tx *sql.Tx) (string, error) {
	var b strings.Builder
	rows, err := tx.Query(`SELECT seq, grantee, share_id, kind, at, notify, coalesce(actor, '<null>') FROM grant_changes ORDER BY seq`)
	if err != nil {
		return "", err
	}
	if err := eachRow(rows, func() error {
		var seq, at int64
		var grantee, share, kind, actor string
		var notify bool
		if err := rows.Scan(&seq, &grantee, &share, &kind, &at, &notify, &actor); err != nil {
			return err
		}
		fmt.Fprintf(&b, "%d %q %q %s %d %v %q\n", seq, grantee, share, kind, at, notify, actor)
		return nil
	}); err != nil {
		return "", err
	}
	rows, err = tx.Query(`SELECT share_id, username, kind, actor, slack, at FROM share_notices ORDER BY share_id, username, kind`)
	if err != nil {
		return "", err
	}
	if err := eachRow(rows, func() error {
		var share, user, kind, actor string
		var slack bool
		var at int64
		if err := rows.Scan(&share, &user, &kind, &actor, &slack, &at); err != nil {
			return err
		}
		fmt.Fprintf(&b, "notice %q %q %s %q %v %d\n", share, user, kind, actor, slack, at)
		return nil
	}); err != nil {
		return "", err
	}
	var seq sql.NullInt64
	if err := tx.QueryRow(`SELECT seq FROM sqlite_sequence WHERE name = 'grant_changes'`).Scan(&seq); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	fmt.Fprintf(&b, "sequence %d\n", seq.Int64)
	return b.String(), nil
}

var errUndo = errors.New("undo")

// same runs rowByRow in a transaction it rolls back and atOnce in one it
// keeps, and fails unless both leave the same journal, notices and
// sequence. An atOnce that answers an error is no change and compares
// nothing.
func (w *grantWorld) same(t *testing.T, what string, rowByRow func(tx *sql.Tx) error, atOnce func() error) {
	t.Helper()
	var want string
	var rowErr error
	err := w.db.write(func(tx *sql.Tx) error {
		if rowErr = rowByRow(tx); rowErr != nil {
			return errUndo
		}
		var err error
		if want, err = grantsDump(tx); err != nil {
			return err
		}
		return errUndo
	})
	if !errors.Is(err, errUndo) {
		t.Fatalf("%s: %v", what, err)
	}
	if err := atOnce(); err != nil {
		return
	}
	if rowErr != nil {
		t.Fatalf("%s: row by row: %v", what, rowErr)
	}
	var got string
	if err := w.db.read(func(tx *sql.Tx) (err error) { got, err = grantsDump(tx); return err }); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("%s: written at once:\n%s\nwritten row by row:\n%s", what, tail(got, want), tail(want, got))
	}
	w.compared[strings.Fields(what)[0]]++
}

// tail is a's lines from the first that differs from b's.
func tail(a, b string) string {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	i := 0
	for i < len(al) && i < len(bl) && al[i] == bl[i] {
		i++
	}
	return strings.Join(al[max(i-1, 0):], "\n")
}

// inTx is fn in a write transaction that is kept.
func (w *grantWorld) inTx(fn func(tx *sql.Tx) error) func() error {
	return func() error { return w.db.write(fn) }
}

// existingGrant answers a random grant, ok false when there is none.
func (w *grantWorld) existingGrant(t *testing.T) (share, kind, name, grantedBy string, r Rights, ok bool) {
	t.Helper()
	type g struct {
		share, kind, name, by string
		r                     Rights
	}
	var all []g
	rows, err := w.db.w.Query(`SELECT share_id, 'user', username, granted_by, can_add, can_edit, can_share FROM share_user_grants
		UNION ALL SELECT share_id, 'group', group_id, granted_by, can_add, can_edit, can_share FROM share_group_grants ORDER BY 1, 2, 3`)
	if err != nil {
		t.Fatal(err)
	}
	if err := eachRow(rows, func() error {
		var x g
		if err := rows.Scan(&x.share, &x.kind, &x.name, &x.by, &x.r.Add, &x.r.Edit, &x.r.Share); err != nil {
			return err
		}
		all = append(all, x)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(all) == 0 {
		return "", "", "", "", Rights{}, false
	}
	x := all[w.r.IntN(len(all))]
	return x.share, x.kind, x.name, x.by, x.r, true
}

// step runs one random change, compared where the journal is written for
// everyone a grant reaches. again runs the step before once more, so the
// journal's newest row is often the one the step writes first.
func (w *grantWorld) step(t *testing.T) {
	t.Helper()
	w.now = w.now.Add(time.Second)
	now := w.now
	shareID := w.pick(w.shares)
	s := w.share(t, shareID)
	switch op := w.r.IntN(16); op {
	case 0, 1, 2, 3:
		kind, name := GrantUser, w.pick(w.users)
		if w.r.IntN(2) == 0 {
			kind, name = GrantGroup, w.pick(w.groups)
		}
		if countRows(t, w.db, `SELECT (SELECT count(*) FROM share_user_grants WHERE share_id = ?1 AND username = ?2 AND ?3 = 'user')
			+ (SELECT count(*) FROM share_group_grants WHERE share_id = ?1 AND group_id = ?2 AND ?3 = 'group')`, shareID, name, kind) > 0 {
			return
		}
		o := GrantOpts{By: s.owner, Notify: w.r.IntN(3) != 0, Slack: w.r.IntN(2) == 0}
		switch w.r.IntN(5) {
		case 0:
			o.By = w.pick(w.users)
		case 1:
			o.By = ""
		}
		r := w.rights()
		w.same(t, fmt.Sprintf("addGrant %s %s %s by %q notify %v", shareID, kind, name, o.By, o.Notify),
			func(tx *sql.Tx) error { return rowsAddGrant(tx, s, kind, name, name, r, o, now) },
			w.inTx(func(tx *sql.Tx) error { return addGrant(tx, s, kind, name, name, r, o, now) }))
	case 4, 5:
		share, kind, name, by, old, ok := w.existingGrant(t)
		if !ok {
			return
		}
		s, r := w.share(t, share), w.rights()
		for range 1 + w.r.IntN(2) {
			w.same(t, fmt.Sprintf("changeGrant %s %s %s", share, kind, name),
				func(tx *sql.Tx) error { return rowsChangeGrant(tx, s, kind, name, by, old, r, s.owner, now) },
				w.inTx(func(tx *sql.Tx) error { return changeGrant(tx, s, kind, name, by, old, r, s.owner, now) }))
			old, r = r, w.rights()
		}
	case 6, 7:
		share, kind, name, _, _, ok := w.existingGrant(t)
		if !ok {
			return
		}
		s := w.share(t, share)
		w.same(t, fmt.Sprintf("RemoveGrant %s %s %s", share, kind, name),
			func(tx *sql.Tx) error { return rowsRemoveGrant(tx, s, kind, name, now) },
			func() error { return w.db.RemoveGrant(share, kind, name, s.owner, now) })
	case 8:
		c := OwnerChange{ShareID: shareID, From: s.owner, To: w.pick(w.users), By: w.pick(w.users),
			KeepGrant: w.r.IntN(2) == 0, Notify: w.r.IntN(2) == 0, Now: now}
		w.same(t, fmt.Sprintf("ChangeOwner %s %s to %s keep %v", shareID, c.From, c.To, c.KeepGrant),
			func(tx *sql.Tx) error { return rowsChangeOwner(tx, s, c, now) },
			func() error { return w.db.ChangeOwner(c) })
	case 9:
		for range 1 + w.r.IntN(2) {
			w.same(t, "resetGrantees",
				func(tx *sql.Tx) error { return rowsResetGrantees(tx, now) },
				w.inTx(func(tx *sql.Tx) error { return resetGrantees(tx, now) }))
		}
	case 10:
		g, names := w.pick(w.groups), w.some(w.users)
		w.same(t, fmt.Sprintf("announceGroupShares %s %v", g, names),
			func(tx *sql.Tx) error { return rowsAnnounceGroupShares(tx, g, names, now) },
			w.inTx(func(tx *sql.Tx) error { return announceGroupShares(tx, g, names, now) }))
	case 11:
		g, err := w.db.Group(w.pick(w.groups))
		if err != nil {
			t.Fatal(err)
		}
		names := w.some(w.users)
		w.same(t, fmt.Sprintf("resetMembers %s %v", g.ID, names),
			func(tx *sql.Tx) error { return rowsResetMembers(tx, g, names, now) },
			w.inTx(func(tx *sql.Tx) error { return resetMembers(tx, g, names, now) }))
	case 12:
		w.same(t, "recordShareGone "+shareID,
			func(tx *sql.Tx) error { return rowsShareGone(tx, shareID, now) },
			w.inTx(func(tx *sql.Tx) error { return recordShareGone(tx, shareID, now) }))
	case 13:
		owner := w.pick(w.users)
		w.same(t, "recordOwnersShares "+owner,
			func(tx *sql.Tx) error { return rowsOwnersShares(tx, owner, now) },
			w.inTx(func(tx *sql.Tx) error { return recordOwnersShares(tx, owner, now) }))
	case 14:
		// The world moves with no comparison: a member joins or leaves, the
		// share is renamed (a content row when it is shared).
		g, u := w.pick(w.groups[:len(w.groups)-1]), w.pick(w.users)
		var err error
		switch w.r.IntN(3) {
		case 0:
			err = w.db.AddGroupMember(g, u, "root", now)
		case 1:
			err = w.db.RemoveGroupMember(g, u, now)
		default:
			_, err = w.db.UpdateShare(shareID, UpdateOptions{SetName: true, Name: fmt.Sprintf("renamed %d", w.r.IntN(1000))})
		}
		if err != nil {
			t.Fatal(err)
		}
	case 15:
		var err error
		switch w.r.IntN(6) {
		case 0:
			err = w.db.PauseSharing(now)
		case 1, 2, 3:
			err = w.db.ResumeSharing(now)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestTheJournalWrittenAtOnceIsTheJournalWrittenRowByRow(t *testing.T) {
	compared := map[string]int{}
	for seed := uint64(1); seed <= 8; seed++ {
		w := newGrantWorld(t, seed)
		for range 220 {
			w.step(t)
		}
		for k, n := range w.compared {
			compared[k] += n
		}
	}
	for _, op := range []string{"addGrant", "changeGrant", "RemoveGrant", "ChangeOwner", "resetGrantees",
		"announceGroupShares", "resetMembers", "recordShareGone", "recordOwnersShares"} {
		if compared[op] < 20 {
			t.Errorf("%s was compared %d times", op, compared[op])
		}
	}
	t.Logf("compared: %v", compared)
}

// ownerRowsAbove counts the owner journal rows for the share above seq.
func ownerRowsAbove(t *testing.T, db *DB, owner, shareID string, seq int) int {
	t.Helper()
	return countRows(t, db, `SELECT count(*) FROM changes WHERE seq > ? AND owner = ? AND share_id = ? AND deleted = 0`, seq, owner, shareID)
}

// contentRowsAbove counts the grantee journal's content rows (grantee "*")
// for the share above seq.
func contentRowsAbove(t *testing.T, db *DB, shareID string, seq int) int {
	t.Helper()
	return countRows(t, db, `SELECT count(*) FROM grant_changes WHERE seq > ? AND grantee = ? AND share_id = ? AND kind = ?`,
		seq, grantAnyone, shareID, grantChangeContent)
}

// A grant added or removed moves the people count: it writes the owner's
// row and a content row. A change of level moves no count and writes the
// owner's row alone, since each person the grant reaches gets a grant row of
// their own. A call that stores nothing writes neither.
func TestAGrantChangeWritesTheContentRowOnlyWhenThePeopleMove(t *testing.T) {
	db, s := sharingServer(t)
	mustUser(t, db, "dave")
	team := mustGroup(t, db, "team", "alice", "carol")
	before, err := db.Share(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	rows := func(what string, contentRows int, call func() error) []string {
		t.Helper()
		ch, gr := changeSeqs(t, db), journalHead(t, db)
		if err := call(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if n := ownerRowsAbove(t, db, "alice", s.ID, ch); n != 1 {
			t.Fatalf("%s: %d owner rows above the cursor, want 1", what, n)
		}
		if n := contentRowsAbove(t, db, s.ID, gr); n != contentRows {
			t.Fatalf("%s: %d content rows above the cursor, want %d", what, n, contentRows)
		}
		return journal(t, db, gr)
	}
	nothing := func(what string, call func() error) {
		t.Helper()
		ch, gr := changeSeqs(t, db), journalHead(t, db)
		if err := call(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if changeSeqs(t, db) != ch || journalHead(t, db) != gr {
			t.Fatalf("%s: wrote a journal row", what)
		}
	}
	yes := true
	got := rows("add", 1, func() error {
		_, _, _, err := db.PutGrants(s.ID, []GrantInput{person("bob", Rights{}), toGroup(EveryoneID, Rights{})}, by("alice"))
		return err
	})
	if !slices.Contains(got, "bob "+s.ID+" grant") || !slices.Contains(got, "dave "+s.ID+" grant") {
		t.Fatalf("the people's own grant rows are missing from %v", got)
	}
	nothing("the same grant again", func() error {
		_, _, _, err := db.PutGrants(s.ID, []GrantInput{person("bob", Rights{})}, by("alice"))
		return err
	})
	if got := rows("patch", 0, func() error {
		_, err := db.PatchGrant(s.ID, GrantUser, "bob", RightsPatch{Add: &yes}, "alice", at)
		return err
	}); !slices.Contains(got, "bob "+s.ID+" grant") {
		t.Fatalf("bob's own grant row for his new level is missing from %v", got)
	}
	nothing("a patch to the same switches", func() error {
		_, err := db.PatchGrant(s.ID, GrantUser, "bob", RightsPatch{Add: &yes}, "alice", at)
		return err
	})
	if got := rows("update through PutGrants", 0, func() error {
		_, _, _, err := db.PutGrants(s.ID, []GrantInput{person("bob", Rights{})}, by("alice"))
		return err
	}); !slices.Contains(got, "bob "+s.ID+" grant") {
		t.Fatalf("bob's own grant row for his new level is missing from %v", got)
	}
	rows("an update and an add in one call", 1, func() error {
		_, _, _, err := db.PutGrants(s.ID, []GrantInput{person("bob", Rights{Add: true}), toGroup(team.ID, Rights{})}, by("alice"))
		return err
	})
	if got := rows("a group's level changed", 0, func() error {
		_, err := db.PatchGrant(s.ID, GrantGroup, team.ID, RightsPatch{Add: &yes}, "alice", at)
		return err
	}); !slices.Contains(got, "carol "+s.ID+" grant") {
		t.Fatalf("the team member's own grant row is missing from %v", got)
	}
	rows("remove", 1, func() error { return db.RemoveGrant(s.ID, GrantUser, "bob", "alice", at) })
	nothing("removing a grant that does not exist", func() error {
		if err := db.RemoveGrant(s.ID, GrantUser, "bob", "alice", at); !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("got %v, want ErrNotFound", err)
		}
		return nil
	})
	rows("remove the team", 1, func() error { return db.RemoveGrant(s.ID, GrantGroup, team.ID, "alice", at) })
	// Nobody is shared with once the last grant goes: the owner's row is
	// written and no content row, which has no reader.
	rows("remove the last", 0, func() error { return db.RemoveGrant(s.ID, GrantGroup, EveryoneID, "alice", at) })
	after, err := db.Share(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !equalTimePtr(before.ModifiedAt, after.ModifiedAt) {
		t.Fatalf("modifiedAt moved: %v then %v", before.ModifiedAt, after.ModifiedAt)
	}
}

func equalTimePtr(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

func TestRemovingAPersonsLastWayToViewWritesTheirRemoveRowAndKeepsTheContentRow(t *testing.T) {
	db, s := sharingServer(t)
	team := mustGroup(t, db, "team", "alice", "carol")
	if res := put(t, db, s.ID, by("alice"), person("bob", Rights{}), toGroup(team.ID, Rights{})); res[1].Outcome != GrantAdded {
		t.Fatalf("sharing with the team: %+v", res)
	}
	head, gr := changeSeqs(t, db), journalHead(t, db)
	if err := db.RemoveGrant(s.ID, GrantUser, "bob", "alice", at); err != nil {
		t.Fatal(err)
	}
	if got := journal(t, db, gr); !slices.Contains(got, "bob "+s.ID+" remove") {
		t.Fatalf("bob's remove row is missing from %v", got)
	}
	if n := ownerRowsAbove(t, db, "alice", s.ID, head); n != 1 {
		t.Fatalf("%d owner rows, want 1", n)
	}
	if n := contentRowsAbove(t, db, s.ID, gr); n != 1 {
		t.Fatalf("%d content rows with the team still granted, want 1", n)
	}
}

// deletionWorld is sharingServer with dave, erin and frank, and three shares
// of three owners: alice's report, bob's plans and carol's notes.
type deletionWorld struct {
	db                   *DB
	report, plans, notes string
}

func newDeletionWorld(t *testing.T) deletionWorld {
	t.Helper()
	db, s := sharingServer(t)
	for _, n := range []string{"dave", "erin", "frank"} {
		mustUser(t, db, n)
	}
	return deletionWorld{db: db, report: s.ID,
		plans: mustShare(t, db, CreateOptions{Name: "plans", Owner: "bob"}).ID,
		notes: mustShare(t, db, CreateOptions{Name: "notes", Owner: "carol"}).ID}
}

// wantDeletionRows holds the journals above the cursors ch and gr to one
// owner row for each share of w, and a content row for the report and the
// plans, which are still shared, and none for the notes, whose last grant
// went with the deletion.
func (w deletionWorld) wantDeletionRows(t *testing.T, what string, ch, gr int) {
	t.Helper()
	for _, x := range []struct{ owner, id string }{{"alice", w.report}, {"bob", w.plans}, {"carol", w.notes}} {
		if n := ownerRowsAbove(t, w.db, x.owner, x.id, ch); n != 1 {
			t.Errorf("%s: %d owner rows of %s for %s, want 1", what, n, x.owner, x.id)
		}
	}
	for _, x := range []struct {
		id   string
		want int
	}{{w.report, 1}, {w.plans, 1}, {w.notes, 0}} {
		if n := contentRowsAbove(t, w.db, x.id, gr); n != x.want {
			t.Errorf("%s: %d content rows for %s, want %d", what, n, x.id, x.want)
		}
	}
}

func TestDeletingAGroupJournalsEveryShareItWasSharedOn(t *testing.T) {
	w := newDeletionWorld(t)
	team := mustGroup(t, w.db, "team", "alice", "bob", "carol", "dave")
	for _, res := range [][]GrantResult{
		put(t, w.db, w.report, by("alice"), toGroup(team.ID, Rights{}), person("bob", Rights{})),
		put(t, w.db, w.plans, by("bob"), toGroup(team.ID, Rights{}), person("erin", Rights{})),
		put(t, w.db, w.notes, by("carol"), toGroup(team.ID, Rights{})),
	} {
		if res[0].Outcome != GrantAdded {
			t.Fatalf("sharing with the team: %+v", res)
		}
	}
	// The members are told by their reset rows; erin, who is not one, by the
	// plans' content row.
	subs := subscribed(t, w.db, "alice", "bob", "carol", "dave", "erin", "frank")
	ch, gr := changeSeqs(t, w.db), journalHead(t, w.db)
	if err := w.db.DeleteGroup(team.ID, "root", at); err != nil {
		t.Fatal(err)
	}
	w.wantDeletionRows(t, "the team deleted", ch, gr)
	wantWoken(t, "the team deleted", subs, "alice", "bob", "carol", "dave", "erin")
}

func TestDeletingAGroupSharedWithNothingWritesNoJournalRow(t *testing.T) {
	w := newDeletionWorld(t)
	idle := mustGroup(t, w.db, "idle", "dave")
	ch, gr := changeSeqs(t, w.db), journalHead(t, w.db)
	if err := w.db.DeleteGroup(idle.ID, "root", at); err != nil {
		t.Fatal(err)
	}
	if changeSeqs(t, w.db) != ch || journalHead(t, w.db) != gr {
		t.Fatal("deleting a group shared with nothing wrote a journal row")
	}
}

func TestDeletingAGranteesAccountJournalsEveryShareItWasSharedOn(t *testing.T) {
	w := newDeletionWorld(t)
	put(t, w.db, w.report, by("alice"), person("dave", Rights{}), person("bob", Rights{}))
	put(t, w.db, w.plans, by("bob"), person("dave", Rights{}), person("erin", Rights{}))
	put(t, w.db, w.notes, by("carol"), person("dave", Rights{}))
	subs := subscribed(t, w.db, "alice", "bob", "carol", "erin", "frank")
	ch, gr := changeSeqs(t, w.db), journalHead(t, w.db)
	if err := w.db.DeleteUser("dave"); err != nil {
		t.Fatal(err)
	}
	w.wantDeletionRows(t, "dave deleted", ch, gr)
	wantWoken(t, "dave deleted", subs, "alice", "bob", "carol", "erin")
}
