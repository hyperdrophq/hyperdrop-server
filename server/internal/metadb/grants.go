package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"hyperdrop/server/internal/shareid"
)

// The kinds of a grant: to one account, or to a group.
const (
	GrantUser  = "user"
	GrantGroup = "group"
)

// The outcomes PutGrants answers per entry. GrantNotFound is one answer
// for a name that is no account or group and one the granter does not see.
const (
	GrantAdded    = "added"
	GrantUpdated  = "updated"
	GrantNotFound = "not-found"
	GrantOwner    = "owner"
	GrantSelf     = "self"
)

// Grant is one grant on a share. Name is the username or the group id;
// DisplayName is the account's name (nameOfAccount: the company login's
// when it gives one, else the one an administrator set, "" for none) or the
// group's name.
type Grant struct {
	Kind        string
	Name        string
	DisplayName string
	Rights      Rights
	GrantedBy   string
	GrantedAt   time.Time
	members     int
}

// Members is how many members a group grant's group has, as read with the
// grant (Grants); 0 for a person's grant.
func (g Grant) Members() int { return g.members }

// GrantInput is one grant asked for.
type GrantInput struct {
	Kind, Name string
	Rights     Rights
}

// GrantOpts says who grants, whether the people reached are owed a notice
// (Slack: and the company login's message too), and when; a zero Now is the
// time of the call.
type GrantOpts struct {
	By            string
	Notify, Slack bool
	Now           time.Time
}

// GrantResult is what PutGrants did with one entry: Name is the resolved
// username or group id, Rights the switches stored. FirstView, on a person
// added, says the grant is the first that lets them view the share: no
// grant of theirs or of a group of theirs reached it before.
type GrantResult struct {
	Kind, Name, DisplayName, Outcome string
	Rights                           Rights
	FirstView                        bool
}

// grantTable answers the table and the grantee column of a grant kind.
func grantTable(kind string) (table, col string, err error) {
	switch kind {
	case GrantUser:
		return "share_user_grants", "username", nil
	case GrantGroup:
		return "share_group_grants", "group_id", nil
	}
	return "", "", fmt.Errorf("%w: grant kind %q", ErrBadRequest, kind)
}

// grantShare is what a grant write reads of its share.
type grantShare struct {
	id, owner     string
	inbox, linked bool
}

// storeRights is the switches a grant on the share stores: none on a linked
// share, which is View only, and Add wherever Edit is on any other.
func (s grantShare) storeRights(r Rights) Rights {
	if s.linked {
		return Rights{}
	}
	return r.Leveled()
}

// granterTx reads the share and the granter's access to it. A share the
// granter does not view answers ErrNotFound, as a share that does not exist
// does.
func granterTx(tx *sql.Tx, shareID, by string) (grantShare, Access, User, error) {
	if !shareid.ValidID(shareID) {
		return grantShare{}, Access{}, User{}, ErrNotFound
	}
	s := grantShare{id: shareID}
	err := tx.QueryRow(`SELECT owner, inbox, EXISTS (SELECT 1 FROM share_sources WHERE share_id = shares.id)
		FROM shares WHERE id = ?`, shareID).Scan(&s.owner, &s.inbox, &s.linked)
	if errors.Is(err, sql.ErrNoRows) {
		return grantShare{}, Access{}, User{}, ErrNotFound
	}
	if err != nil {
		return grantShare{}, Access{}, User{}, err
	}
	u, err := scanUser(tx, by)
	if errors.Is(err, ErrUserNotFound) {
		return grantShare{}, Access{}, User{}, ErrNotFound
	}
	if err != nil {
		return grantShare{}, Access{}, User{}, err
	}
	a, err := accessOfTx(tx, shareID, by)
	if err != nil {
		return grantShare{}, Access{}, User{}, err
	}
	if !a.View {
		return grantShare{}, Access{}, User{}, ErrNotFound
	}
	return s, a, u, nil
}

// readGrant reads one grant's switches and who added it.
func readGrant(tx *sql.Tx, shareID, kind, name string) (r Rights, grantedBy string, found bool, err error) {
	table, col, err := grantTable(kind)
	if err != nil {
		return Rights{}, "", false, err
	}
	err = tx.QueryRow(`SELECT can_add, can_edit, can_share, granted_by FROM `+table+`
		WHERE share_id = ? AND `+col+` = ?`, shareID, name).Scan(&r.Add, &r.Edit, &r.Share, &grantedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return Rights{}, "", false, nil
	}
	return r, grantedBy, err == nil, err
}

// reached is the tables and WHERE of a statement over the accounts (u) a
// grant made by grantedBy gives access to, never the share's owner, with its
// arguments: the account itself, or the members of an enabled group but
// grantedBy, whom a group grant gives nothing (grantsReaching).
func reached(s grantShare, kind, name, grantedBy string) (string, []any) {
	if kind == GrantGroup {
		return `group_members m JOIN groups g ON g.id = m.group_id AND g.enabled = 1
			JOIN users u ON u.username = m.username
			WHERE m.group_id = ? AND u.username <> ? AND u.username <> ?`, []any{name, s.owner, grantedBy}
	}
	return `users u WHERE u.username = ? AND u.username <> ?`, []any{name, s.owner}
}

// dropAddedNotices drops the added notice still owed, for the share, to
// each account the journal rows after seq tell it no longer views it (their
// remove rows).
func dropAddedNotices(tx *sql.Tx, shareID string, after int64) error {
	_, err := tx.Exec(`DELETE FROM share_notices WHERE share_id = ? AND kind = ? AND username IN
		(SELECT n.grantee FROM grant_changes n WHERE n.seq > ? AND n.kind = '`+grantChangeRemove+`')`,
		shareID, NoticeAdded, after)
	return err
}

// grantLabel is how the share's history names a grantee: the username, or
// the group's name.
func grantLabel(tx *sql.Tx, kind, name string) (string, error) {
	if kind == GrantUser {
		return name, nil
	}
	g, err := loadGroup(tx, name)
	if err != nil {
		return "", err
	}
	return g.Name, nil
}

// switchesOn lists the switches r sets after View, as the history shows
// them.
func switchesOn(r Rights) string {
	on := []string{"view"}
	for _, s := range []struct {
		on   bool
		name string
	}{{r.Add, "add"}, {r.Edit, "edit"}, {r.Share, "share"}} {
		if s.on {
			on = append(on, s.name)
		}
	}
	return strings.Join(on, ", ")
}

func setGrantRights(tx *sql.Tx, shareID, kind, name string, r Rights) error {
	table, col, err := grantTable(kind)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE `+table+` SET can_add = ?, can_edit = ?, can_share = ?
		WHERE share_id = ? AND `+col+` = ?`, r.Add, r.Edit, r.Share, shareID, name)
	return err
}

// changeGrant moves an existing grant, made by grantedBy, from old to r
// inside tx. A change that takes a switch away adds 1 to the share's
// grant_gen; every change writes a grant row for each account the grant
// reaches and a change event. The same switches write nothing.
func changeGrant(tx *sql.Tx, s grantShare, kind, name, grantedBy string, old, r Rights, by string, now time.Time) error {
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
	from, args := reached(s, kind, name, grantedBy)
	if _, err := recordGrantChanges(tx, now, `SELECT u.username, ?, '`+grantChangeGrant+`', 0, NULL FROM `+from+`
		ORDER BY u.username`, append([]any{s.id}, args...)...); err != nil {
		return err
	}
	label, err := grantLabel(tx, kind, name)
	if err != nil {
		return err
	}
	return recordEvent(tx, s.id, by, ShareEventChange, label+" ("+switchesOn(r)+")", now)
}

// addGrant writes a new grant inside tx, added by o.By: a grant row for each
// account it reaches, a grant event, and with o.Notify an added notice for
// each account it reaches that can sign in and did not view the share
// before (never the granter, who must view it to grant), whose grant row is
// marked notify.
func addGrant(tx *sql.Tx, s grantShare, kind, name, label string, r Rights, o GrantOpts, now time.Time) error {
	table, col, err := grantTable(kind)
	if err != nil {
		return err
	}
	// The journal rows are written before the grant, while the share is
	// still as each account viewed it or not: a row is marked when the
	// account can sign in and no grant reached it yet.
	from, args := reached(s, kind, name, o.By)
	args = append(append([]any{s.id, o.Notify, toNS(now)}, args...), o.By, o.By)
	after, err := recordGrantChanges(tx, now, `WITH p(sid) AS (SELECT ?),
		r AS (SELECT u.username AS name, (? AND (`+activeCond+`) AND NOT (`+grantViews("u.username", "p.sid")+`)) AS fresh
			FROM p CROSS JOIN `+from+`)
		SELECT r.name, p.sid, '`+grantChangeGrant+`', r.fresh, CASE WHEN r.fresh AND ? <> '' THEN ? END
		FROM r CROSS JOIN p ORDER BY r.name`, args...)
	if err != nil {
		return err
	}
	if o.Notify {
		if _, err := tx.Exec(`INSERT INTO share_notices(share_id, username, kind, actor, slack, at)
			SELECT n.share_id, n.grantee, ?, ?, ?, n.at FROM grant_changes n WHERE n.seq > ? AND n.notify = 1
			ON CONFLICT(share_id, username, kind) DO UPDATE SET actor = excluded.actor, slack = excluded.slack, at = excluded.at`,
			NoticeAdded, o.By, o.Slack, after); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO `+table+`(share_id, `+col+`, can_add, can_edit, can_share, granted_by, granted_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)`, s.id, name, r.Add, r.Edit, r.Share, o.By, toNS(now)); err != nil {
		return err
	}
	return recordEvent(tx, s.id, o.By, ShareEventGrant, label, now)
}

// PutGrants adds or updates the share's grants in one transaction and
// answers, per entry in order, what it did (results), with the entries it
// added and updated as stored.
//
// The granter (o.By) must view the share, or the call is ErrNotFound as for
// a share that does not exist; a Receive Inbox is refused with
// ErrGrantInbox. A granter other than the owner needs the Share switch, may
// ask no switch beyond their own and may update only grants they added
// (ErrNotAllowed, nothing written). An entry of an unknown kind refuses the
// whole call with ErrBadRequest. While sharing with people is paused an
// entry that would add a grant, or give an existing one a switch it does not
// hold, refuses the whole call with ErrSharingPaused; an update that keeps
// or narrows a grant passes.
//
// A person is resolved as VisiblePerson resolves one for the granter and a
// group as seesGroupTx decides, so an unknown name and an unseen one are both
// GrantNotFound after the same statement; the owner is GrantOwner and the
// granter GrantSelf, and nothing is written for any of those. Edit stores
// Add with it (Leveled), and a linked share stores every switch off. An
// existing grant keeps who added it (changeGrant); a new one is addGrant's.
// A call that added a grant writes the share's journal rows (recordChange);
// one that only changed levels writes the owner's row alone
// (recordOwnerChange), and one that stored nothing writes neither.
func (db *DB) PutGrants(shareID string, in []GrantInput, o GrantOpts) (added, updated []GrantInput, results []GrantResult, err error) {
	for _, e := range in {
		if _, _, err := grantTable(e.Kind); err != nil {
			return nil, nil, nil, err
		}
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	err = db.commit(func(tx *sql.Tx) error {
		added, updated, results = nil, nil, nil
		changed := false
		s, a, granter, err := granterTx(tx, shareID, o.By)
		if err != nil {
			return err
		}
		if s.inbox {
			return ErrGrantInbox
		}
		paused, err := sharingPausedTx(tx)
		if err != nil {
			return err
		}
		if !a.Owner {
			if !a.Rights.Share {
				return ErrNotAllowed
			}
			for _, e := range in {
				if !e.Rights.Leveled().Within(a.Rights) {
					return ErrNotAllowed
				}
			}
		}
		for _, e := range in {
			res := GrantResult{Kind: e.Kind, Name: e.Name}
			switch {
			case e.Kind == GrantUser && e.Name == s.owner:
				res.Outcome = GrantOwner
			case e.Kind == GrantUser && e.Name == o.By:
				res.Outcome = GrantSelf
			case e.Kind == GrantUser:
				p, err := visiblePersonTx(tx, granter, e.Name, now)
				if errors.Is(err, errNoPerson) {
					res.Outcome = GrantNotFound
				} else if err != nil {
					return err
				} else {
					res.Name, res.DisplayName = p.Username, p.DisplayName
				}
			default:
				ok, err := seesGroupTx(tx, granter, e.Name)
				if err != nil {
					return err
				}
				if !ok {
					res.Outcome = GrantNotFound
				} else {
					g, err := loadGroup(tx, e.Name)
					if err != nil {
						return err
					}
					res.DisplayName = g.Name
				}
			}
			if res.Outcome != "" {
				results = append(results, res)
				continue
			}
			res.Rights = s.storeRights(e.Rights)
			stored := GrantInput{Kind: e.Kind, Name: res.Name, Rights: res.Rights}
			old, oldBy, found, err := readGrant(tx, s.id, e.Kind, res.Name)
			if err != nil {
				return err
			}
			if paused && !(found && res.Rights.Within(old)) {
				return ErrSharingPaused
			}
			if found {
				if !a.Owner && oldBy != o.By {
					return ErrNotAllowed
				}
				if err := changeGrant(tx, s, e.Kind, res.Name, oldBy, old, res.Rights, o.By, now); err != nil {
					return err
				}
				changed = changed || old != res.Rights
				res.Outcome = GrantUpdated
				updated = append(updated, stored)
			} else {
				label := res.Name
				if e.Kind == GrantGroup {
					label = res.DisplayName
				}
				if e.Kind == GrantUser {
					before, err := accessOfTx(tx, s.id, res.Name)
					if err != nil {
						return err
					}
					res.FirstView = !before.View
				}
				if err := addGrant(tx, s, e.Kind, res.Name, label, res.Rights, o, now); err != nil {
					return err
				}
				changed = true
				res.Outcome = GrantAdded
				added = append(added, stored)
			}
			results = append(results, res)
		}
		switch {
		case len(added) > 0:
			return recordChange(tx, s.owner, s.id, false, now)
		case changed:
			return recordOwnerChange(tx, s.owner, s.id, false, now)
		}
		return nil
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return added, updated, results, nil
}

// editableGrantTx reads an existing grant that by may change or remove, and
// who added it: the owner any, anyone else holding Share only one they
// added (ErrNotAllowed). A share by does not view and a grant that does not
// exist are ErrNotFound. A grant by added stays theirs to change or remove
// whether or not they still see its grantee; for anyone but the owner, a
// grantee by does not see (a person by does not see, a group by may not
// name) on a grant someone else added is ErrNotFound, as a grant that does
// not exist is. Visibility and the grant are both read whatever the
// outcome, so every such answer costs the same statements.
func editableGrantTx(tx *sql.Tx, shareID, kind, name, by string) (grantShare, Access, Rights, string, error) {
	if _, _, err := grantTable(kind); err != nil {
		return grantShare{}, Access{}, Rights{}, "", err
	}
	s, a, granter, err := granterTx(tx, shareID, by)
	if err != nil {
		return grantShare{}, Access{}, Rights{}, "", err
	}
	seen := a.Owner
	if !a.Owner {
		if kind == GrantUser {
			seen, err = seesTx(tx, granter, name)
		} else {
			seen, err = seesGroupTx(tx, granter, name)
		}
		if err != nil {
			return grantShare{}, Access{}, Rights{}, "", err
		}
	}
	old, grantedBy, found, err := readGrant(tx, shareID, kind, name)
	if err != nil {
		return grantShare{}, Access{}, Rights{}, "", err
	}
	if !seen && !(found && grantedBy == by) {
		return grantShare{}, Access{}, Rights{}, "", notFound("grant")
	}
	if !a.Owner && !a.Rights.Share {
		return grantShare{}, Access{}, Rights{}, "", ErrNotAllowed
	}
	if !found {
		return grantShare{}, Access{}, Rights{}, "", notFound("grant")
	}
	if !a.Owner && grantedBy != by {
		return grantShare{}, Access{}, Rights{}, "", ErrNotAllowed
	}
	return s, a, old, grantedBy, nil
}

// RightsPatch names the switches a change sets; a nil field keeps its
// switch as it is.
type RightsPatch struct{ Add, Edit, Share *bool }

// apply answers r with every switch p names set as p says.
func (p RightsPatch) apply(r Rights) Rights {
	for _, f := range []struct {
		set *bool
		sw  *bool
	}{{p.Add, &r.Add}, {p.Edit, &r.Edit}, {p.Share, &r.Share}} {
		if f.set != nil {
			*f.sw = *f.set
		}
	}
	return r
}

// PatchGrant sets the switches p names on an existing grant (changeGrant),
// the others kept as the grant holds them, read and written in one
// transaction, and answers the grant as stored. A granter other than the
// owner may change only a grant they added (ErrNotAllowed). A result
// holding Edit without Add is ErrEditWithoutAdd, nothing written, since
// Edit includes Add; a change setting Edit off leaves Add as it is. For a
// granter other than the owner, switches that only narrow the grant (within
// the ones it holds) pass whatever the granter holds now; any other result
// must be within the granter's own switches (ErrNotAllowed). While sharing
// with people is paused a result holding a switch the grant does not hold is
// ErrSharingPaused, nothing written; one that keeps or narrows it passes. A
// change writes the owner's journal row alone (recordOwnerChange).
func (db *DB) PatchGrant(shareID, kind, name string, p RightsPatch, by string, now time.Time) (g Grant, err error) {
	err = db.commit(func(tx *sql.Tx) error {
		s, a, old, grantedBy, err := editableGrantTx(tx, shareID, kind, name, by)
		if err != nil {
			return err
		}
		r := p.apply(old)
		if r.Edit && !r.Add {
			return ErrEditWithoutAdd
		}
		if !a.Owner && !r.Within(a.Rights) && !r.Within(old) {
			return ErrNotAllowed
		}
		stored := s.storeRights(r)
		if !stored.Within(old) {
			paused, err := sharingPausedTx(tx)
			if err != nil {
				return err
			}
			if paused {
				return ErrSharingPaused
			}
		}
		if err := changeGrant(tx, s, kind, name, grantedBy, old, stored, by, now); err != nil {
			return err
		}
		if old != stored {
			if err := recordOwnerChange(tx, s.owner, s.id, false, now); err != nil {
				return err
			}
		}
		gs, err := grantsTx(tx, s)
		if err != nil {
			return err
		}
		for _, x := range gs {
			if x.Kind == kind && x.Name == name {
				g = x
				return nil
			}
		}
		return notFound("grant")
	})
	return g, err
}

// RemoveGrant deletes an existing grant, which a granter other than the
// owner may do only to one they added (ErrNotAllowed). In the same
// transaction it adds 1 to the share's grant_gen, writes for each account
// the grant reached a grant row when it still views the share (its switches
// may be fewer) and otherwise a remove row and drops the added notice still
// owed to it, writes the share's journal rows (recordChange: the owner's, and a
// content row while anyone is still shared with it) and records a remove
// event.
func (db *DB) RemoveGrant(shareID, kind, name, by string, now time.Time) error {
	return db.commit(func(tx *sql.Tx) error {
		s, _, _, grantedBy, err := editableGrantTx(tx, shareID, kind, name, by)
		if err != nil {
			return err
		}
		label, err := grantLabel(tx, kind, name)
		if err != nil {
			return err
		}
		table, col, _ := grantTable(kind)
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE share_id = ? AND `+col+` = ?`, shareID, name); err != nil {
			return err
		}
		if err := bumpGrantGen(tx, shareID); err != nil {
			return err
		}
		from, args := reached(s, kind, name, grantedBy)
		after, err := recordGrantChanges(tx, now, `WITH p(sid) AS (SELECT ?),
			r AS (SELECT u.username AS name, (`+grantViews("u.username", "p.sid")+`) AS views FROM p CROSS JOIN `+from+`)
			SELECT r.name, p.sid, CASE WHEN r.views THEN '`+grantChangeGrant+`' ELSE '`+grantChangeRemove+`' END, 0, NULL
			FROM r CROSS JOIN p ORDER BY r.name`, append([]any{shareID}, args...)...)
		if err != nil {
			return err
		}
		if err := dropAddedNotices(tx, shareID, after); err != nil {
			return err
		}
		if err := recordChange(tx, s.owner, s.id, false, now); err != nil {
			return err
		}
		return recordEvent(tx, shareID, by, ShareEventRemove, label, now)
	})
}

// GroupRef names one group: its id and its name.
type GroupRef struct{ ID, Name string }

// AlsoThrough answers, for each account holding a grant of its own on the
// share, the share's group grants that reach it too, by name: each enabled
// group it belongs to whose grant another account made (grantsReaching).
// An account no group grant reaches is not in the map.
func (db *DB) AlsoThrough(shareID string) (out map[string][]GroupRef, err error) {
	if !shareid.ValidID(shareID) {
		return nil, ErrNotFound
	}
	out = map[string][]GroupRef{}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT ug.username, g.id, g.name FROM share_user_grants ug
			JOIN group_members m ON m.username = ug.username
			JOIN groups g ON g.id = m.group_id AND g.enabled = 1
			JOIN share_group_grants gg ON gg.share_id = ug.share_id AND gg.group_id = m.group_id AND gg.granted_by <> m.username
			WHERE ug.share_id = ? ORDER BY ug.username, g.name_fold, g.id`, shareID)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var user string
			var g GroupRef
			if err := rows.Scan(&user, &g.ID, &g.Name); err != nil {
				return err
			}
			out[user] = append(out[user], g)
			return nil
		})
	})
	return out, err
}

// GrantCount answers how many people and groups the share is shared with,
// every grant row counted whether or not it reaches anyone now, a pause on
// sharing included: the owner keeps the grants and may narrow or remove
// them. One statement, two counts each served by its table's primary key,
// (share_id, username) and (share_id, group_id). An id naming no share
// answers 0.
func (db *DB) GrantCount(shareID string) (n int, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT (SELECT count(*) FROM share_user_grants WHERE share_id = ?) +
			(SELECT count(*) FROM share_group_grants WHERE share_id = ?)`, shareID, shareID).Scan(&n)
	})
	return n, err
}

// GrantCounts is GrantCount for a page of shares in one statement: each id's
// person grants plus group grants, a group one. A share with no grant is
// absent from the answer, and an empty page runs no statement. Each arm
// searches its table's primary key on share_id.
func (db *DB) GrantCounts(shareIDs []string) (map[string]int, error) {
	out := make(map[string]int, len(shareIDs))
	if len(shareIDs) == 0 {
		return out, nil
	}
	args := make([]any, 0, 2*len(shareIDs))
	for range 2 {
		for _, id := range shareIDs {
			args = append(args, id)
		}
	}
	err := db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(grantCountsQuery(len(shareIDs)), args...)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var id string
			var n int
			if err := rows.Scan(&id, &n); err != nil {
				return err
			}
			out[id] = n
			return nil
		})
	})
	return out, err
}

// grantCountsQuery is GrantCounts' statement for a page of n ids, whose
// arguments are the ids once for each arm.
func grantCountsQuery(n int) string {
	in := "(" + strings.TrimSuffix(strings.Repeat("?,", n), ",") + ")"
	return `SELECT share_id, count(*) FROM (
		SELECT share_id FROM share_user_grants WHERE share_id IN ` + in + `
		UNION ALL
		SELECT share_id FROM share_group_grants WHERE share_id IN ` + in + `) GROUP BY share_id`
}

// Grants answers the share's grants, oldest first, or ErrNotFound for an id
// naming no share. On a linked share every switch answers false.
func (db *DB) Grants(shareID string) (out []Grant, err error) {
	err = db.read(func(tx *sql.Tx) error {
		if !shareid.ValidID(shareID) {
			return ErrNotFound
		}
		s := grantShare{id: shareID}
		err := tx.QueryRow(`SELECT owner, EXISTS (SELECT 1 FROM share_sources WHERE share_id = shares.id)
			FROM shares WHERE id = ?`, shareID).Scan(&s.owner, &s.linked)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		out, err = grantsTx(tx, s)
		return err
	})
	return out, err
}

// grantsTx reads the share's grants inside tx.
func grantsTx(tx *sql.Tx, s grantShare) ([]Grant, error) {
	rows, err := tx.Query(`SELECT 'user', u.username, `+nameOfAccount("u.username", adminNameOf("u.username"))+`, u.can_add, u.can_edit, u.can_share,
			u.granted_by, u.granted_at, 0
		FROM share_user_grants u WHERE u.share_id = ?
		UNION ALL
		SELECT 'group', gg.group_id, g.name, gg.can_add, gg.can_edit, gg.can_share, gg.granted_by, gg.granted_at,
			(SELECT count(*) FROM group_members m WHERE m.group_id = gg.group_id)
		FROM share_group_grants gg JOIN groups g ON g.id = gg.group_id WHERE gg.share_id = ?
		ORDER BY 8, 1, 2`, s.id, s.id)
	if err != nil {
		return nil, err
	}
	var out []Grant
	err = eachRow(rows, func() error {
		var g Grant
		var when int64
		if err := rows.Scan(&g.Kind, &g.Name, &g.DisplayName, &g.Rights.Add, &g.Rights.Edit, &g.Rights.Share,
			&g.GrantedBy, &when, &g.members); err != nil {
			return err
		}
		g.Rights = s.storeRights(g.Rights)
		g.GrantedAt = fromNS(when)
		out = append(out, g)
		return nil
	})
	return out, err
}
