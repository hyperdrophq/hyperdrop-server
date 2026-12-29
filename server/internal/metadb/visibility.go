package metadb

import (
	"database/sql"
	"database/sql/driver"
	"strings"
	"time"

	"modernc.org/sqlite"
)

// Who sees whom. An administrator sees every account and every group. Anyone
// else sees what the server's who sees whom (whoseeswhom.go) gives: nobody,
// the accounts sharing an enabled group other than Everyone (groupMates), or
// everyone. A statement asking about one name reads the setting itself, and
// a name the viewer does not see and a name that is no account go through
// the same statements; People and SeesAnyone, which list the accounts a
// viewer sees, read the setting once in their transaction (seenScope) and
// run the statement that fits it.

// Person is an account as other people see it. DisplayName is its name
// (nameOfAccount): the non-empty name its earliest-bound company login
// identity carries, else the one an administrator set, "" for none.
type Person struct{ Username, DisplayName string }

// errNoPerson is the one answer for a name that is no account, an account
// the viewer does not see, and one that cannot sign in.
var errNoPerson = notFound("person")

// peopleLimit is the most people, and the most groups, People answers.
const peopleLimit = 50

// matesGroups is the FROM of a statement over the groups (a.group_id)
// through which a viewer sees other accounts while who sees whom is group:
// the enabled groups other than Everyone the viewer (a.username) belongs to.
const matesGroups = `group_members a
	JOIN groups g ON g.id = a.group_id AND g.enabled = 1 AND g.builtin IS NOT 'everyone'`

// groupMates is the FROM and WHERE of a statement over the accounts
// (b.username) that share one of the viewer's matesGroups with the viewer,
// its one argument: the one definition of whom a viewer sees while who sees
// whom is group. An account sharing several groups with the viewer is a row
// per group, and the viewer is among the rows.
const groupMates = `FROM ` + matesGroups + `
	JOIN group_members b ON b.group_id = a.group_id
	WHERE a.username = ?`

// seenCond is true when the viewer named by its one argument sees the
// account %s names, the viewer not being an administrator: who sees whom is
// everyone, or it is group and the account is one of the viewer's
// groupMates.
const seenCond = `(` + whoEveryoneLive + ` OR (` + whoGroupLive + ` AND EXISTS (SELECT 1 ` + groupMates + ` AND b.username = %s)))`

// groupNameable is true when the viewer may name the group g, which is what
// granting to it needs; its arguments are whether the viewer is an
// administrator, and the viewer. An administrator may name any group;
// anyone else, while who sees whom is everyone, Everyone and an enabled
// group they belong to, and while it is group, an enabled group other than
// Everyone they belong to.
const groupNameable = `(? OR (g.enabled = 1
	AND (` + whoEveryoneLive + ` OR (` + whoGroupLive + ` AND g.builtin IS NOT 'everyone'))
	AND (g.builtin IS 'everyone' OR EXISTS (SELECT 1 FROM group_members m WHERE m.group_id = g.id AND m.username = ?))))`

// activeCond is true for the account u while it can sign in; its one
// argument is the time now.
const activeCond = `u.disabled = 0 AND (u.account_expires_at IS NULL OR u.account_expires_at > ?) AND u.sign_in_off_at IS NULL`

// identityNameOf is the display name of the earliest identity bound to the
// account whose username is the SQL expression username: NULL for an
// account with no identity, "" for an identity whose provider gave no name.
func identityNameOf(username string) string {
	return `(SELECT i.display_name FROM user_identities i WHERE i.username = ` + username + `
	ORDER BY i.bound_at, i.provider_id LIMIT 1)`
}

// nameOfAccount is the name of the account whose username is the SQL
// expression username: the earliest identity's name when it is not empty,
// else the name in adminName (an expression for users.display_name of that
// account), else "".
func nameOfAccount(username, adminName string) string {
	return `coalesce(nullif(` + identityNameOf(username) + `, ''), ` + adminName + `, '')`
}

// adminNameOf is users.display_name of the account whose username is the
// SQL expression username, for a statement whose rows are not users rows.
func adminNameOf(username string) string {
	return `(SELECT x.display_name FROM users x WHERE x.username = ` + username + `)`
}

// displayNameOf is the name of the account u, a row of users, "" for none.
var displayNameOf = nameOfAccount("u.username", "u.display_name")

// seenOf is seenCond for the viewer and the column or placeholder other.
func seenOf(other string) string { return strings.Replace(seenCond, "%s", other, 1) }

// hd_lower is strings.ToLower as an SQL function, which folds every
// letter, where SQLite's lower folds ASCII alone. Nothing in the schema
// names it.
func init() {
	sqlite.MustRegisterDeterministicScalarFunction("hd_lower", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		switch s := args[0].(type) {
		case string:
			return strings.ToLower(s), nil
		case []byte:
			return strings.ToLower(string(s)), nil
		}
		return nil, nil
	})
}

func queryPeople(tx *sql.Tx, query string, args ...any) ([]Person, error) {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	var out []Person
	err = eachRow(rows, func() error {
		var p Person
		if err := rows.Scan(&p.Username, &p.DisplayName); err != nil {
			return err
		}
		out = append(out, p)
		return nil
	})
	return out, err
}

// seesTx reports whether viewer sees the account other inside the caller's
// transaction: viewer is an administrator, or who sees whom lets viewer see
// it (seenCond). It checks neither that other is an account nor that it can
// sign in, so an administrator "sees" any name; a caller deciding whom a
// person may grant to uses VisiblePerson.
func seesTx(tx *sql.Tx, viewer User, other string) (ok bool, err error) {
	err = tx.QueryRow(`SELECT ? OR `+seenOf("?"),
		viewer.IsAdmin(), viewer.Username, other).Scan(&ok)
	return ok, err
}

// seesGroupTx reports whether viewer may name the group inside the caller's
// transaction (groupNameable).
func seesGroupTx(tx *sql.Tx, viewer User, groupID string) (ok bool, err error) {
	err = tx.QueryRow(`SELECT `+seesGroupCond("?"),
		groupID, viewer.IsAdmin(), viewer.Username).Scan(&ok)
	return ok, err
}

// seesGroupCond is seesGroupTx's condition for the group id the SQL
// expression group names; its placeholders are the group (when group is
// one), whether the viewer is an administrator, and the viewer.
func seesGroupCond(group string) string {
	return `EXISTS (SELECT 1 FROM groups g WHERE g.id = ` + group + ` AND ` + groupNameable + `)`
}

// SeenAmong answers which of the accounts users viewer sees (seesTx) and
// which of the groups viewer may name (seesGroupTx), read in one
// transaction, one statement for the accounts and one for the groups. An
// account is seen as seesTx sees it, whether or not it can sign in; the
// picker (People, VisiblePerson) additionally leaves out accounts that
// cannot sign in.
func (db *DB) SeenAmong(viewer User, users, groups []string) (seenUsers, seenGroups map[string]bool, err error) {
	seenUsers, seenGroups = map[string]bool{}, map[string]bool{}
	err = db.read(func(tx *sql.Tx) error {
		if len(users) > 0 {
			if err := scanSeen(tx, seenUsers, `SELECT j.value, ? OR `+seenOf("j.value")+`
				FROM json_each(?) j`, viewer.IsAdmin(), viewer.Username, idSet(users)); err != nil {
				return err
			}
		}
		if len(groups) > 0 {
			return scanSeen(tx, seenGroups, `SELECT j.value, `+seesGroupCond("j.value")+`
				FROM json_each(?) j`, viewer.IsAdmin(), viewer.Username, idSet(groups))
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return seenUsers, seenGroups, nil
}

// scanSeen runs query, whose rows are (name, seen), into into.
func scanSeen(tx *sql.Tx, into map[string]bool, query string, args ...any) error {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return err
	}
	return eachRow(rows, func() error {
		var name string
		var ok bool
		if err := rows.Scan(&name, &ok); err != nil {
			return err
		}
		into[name] = ok
		return nil
	})
}

// VisiblePerson answers the account name as viewer sees it, when it can
// sign in and viewer sees it. It is one statement whose visibility test
// runs on the name as given, whether or not an account holds it, so a name
// that is no account and an account viewer does not see do the same work
// and both answer the same ErrNotFound.
func (db *DB) VisiblePerson(viewer User, name string) (p Person, err error) {
	err = db.read(func(tx *sql.Tx) error { p, err = visiblePersonTx(tx, viewer, name, time.Now()); return err })
	return p, err
}

// visiblePersonTx is VisiblePerson inside the caller's transaction, judging
// whether the account can sign in at now.
func visiblePersonTx(tx *sql.Tx, viewer User, name string, now time.Time) (Person, error) {
	var p Person
	var seen bool
	var username sql.NullString
	err := tx.QueryRow(`SELECT v.seen, u.username, `+displayNameOf+`
		FROM (SELECT ? OR `+seenOf("?")+` AS seen) v
		LEFT JOIN users u ON u.username = ? AND `+activeCond,
		viewer.IsAdmin(), viewer.Username, name, name, toNS(now)).Scan(&seen, &username, &p.DisplayName)
	if err != nil {
		return Person{}, err
	}
	if !seen || !username.Valid {
		return Person{}, errNoPerson
	}
	p.Username = username.String
	return p, nil
}

// The accounts a viewer sees, as seenScope answers them.
const (
	seesNobody = iota
	seesMates  // the viewer's groupMates
	seesAll
)

// seenScope answers which accounts viewer sees, inside the caller's
// transaction: all of them for an administrator and while who sees whom is
// everyone, its groupMates while it is group, nobody otherwise. It is
// seenCond's answer for every account at once.
func seenScope(tx *sql.Tx, viewer User) (int, error) {
	if viewer.IsAdmin() {
		return seesAll, nil
	}
	mode, _, err := whoSeesWhomTx(tx)
	switch {
	case err != nil:
		return seesNobody, err
	case mode == WhoEveryone:
		return seesAll, nil
	case mode == WhoGroup:
		return seesMates, nil
	}
	return seesNobody, nil
}

// wordStart is true when the name column col, ignoring case, holds a word
// that starts with the argument it takes (lower case); words are separated by
// the ASCII space, so an argument with a space inside matches across words.
// A NULL name matches nothing.
func wordStart(col string) string {
	return `instr(' ' || hd_lower(` + col + `), ' ' || ?) > 0`
}

// accountNamed is true for the account u whose username starts with q or
// whose name, the one an administrator set or an identity's, has a word that
// does; its arguments are q four times.
var accountNamed = `(substr(u.username, 1, length(?)) = ? OR ` + wordStart("u.display_name") + `
	OR EXISTS (SELECT 1 FROM user_identities i WHERE i.username = u.username AND ` + wordStart("i.display_name") + `))`

// matesHead is how many of a group's members, the first by username, are
// its head in matesPeople.
const matesHead = 1000

// matesPeople is the statement People reads the accounts with while viewer
// sees its groupMates, and its arguments: the first limit, by username, of
// the mates other than viewer that can sign in at now and that q (lower
// case) names (accountNamed; every mate when q is empty), each with its name.
//
// Each of the viewer's matesGroups is a head, its first head members by
// username, and a tail, the rest: a range of the group's key from its cut,
// the member after the head. The heads, each mate once, are sorted together
// and tested in that order until limit of them pass; each tail is tested in
// order until limit of its members pass. Every mate is in a head or a tail,
// so the first limit of the two answers together are the first limit of
// all. A test reads the mate's users row and, when neither its username nor
// the administrator's name passes, its identities; names are read for the
// answer's rows alone. The work stops at the limit-th match: it grows with
// the mates tested before it, and with every mate, the heads' sort included,
// when fewer than limit match.
func matesPeople(viewer, q string, now int64, limit, head int) (string, []any) {
	// passes is the test of the mate u, and passArgs its arguments.
	passes, passArgs := activeCond, []any{now}
	if q != "" {
		passes += ` AND ` + accountNamed
		passArgs = append(passArgs, q, q, q, q)
	}
	args := append([]any{head, viewer, viewer}, passArgs...)
	args = append(append(append(args, limit, viewer), passArgs...), limit, limit)
	return `WITH mg AS MATERIALIZED (SELECT a.group_id AS id, (SELECT c.username FROM group_members c
			WHERE c.group_id = a.group_id ORDER BY c.username LIMIT 1 OFFSET ?) AS cut
			FROM ` + matesGroups + ` WHERE a.username = ?),
		heads AS (SELECT b.username AS n FROM mg CROSS JOIN group_members b ON b.group_id = mg.id WHERE mg.cut IS NULL
			UNION SELECT b.username FROM mg CROSS JOIN group_members b ON b.group_id = mg.id AND b.username < mg.cut
			ORDER BY 1)
		SELECT u.username, ` + displayNameOf + ` FROM (
			SELECT n FROM (SELECT h.n FROM heads h CROSS JOIN users u ON u.username = h.n
				WHERE h.n <> ? AND ` + passes + ` ORDER BY h.n LIMIT ?)
			UNION SELECT j.value FROM mg CROSS JOIN json_each((SELECT json_group_array(n) FROM (SELECT b.username AS n
				FROM group_members b CROSS JOIN users u ON u.username = b.username
				WHERE b.group_id = mg.id AND b.username >= mg.cut AND b.username <> ? AND ` + passes + `
				ORDER BY b.username LIMIT ?))) j
			WHERE mg.cut IS NOT NULL
			ORDER BY 1 LIMIT ?) s
		CROSS JOIN users u ON u.username = s.n ORDER BY s.n`, args
}

// peopleTx is People's accounts inside the caller's transaction, for q
// already in lower case and limit within peopleLimit, judging who can sign
// in at now; head is the size of each group's head (matesPeople).
func peopleTx(tx *sql.Tx, viewer User, q string, limit int, now time.Time, head int) ([]Person, error) {
	scope, err := seenScope(tx, viewer)
	if err != nil {
		return nil, err
	}
	ns := toNS(now)
	switch scope {
	case seesAll:
		return queryPeople(tx, `SELECT u.username, `+displayNameOf+` FROM users u
			WHERE u.username <> ? AND `+activeCond+` AND `+accountNamed+`
			ORDER BY u.username LIMIT ?`, viewer.Username, ns, q, q, q, q, limit)
	case seesMates:
		query, args := matesPeople(viewer.Username, q, ns, limit, head)
		return queryPeople(tx, query, args...)
	}
	return nil, nil
}

// People answers what viewer may pick, ignoring case: the accounts viewer
// sees that can sign in whose username starts with q or whose name (the
// company login's or the one an administrator set) has a word that does,
// never viewer itself, by username, and the groups viewer may grant to
// (seesGroupTx) whose name starts with q, Everyone first then by name; at
// most limit of each, and never more than 50. The accounts are read as
// seenScope says: every account, the viewer's groupMates alone
// (matesPeople), or none without a read.
func (db *DB) People(viewer User, q string, limit int) (people []Person, groups []Group, err error) {
	if limit <= 0 || limit > peopleLimit {
		limit = peopleLimit
	}
	q = strings.ToLower(strings.TrimSpace(q))
	err = db.read(func(tx *sql.Tx) error {
		people, err = peopleTx(tx, viewer, q, limit, time.Now(), matesHead)
		if err != nil {
			return err
		}
		groups, err = queryGroups(tx, `SELECT `+groupCols+` FROM groups g
			WHERE substr(g.name_fold, 1, length(?)) = ? AND `+groupNameable+
			groupOrder+` LIMIT ?`,
			q, q, viewer.IsAdmin(), viewer.Username, limit)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return people, groups, nil
}

// SeesAnyone reports whether viewer sees at least one other account that
// can sign in: for an administrator, whether the server has one. While
// viewer sees nobody (seenScope) it reads no account; while viewer sees its
// groupMates it reads them until the first that can sign in.
func (db *DB) SeesAnyone(viewer User) (ok bool, err error) {
	err = db.read(func(tx *sql.Tx) error {
		scope, err := seenScope(tx, viewer)
		if err != nil {
			return err
		}
		now := toNS(time.Now())
		switch scope {
		case seesAll:
			return tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM users u WHERE u.username <> ? AND `+activeCond+`)`,
				viewer.Username, now).Scan(&ok)
		case seesMates:
			return tx.QueryRow(`SELECT EXISTS (SELECT 1 `+groupMates+` AND b.username <> ?
				AND EXISTS (SELECT 1 FROM users u WHERE u.username = b.username AND `+activeCond+`))`,
				viewer.Username, viewer.Username, now).Scan(&ok)
		}
		return nil
	})
	return ok, err
}
