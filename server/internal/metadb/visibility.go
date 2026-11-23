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
// the accounts sharing an enabled group other than Everyone, or everyone.
// Each statement reads the setting itself, and a name the viewer does not see
// and a name that is no account go through the same statements.

// Person is an account as other people see it. DisplayName is the name its
// earliest-bound company login identity carries, "" when it has none.
type Person struct{ Username, DisplayName string }

// errNoPerson is the one answer for a name that is no account, an account
// the viewer does not see, and one that cannot sign in.
var errNoPerson = notFound("person")

// peopleLimit is the most people, and the most groups, People answers.
const peopleLimit = 50

// seenCond is true when the viewer named by its one argument sees the
// account %s names, the viewer not being an administrator: who sees whom is
// everyone, or it is group and the two share an enabled group other than
// Everyone.
const seenCond = `(` + whoEveryoneLive + ` OR (` + whoGroupLive + ` AND EXISTS (SELECT 1 FROM group_members a
	JOIN group_members b ON a.group_id = b.group_id
	JOIN groups g ON g.id = a.group_id AND g.enabled = 1 AND g.builtin IS NOT 'everyone'
	WHERE a.username = ? AND b.username = %s)))`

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

// displayNameOf is the display name of the account u, "" for none.
const displayNameOf = `coalesce((SELECT i.display_name FROM user_identities i WHERE i.username = u.username
	ORDER BY i.bound_at, i.provider_id LIMIT 1), '')`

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

// People answers what viewer may pick whose username, display name or group
// name starts with q, ignoring case: the accounts viewer sees that can sign
// in, never viewer itself, by username, and the groups viewer may grant to
// (seesGroupTx), Everyone first then by name; at most limit of each, and never
// more than 50.
func (db *DB) People(viewer User, q string, limit int) (people []Person, groups []Group, err error) {
	if limit <= 0 || limit > peopleLimit {
		limit = peopleLimit
	}
	q = strings.ToLower(strings.TrimSpace(q))
	err = db.read(func(tx *sql.Tx) error {
		people, err = queryPeople(tx, `SELECT u.username, `+displayNameOf+` FROM users u
			WHERE u.username <> ? AND `+activeCond+` AND (? OR `+seenOf("u.username")+`)
			AND (substr(u.username, 1, length(?)) = ? OR EXISTS (SELECT 1 FROM user_identities i
				WHERE i.username = u.username AND substr(hd_lower(i.display_name), 1, length(?)) = ?))
			ORDER BY u.username LIMIT ?`,
			viewer.Username, toNS(time.Now()), viewer.IsAdmin(), viewer.Username, q, q, q, q, limit)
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
// can sign in: for an administrator, whether the server has one.
func (db *DB) SeesAnyone(viewer User) (ok bool, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM users u
			WHERE u.username <> ? AND `+activeCond+` AND (? OR `+seenOf("u.username")+`))`,
			viewer.Username, toNS(time.Now()), viewer.IsAdmin(), viewer.Username).Scan(&ok)
	})
	return ok, err
}
