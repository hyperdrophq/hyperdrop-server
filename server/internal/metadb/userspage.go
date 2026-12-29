package metadb

import (
	"database/sql"
	"fmt"
	"strings"
	"unicode/utf8"
)

// The accounts list read a page at a time: the page, the number of accounts
// a search matches, the counts an admin screen shows for the whole server,
// and the group ids of a page's accounts. Each reads what one page needs and
// never every account's tokens, roots and codes.

const (
	// DefaultUsersLimit and MaxUsersLimit bound one page of accounts.
	DefaultUsersLimit = 100
	MaxUsersLimit     = 500
	// UsersQueryMax is the most characters a search of the accounts holds.
	UsersQueryMax = 64
)

// UsersQuery asks for one page of accounts by username. Q is the search, ""
// for every account; After is the previous page's Next, "" for the first
// page; Limit <= 0 is DefaultUsersLimit, capped at MaxUsersLimit.
type UsersQuery struct {
	Q, After string
	Limit    int
}

// UsersPage is one page of accounts in username order, the cursor of the
// page after it ("" when none follows) and how many accounts the search
// matches on every page together.
type UsersPage struct {
	Users []User
	Next  string
	Total int
}

// usersMatching selects how many accounts match the search ?1 (lower case)
// and, as name, the first ?3 of them after ?2 by username, one row per name
// and one row with a NULL name when the page is empty. An account matches
// when ?1 is part of its username, of the display name one of its company
// login identities carries or of the name an administrator set, ignoring
// case. It reads every username and every name once, from the users table
// and from user_identities_name, whatever the page.
const usersMatching = `WITH m(name) AS MATERIALIZED (
		SELECT username FROM users
			WHERE instr(username, ?1) > 0 OR instr(hd_lower(display_name), ?1) > 0
		UNION SELECT username FROM user_identities WHERE instr(hd_lower(display_name), ?1) > 0)
	SELECT c.n, p.name FROM (SELECT count(*) AS n FROM m) c
	LEFT JOIN (SELECT name FROM m WHERE name > ?2 ORDER BY name LIMIT ?3) p`

// usersAfter selects the first ?2 usernames after ?1, a range of the users
// table's key.
const usersAfter = `SELECT username FROM users WHERE username > ?1 ORDER BY username LIMIT ?2`

// FoldUsersQuery is a search as UsersPage matches it: trimmed and in lower
// case.
func FoldUsersQuery(q string) string { return strings.ToLower(strings.TrimSpace(q)) }

// UsersPage answers one page of the accounts, by username, the order Users
// answers them in, so a walk from page to page yields Users' sequence. With
// a search it answers the accounts whose username, the display name of
// one of their company login identities or the name an administrator set
// contains it, ignoring case and the
// spaces around it. Total counts every match, not the page's. An After that
// is no username and a search longer than UsersQueryMax characters are
// ErrBadRequest.
func (db *DB) UsersPage(q UsersQuery) (page UsersPage, err error) {
	if q.Limit <= 0 {
		q.Limit = DefaultUsersLimit
	}
	q.Limit = min(q.Limit, MaxUsersLimit)
	if q.After != "" && !ValidUsername(q.After) {
		return UsersPage{}, fmt.Errorf("%w: cursor", ErrBadRequest)
	}
	if utf8.RuneCountInString(q.Q) > UsersQueryMax {
		return UsersPage{}, fmt.Errorf("%w: search", ErrBadRequest)
	}
	search := FoldUsersQuery(q.Q)
	err = db.read(func(tx *sql.Tx) error {
		var names []string
		if search == "" {
			if err := tx.QueryRow(`SELECT count(*) FROM users`).Scan(&page.Total); err != nil {
				return err
			}
			if names, err = queryStrings(tx, usersAfter, q.After, q.Limit+1); err != nil {
				return err
			}
		} else {
			rows, err := tx.Query(usersMatching, search, q.After, q.Limit+1)
			if err != nil {
				return err
			}
			err = eachRow(rows, func() error {
				var name sql.NullString
				if err := rows.Scan(&page.Total, &name); err != nil {
					return err
				}
				if name.Valid {
					names = append(names, name.String)
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		if len(names) > q.Limit {
			names = names[:q.Limit]
			page.Next = names[q.Limit-1]
		}
		page.Users = make([]User, 0, len(names))
		for _, n := range names {
			u, err := scanUser(tx, n)
			if err != nil {
				return err
			}
			page.Users = append(page.Users, u)
		}
		return nil
	})
	if err != nil {
		return UsersPage{}, err
	}
	return page, nil
}

// UsersSummary counts the server's accounts: all of them, the
// administrators, and those that owe a second factor.
type UsersSummary struct {
	Accounts, Admins, WithoutTwoFactor int
}

// usersSummary counts every account, the administrators, and the accounts
// with no confirmed second factor (User.TwoFactorEnabled) that are not
// vouched for by a company login: bound to one, holding no password of
// their own and no administrator. Its arguments are the admin role and the
// password marker.
const usersSummary = `SELECT count(*), count(*) FILTER (WHERE u.role = ?1),
	count(*) FILTER (WHERE NOT (u.totp_secret IS NOT NULL AND u.totp_secret <> '' AND u.totp_confirmed_at IS NOT NULL)
		AND NOT (u.password_hash = ?2 AND u.role <> ?1
			AND EXISTS (SELECT 1 FROM user_identities i WHERE i.username = u.username)))
	FROM users u`

// UsersSummary answers the counts of the whole server in one pass over the
// accounts.
func (db *DB) UsersSummary() (s UsersSummary, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(usersSummary, RoleAdmin, ProviderPasswordMarker).Scan(&s.Accounts, &s.Admins, &s.WithoutTwoFactor)
	})
	return s, err
}

// clientVersions selects each client version a token reported, once, by
// stepping through tokens_client from one version to the next: its work
// grows with the number of versions, not of tokens.
const clientVersions = `WITH RECURSIVE v(x) AS (
		SELECT min(client_version) FROM tokens
		UNION ALL
		SELECT (SELECT min(client_version) FROM tokens WHERE client_version > v.x) FROM v WHERE v.x IS NOT NULL)
	SELECT x FROM v WHERE x IS NOT NULL AND x <> ''`

// accountsOnClients counts the accounts holding a token that reported one of
// the versions in the JSON array that is its argument.
const accountsOnClients = `SELECT count(DISTINCT username) FROM tokens
	WHERE client_version IN (SELECT value FROM json_each(?))`

// AccountsOnClients counts the accounts with a token that reported a client
// version chosen answers true for. It asks chosen once per distinct version
// and reads only the tokens of the chosen ones.
func (db *DB) AccountsOnClients(chosen func(version string) bool) (n int, err error) {
	err = db.read(func(tx *sql.Tx) error {
		versions, err := queryStrings(tx, clientVersions)
		if err != nil {
			return err
		}
		var picked []string
		for _, v := range versions {
			if chosen(v) {
				picked = append(picked, v)
			}
		}
		if len(picked) == 0 {
			return nil
		}
		return tx.QueryRow(accountsOnClients, idSet(picked)).Scan(&n)
	})
	return n, err
}

// groupIDsOf selects the group ids of the accounts in the JSON array that is
// its argument.
const groupIDsOf = `SELECT username, group_id FROM group_members
	WHERE username IN (SELECT value FROM json_each(?)) ORDER BY username, group_id`

// GroupIDsOf answers the named accounts' group ids, sorted, for those that
// belong to any group: GroupIDsByAccount for these accounts alone.
func (db *DB) GroupIDsOf(names []string) (out map[string][]string, err error) {
	out = map[string][]string{}
	if len(names) == 0 {
		return out, nil
	}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(groupIDsOf, idSet(names))
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var u, g string
			if err := rows.Scan(&u, &g); err != nil {
				return err
			}
			out[u] = append(out[u], g)
			return nil
		})
	})
	return out, err
}
