package metadb

import (
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Identity binds an account to one person at a company login: the provider's
// stable subject for them, with the email and name the provider last gave.
// LastCheck is the provider's last answer about the person's membership and
// LastCheckAt when it came; nil = never checked.
type Identity struct {
	ProviderID, Subject, Username, Email, DisplayName string
	BoundAt                                           time.Time
	LastCheckAt                                       *time.Time
	LastCheck                                         string
}

const identityCols = `provider_id, subject, username, email, display_name, bound_at, last_check_at, last_check`

// qualified prefixes each column of the comma-separated list cols with the
// table alias.
func qualified(alias, cols string) string {
	parts := strings.Split(cols, ", ")
	for i, c := range parts {
		parts[i] = alias + "." + c
	}
	return strings.Join(parts, ", ")
}

// scanIdentity reads one row of identityCols, then any columns after them
// into extra.
func scanIdentity(row interface{ Scan(...any) error }, extra ...any) (Identity, error) {
	var id Identity
	var email, name, check sql.NullString
	var bound int64
	var checked sql.NullInt64
	dest := append([]any{&id.ProviderID, &id.Subject, &id.Username, &email, &name, &bound, &checked, &check}, extra...)
	if err := row.Scan(dest...); err != nil {
		return Identity{}, err
	}
	id.Email, id.DisplayName, id.LastCheck = email.String, name.String, check.String
	id.BoundAt, id.LastCheckAt = fromNS(bound), fromNSPtr(checked)
	return id, nil
}

// identityWhere reads the one identity the condition selects, or answers
// ErrNoSuchIdentity.
func identityWhere(tx *sql.Tx, where string, args ...any) (Identity, error) {
	id, err := scanIdentity(tx.QueryRow(`SELECT `+identityCols+` FROM user_identities WHERE `+where, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return Identity{}, ErrNoSuchIdentity
	}
	return id, err
}

// IdentityBySubject answers the identity the provider's subject is bound as,
// or ErrNoSuchIdentity.
func (db *DB) IdentityBySubject(providerID, subject string) (id Identity, err error) {
	err = db.read(func(tx *sql.Tx) error {
		id, err = identityWhere(tx, `provider_id = ? AND subject = ?`, providerID, subject)
		return err
	})
	return id, err
}

// IdentityOf answers the account's identity, the earliest bound when it has
// several, or ErrNoSuchIdentity.
func (db *DB) IdentityOf(username string) (id Identity, err error) {
	err = db.read(func(tx *sql.Tx) error {
		id, err = identityWhere(tx, `username = ? ORDER BY bound_at, provider_id LIMIT 1`, username)
		return err
	})
	return id, err
}

// DisplayNameOf answers the name of the account: its earliest bound
// identity's display name when that is not empty, else the name an
// administrator gave it, else "" (also for a name that is no account).
func (db *DB) DisplayNameOf(username string) (string, error) {
	names, err := db.DisplayNames([]string{username})
	return names[username], err
}

// DisplayNames answers the name of each account of names, as DisplayNameOf
// does, keyed by username, in one statement; "" for an account with no name
// and for a name that is no account.
func (db *DB) DisplayNames(names []string) (out map[string]string, err error) {
	out = map[string]string{}
	if len(names) == 0 {
		return out, nil
	}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT j.value, `+nameOfAccount("j.value", "(SELECT x.display_name FROM users x WHERE x.username = j.value)")+
			` FROM json_each(?) j`, idSet(names))
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var name, display string
			if err := rows.Scan(&name, &display); err != nil {
				return err
			}
			out[name] = display
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// IdentityNames answers, for each account of names that has a bound
// identity, the display name of its earliest identity, keyed by username, in
// one statement. An account with no identity is absent from the answer, so
// presence means "bound"; an identity whose name is empty answers "".
func (db *DB) IdentityNames(names []string) (out map[string]string, err error) {
	out = map[string]string{}
	if len(names) == 0 {
		return out, nil
	}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT j.value, coalesce(`+identityNameOf("j.value")+`, '') FROM json_each(?) j
			WHERE EXISTS (SELECT 1 FROM user_identities e WHERE e.username = j.value)`, idSet(names))
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var name, display string
			if err := rows.Scan(&name, &display); err != nil {
				return err
			}
			out[name] = display
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AccountIdentity is an identity with the kind and label of its provider.
type AccountIdentity struct {
	Identity
	Kind, Label string
}

// AccountIdentities answers the identities of the named accounts, or of
// every account when none is named, with their providers' kinds and labels,
// keyed by username, each account's earliest bound first. It reads them in
// one query, so a list of accounts costs one read for all of them. A volume
// opened as is that predates the identities table answers none.
func (db *DB) AccountIdentities(names ...string) (out map[string][]AccountIdentity, err error) {
	query := `SELECT ` + qualified("i", identityCols) + `, p.kind, p.label
		FROM user_identities i JOIN login_providers p ON p.id = i.provider_id`
	args := make([]any, len(names))
	if len(names) > 0 {
		query += ` WHERE i.username IN (?` + strings.Repeat(`, ?`, len(names)-1) + `)`
		for i, n := range names {
			args[i] = n
		}
	}
	query += ` ORDER BY i.username, i.bound_at, i.provider_id`
	out = map[string][]AccountIdentity{}
	err = db.read(func(tx *sql.Tx) error {
		if has, err := tableExists(tx, "user_identities"); err != nil || !has {
			return err
		}
		rows, err := tx.Query(query, args...)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var a AccountIdentity
			id, err := scanIdentity(rows, &a.Kind, &a.Label)
			if err != nil {
				return err
			}
			a.Identity = id
			out[id.Username] = append(out[id.Username], a)
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// BindIdentity binds an existing account (ErrUserNotFound) that can sign in
// at now (ErrInactive when it is suspended or expired, ErrSignInOff when its
// sign-in is off, read in the binding transaction) to the subject at the
// provider (ErrNoSuchProvider), stamped now. It answers ErrIdentityTaken
// when the subject is bound to another account or the account is bound to
// another subject of the provider; binding the same subject to the same
// account again changes nothing. With dropPassword a non-administrator's
// password hash becomes ProviderPasswordMarker when the provider is on, read
// in the binding's transaction: bound while it is off, the account keeps the
// password until turning the provider on drops it (SetProviderEnabled). An
// administrator keeps its password. The account's tokens and sessions stay
// signed in; when the bind drops the password and limited answers that the
// login's sign-ins end on a schedule, asked of the login as the binding's
// transaction reads it (LimitedBy), each of them is given an end in the same
// transaction (writeMarkerTx), so every sign-in of an account holding the
// marker ends. A bind that keeps the password changes none of them. An id carrying a membership answer
// (LastCheckAt set) is bound with it. The person's pick at the provider, if
// any, is deleted in the same transaction (deletePick): a bound person is
// nobody's pick. While the login's directory is active, the account joins
// the HyperDrop groups of the pushed groups the subject's row is a member
// of, in the same transaction (keepSubjectGroupsTx).
func (db *DB) BindIdentity(id Identity, dropPassword bool, limited LimitedBy, now time.Time) error {
	_, err := db.BindIdentityGroups(id, dropPassword, limited, now)
	return err
}

// BindIdentityGroups is BindIdentity answering the changes the bind made to
// the HyperDrop groups, which wake the change watchers.
func (db *DB) BindIdentityGroups(id Identity, dropPassword bool, limited LimitedBy, now time.Time) (groups []SCIMGroupChange, err error) {
	err = db.write(func(tx *sql.Tx) (err error) {
		groups, err = bindIdentityTx(tx, id, dropPassword, limited, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(groups) > 0 {
		db.notify()
	}
	return groups, nil
}

// bindIdentityTx is BindIdentity inside the caller's transaction, answering
// the changes the bind made to the HyperDrop groups.
func bindIdentityTx(tx *sql.Tx, id Identity, dropPassword bool, limited LimitedBy, now time.Time) (groups []SCIMGroupChange, err error) {
	u, err := scanUser(tx, id.Username)
	if err != nil {
		return nil, err
	}
	if !u.Active(now) {
		return nil, ErrInactive
	}
	if u.SignInOffAt != nil {
		return nil, ErrSignInOff
	}
	if err := providerExists(tx, id.ProviderID); err != nil {
		return nil, err
	}
	held, err := identityWhere(tx, `provider_id = ? AND subject = ?`, id.ProviderID, id.Subject)
	switch {
	case err == nil && held.Username == id.Username:
		return nil, deletePick(tx, id.ProviderID, id.Subject)
	case err == nil:
		return nil, ErrIdentityTaken
	case !errors.Is(err, ErrNoSuchIdentity):
		return nil, err
	}
	if _, err := identityWhere(tx, `provider_id = ? AND username = ?`, id.ProviderID, id.Username); err == nil {
		return nil, ErrIdentityTaken
	} else if !errors.Is(err, ErrNoSuchIdentity) {
		return nil, err
	}
	if err := insertIdentity(tx, id, now); err != nil {
		return nil, err
	}
	if err := deletePick(tx, id.ProviderID, id.Subject); err != nil {
		return nil, err
	}
	if groups, err = keepSubjectGroupsTx(tx, id.ProviderID, id.Subject, now); err != nil {
		return nil, err
	}
	if !dropPassword || u.IsAdmin() {
		return groups, nil
	}
	var on bool
	if err := tx.QueryRow(`SELECT enabled FROM login_providers WHERE id = ?`, id.ProviderID).Scan(&on); err != nil || !on {
		return groups, err
	}
	ends, err := limitedTx(tx, id.ProviderID, limited)
	if err != nil {
		return nil, err
	}
	return groups, writeMarkerTx(tx, id.Username, ends, now)
}

// deletePick deletes the pick of subject at the provider, if any. Runs
// inside tx.
func deletePick(tx *sql.Tx, providerID, subject string) error {
	_, err := tx.Exec(`DELETE FROM login_picks WHERE provider_id = ? AND subject = ?`, providerID, subject)
	return err
}

// insertIdentity stores the identity id bound at now, with its membership
// answer when id carries one (LastCheckAt set): a sign-in that asked the
// directory records the member answer in the binding's transaction.
func insertIdentity(tx *sql.Tx, id Identity, now time.Time) error {
	var check any
	if id.LastCheckAt != nil {
		check = id.LastCheck
	}
	_, err := tx.Exec(`INSERT INTO user_identities(provider_id, subject, username, email, display_name, bound_at,
		last_check_at, last_check) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`, id.ProviderID, id.Subject, id.Username,
		nullIfEmpty(id.Email), nullIfEmpty(id.DisplayName), toNS(now), toNSPtr(id.LastCheckAt), check)
	return err
}

// UnbindIdentity removes the account's identities and signs out what the
// login signed in, in one transaction, or answers ErrNoSuchIdentity. An
// account holding the marker loses every token and web session; an account
// with a password of its own loses only the sign-ins the company login made
// (sign_in_method 'provider'). When a token ends, every share the account
// reaches through a grant has its grant generation bumped. A non-administrator holding the marker then
// has no way to sign in until an administrator invites it. At each login,
// whatever the state of its directory, the account leaves the HyperDrop
// groups of the pushed groups its subject's row is a member of, in the same
// transaction (leaveSubjectGroupsTx), and with them the shares those groups
// are granted.
func (db *DB) UnbindIdentity(username string, now time.Time) error {
	_, err := db.UnbindIdentityGroups(username, now)
	return err
}

// UnbindIdentityGroups is UnbindIdentity answering the changes the unbind
// made to the HyperDrop groups, which wake the change watchers.
func (db *DB) UnbindIdentityGroups(username string, now time.Time) (groups []SCIMGroupChange, err error) {
	err = db.write(func(tx *sql.Tx) (err error) {
		groups, err = unbindIdentityTx(tx, username, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(groups) > 0 {
		db.notify()
	}
	return groups, nil
}

// unbindIdentityTx is UnbindIdentity inside the caller's transaction,
// answering the changes the unbind made to the HyperDrop groups, login by
// login.
func unbindIdentityTx(tx *sql.Tx, username string, now time.Time) (groups []SCIMGroupChange, err error) {
	type bound struct{ providerID, subject string }
	var ids []bound
	rows, err := tx.Query(`SELECT provider_id, subject FROM user_identities WHERE username = ? ORDER BY provider_id`, username)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var b bound
		if err := rows.Scan(&b.providerID, &b.subject); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, b)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, ErrNoSuchIdentity
	}
	if _, err := tx.Exec(`DELETE FROM user_identities WHERE username = ?`, username); err != nil {
		return nil, err
	}
	for _, b := range ids {
		changes, err := leaveSubjectGroupsTx(tx, b.providerID, b.subject, username, now)
		if err != nil {
			return nil, err
		}
		groups = append(groups, changes...)
	}
	return groups, endUnboundSignInsTx(tx, username)
}

// endUnboundSignInsTx signs out what company logins signed in for an account
// no longer bound to them: every token and web session when it holds the
// marker, else only the sign-ins a company login made (sign_in_method
// 'provider'); a grant cookie dies with its session. Runs inside tx.
func endUnboundSignInsTx(tx *sql.Tx, username string) error {
	const ends = `username = ?1 AND (sign_in_method IS ?2
		OR EXISTS (SELECT 1 FROM users u WHERE u.username = ?1 AND u.password_hash = ?3))`
	var held bool
	if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM tokens WHERE `+ends+`)`, username, SignInMethodProvider,
		ProviderPasswordMarker).Scan(&held); err != nil || !held {
		return err
	}
	_, err := tx.Exec(`DELETE FROM tokens WHERE `+ends, username, SignInMethodProvider, ProviderPasswordMarker)
	return err
}

// unbindSubjectTx removes the identity of subject at the login providerID
// and answers the account it bound, or ErrNoSuchIdentity. The account's
// identities at other logins stay. When it is bound at no other login it is
// signed out as UnbindIdentity signs out (every token of an account holding
// the marker, else the sign-ins a company login made, with a bump of the
// grant generations it reaches); while another login still vouches for it,
// its sign-ins stay, since a sign-in does not record which login made it.
// Whatever the state of the login's directory, the account leaves the
// HyperDrop groups of the pushed groups a row holding subject is a member of
// (leaveSubjectGroupsTx), whose changes it answers too. Runs inside tx.
func unbindSubjectTx(tx *sql.Tx, providerID, subject string, now time.Time) (string, []SCIMGroupChange, error) {
	id, err := identityWhere(tx, `provider_id = ? AND subject = ?`, providerID, subject)
	if err != nil {
		return "", nil, err
	}
	if _, err := tx.Exec(`DELETE FROM user_identities WHERE provider_id = ? AND subject = ?`, providerID, subject); err != nil {
		return "", nil, err
	}
	groups, err := leaveSubjectGroupsTx(tx, providerID, subject, id.Username, now)
	if err != nil {
		return "", nil, err
	}
	var elsewhere bool
	if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM user_identities WHERE username = ?)`, id.Username).Scan(&elsewhere); err != nil {
		return "", nil, err
	}
	if elsewhere {
		return id.Username, groups, nil
	}
	return id.Username, groups, endUnboundSignInsTx(tx, id.Username)
}

// RecordCheck stores the provider's answer about the subject's membership,
// stamped now, or answers ErrNoSuchIdentity. With revoke it also signs the
// bound account out as recordCheckTx does, in the same transaction; the
// account stays active, so its share links keep serving and its grants stay.
func (db *DB) RecordCheck(providerID, subject, status string, revoke bool, now time.Time) error {
	_, err := db.RecordCheckEnded(providerID, subject, status, revoke, now)
	return err
}

// RecordCheckEnded is RecordCheck answering also whether the answer ended
// anything (recordCheckTx's ended), so a caller counts the people it signed
// out rather than every leaver it was told about.
func (db *DB) RecordCheckEnded(providerID, subject, status string, revoke bool, now time.Time) (ended bool, err error) {
	err = db.write(func(tx *sql.Tx) error {
		ended, err = recordCheckTx(tx, providerID, subject, status, revoke, now)
		return err
	})
	return ended, err
}

// recordCheckTx is RecordCheck inside the caller's transaction, the one
// place a membership answer is stored and a leaver signed out: RecordCheck,
// RecordChecks and a SCIM directory's writes (pushCheckTx) all run it. An
// answer read before the one recorded (now before the identity's
// last_check_at) changes nothing; any other is stored. With revoke it
// ends what the login gave the account (endedByAnswer): every token and web
// session of an ordinary account, and of an administrator only the sign-ins
// the company login made, the devices and browsers those approved included,
// since an administrator keeps a password to get in without the login. When
// there is any such row it deletes them, ending the grant cookies of those
// sessions, and answers true; with none there is nothing to end, so
// nothing more is written and it answers false (a grant cookie dies with
// its session, so no cookie is left to end either). Passwords, roles,
// shares and grants are left as they are.
func recordCheckTx(tx *sql.Tx, providerID, subject, status string, revoke bool, now time.Time) (ended bool, err error) {
	id, err := identityWhere(tx, `provider_id = ? AND subject = ?`, providerID, subject)
	if err != nil {
		return false, err
	}
	// An answer read before the one recorded changes nothing: the newer
	// one (a sign-in that asked the directory meanwhile) stands, with the
	// sign-in it let in.
	if id.LastCheckAt != nil && id.LastCheckAt.After(now) {
		return false, nil
	}
	if _, err := tx.Exec(`UPDATE user_identities SET last_check = ?, last_check_at = ? WHERE provider_id = ? AND subject = ?`,
		status, toNS(now), providerID, subject); err != nil {
		return false, err
	}
	if !revoke {
		return false, nil
	}
	ends := `username = ?1 AND ` + endedByAnswer("?1", "?2", "?3", "?4")
	args := []any{id.Username, RoleAdmin, ProviderPasswordMarker, SignInMethodProvider}
	var held bool
	if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM tokens WHERE `+ends+`)`, args...).Scan(&held); err != nil {
		return false, err
	}
	if !held {
		return false, nil
	}
	if _, err := tx.Exec(`DELETE FROM tokens WHERE `+ends, args...); err != nil {
		return false, err
	}
	return true, nil
}

// endedByAnswer is the condition a tokens row (its columns unqualified)
// meets when a non-member answer about its account ends it: every row of an
// ordinary account, and of an administrator only the sign-ins the company
// login made, as madeByLogin counts them for the account: every row when it
// holds the password marker; otherwise the rows the login signed in and
// every row one of those approved (via_token), followed transitively. An
// administrator's password sign-ins, and what they approved, stay. user is
// the SQL expression naming the account (a column or a numbered parameter,
// since it appears more than once); admin, marker and provider are the
// parameters bound to RoleAdmin, ProviderPasswordMarker and
// SignInMethodProvider, appearing in the text once each and in that order.
// recordCheckTx deletes by it, and SignedInSubjects, DueForCheck and
// SCIMPreview read by it, so they never disagree.
func endedByAnswer(user, admin, marker, provider string) string {
	return `(NOT EXISTS (SELECT 1 FROM users u WHERE u.username = ` + user + ` AND u.role = ` + admin +
		` AND u.password_hash <> ` + marker + `) OR id IN (WITH RECURSIVE ended(id) AS (
			SELECT p.id FROM tokens p WHERE p.username = ` + user + ` AND p.sign_in_method IS ` + provider + `
			UNION SELECT c.id FROM tokens c JOIN ended e ON c.via_token = e.id WHERE c.username = ` + user + `)
		SELECT id FROM ended))`
}

// stampProviderSession marks the web session raw as one the company login
// signed in. Runs inside tx.
func stampProviderSession(tx *sql.Tx, raw string) error {
	_, err := tx.Exec(`UPDATE tokens SET sign_in_method = ? WHERE sha256 = ?`, SignInMethodProvider, WebSessionHash(raw))
	return err
}

// DueForCheck answers up to limit of the provider's identities never checked
// or last checked before olderThan, never checked first and then oldest
// check first, of accounts holding, at the time of the call, a token row a
// non-member answer would end (endedByAnswer: any row of an ordinary
// account, an administrator's only one the company login made) that
// still lets someone in: a device token, or a web session before its idle
// and absolute limits. An account holding no such row, an administrator
// signed in by password alone included, is not checked.
func (db *DB) DueForCheck(providerID string, olderThan time.Time, limit int) (out []Identity, err error) {
	now := toNS(time.Now())
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT `+identityCols+` FROM user_identities i
			WHERE provider_id = ? AND (last_check_at IS NULL OR last_check_at < ?)
			AND EXISTS (SELECT 1 FROM tokens t WHERE t.username = i.username
				AND (coalesce(t.kind, '') <> ? OR (t.idle_until > ? AND t.expires_at > ?))
				AND `+endedByAnswer("i.username", "?", "?", "?")+`)
			ORDER BY last_check_at, subject LIMIT ?`, providerID, toNS(olderThan), TokenKindWeb, now, now,
			RoleAdmin, ProviderPasswordMarker, SignInMethodProvider, limit)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			id, err := scanIdentity(rows)
			if err != nil {
				return err
			}
			out = append(out, id)
			return nil
		})
	})
	return out, err
}

// ProbeCandidates answers up to limit of the provider's identities whose
// subject is not in skip: the ones whose last answer was a member first,
// most recently checked first, then the rest, most recently checked first
// and never-checked last. A recheck asks about them to tell whether the
// provider's directory finds anyone at all.
func (db *DB) ProbeCandidates(providerID string, skip []string, limit int) (out []Identity, err error) {
	if limit <= 0 {
		return nil, nil
	}
	skipped := make(map[string]bool, len(skip))
	for _, s := range skip {
		skipped[s] = true
	}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT `+identityCols+` FROM user_identities WHERE provider_id = ?
			ORDER BY coalesce(last_check = 'member', 0) DESC, last_check_at IS NULL, last_check_at DESC, subject
			LIMIT ?`, providerID, limit+len(skipped))
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			id, err := scanIdentity(rows)
			if err != nil {
				return err
			}
			if !skipped[id.Subject] && len(out) < limit {
				out = append(out, id)
			}
			return nil
		})
	})
	return out, err
}

// IdentitySignIn is a sign-in a company login vouched for, finishing on the
// account the provider's subject is bound to.
type IdentitySignIn struct {
	ProviderID, Subject, Username string
	// StartID names the start parked at "code" this sign-in spends; "" for
	// none.
	StartID string
	// Code is the account's second factor: an authenticator code or a
	// recovery code; "" when the sign-in carries none.
	Code  string
	Label string
	Keep  bool
	// Limited says whether the session it mints is held to the limits of a
	// sign-in that ends on a schedule (sessionlimit.go), asked in the mint's
	// transaction.
	Limited LimitedBy
}

// MintWebSessionForIdentity mints a web session for s and answers the
// account and the session's raw value, in one write transaction that
// checks, in order: the provider is on and ready (providerReady:
// ErrProviderNotReady, so a login turned off while a sign-in was under way
// signs nobody in after it signed its accounts out); the subject is still
// bound to s.Username at the provider (ErrNoAccess); the login's pushed
// directory, when it is active, assigns the person (ErrNotAssigned); the
// account can sign in (ErrInactive when it is
// suspended or expired, ErrSignInOff when its sign-in is off); its second
// factor, when it has one, accepts s.Code (ErrTOTPRequired, ErrTOTPInvalid);
// and, with s.StartID set, that start still exists, deleted here before the
// session is minted (ErrLoginExpired). Any refusal leaves everything as it
// was, so a wrong code keeps the start for another try and a recovery code
// sent with a start already spent stays unspent. The session's
// sign_in_method is SignInMethodProvider, and it is limited when s.Limited
// answers so of the login as this transaction reads it (sessionlimit.go).
func (db *DB) MintWebSessionForIdentity(s IdentitySignIn, now time.Time) (u User, raw string, err error) {
	err = db.write(func(tx *sql.Tx) error {
		if err := providerReady(tx, s.ProviderID); err != nil {
			return err
		}
		if _, err := db.identitySignInTx(tx, s, now); err != nil {
			return err
		}
		if s.StartID != "" {
			if err := deleteLoginStart(tx, s.StartID); err != nil {
				return err
			}
		}
		limited, err := limitedTx(tx, s.ProviderID, s.Limited)
		if err != nil {
			return err
		}
		if raw, err = mintWebSessionTx(tx, s.Username, s.Label, s.Keep, webEnd{Limited: limited}, now, now); err != nil {
			return err
		}
		if err := stampProviderSession(tx, raw); err != nil {
			return err
		}
		u, err = scanUser(tx, s.Username)
		return err
	})
	if err != nil {
		return User{}, "", err
	}
	return u, raw, nil
}

// identitySignInTx checks s inside tx and answers the account: the subject
// is still bound to s.Username at the provider (ErrNoAccess), the login's
// pushed directory, when it is active, assigns the person
// (pushedAssignedTx: ErrNotAssigned), the account can sign in (ErrInactive,
// ErrSignInOff), and its second factor, when it has one, accepts s.Code
// (ErrTOTPRequired, ErrTOTPInvalid), in that order.
func (db *DB) identitySignInTx(tx *sql.Tx, s IdentitySignIn, now time.Time) (User, error) {
	id, err := identityWhere(tx, `provider_id = ? AND subject = ?`, s.ProviderID, s.Subject)
	if errors.Is(err, ErrNoSuchIdentity) || (err == nil && id.Username != s.Username) {
		return User{}, ErrNoAccess
	}
	if err != nil {
		return User{}, err
	}
	if err := pushedAssignedTx(tx, s.ProviderID, s.Subject); err != nil {
		return User{}, err
	}
	u, err := scanUser(tx, s.Username)
	if err != nil {
		return User{}, err
	}
	if !u.Active(now) {
		return User{}, ErrInactive
	}
	if u.SignInOffAt != nil {
		return User{}, ErrSignInOff
	}
	if err := db.checkSecondFactor(tx, &u, s.Code, now); err != nil {
		return User{}, err
	}
	return u, nil
}

// PassDeviceCode is the second factor of an app's sign-in parked at "code":
// it checks s as MintWebSessionForIdentity checks a sign-in, in the same
// order and with the same answers (the binding, ErrNoAccess; the pushed
// directory, ErrNotAssigned; the account,
// ErrInactive and ErrSignInOff; its second factor, ErrTOTPRequired and
// ErrTOTPInvalid), and instead of minting a session moves the start
// s.StartID on to "device" for s.Username, stamped parked at now and keeping
// its state and expiry, in the same transaction. Only a start of purpose
// "device" parked at "code" and live at now moves (ErrLoginExpired
// otherwise). Any refusal leaves everything as it was: a wrong code keeps
// the start at "code", and a code sent for a start that does not move stays
// unspent. It answers the account; nothing is minted.
func (db *DB) PassDeviceCode(s IdentitySignIn, now time.Time) (u User, err error) {
	err = db.write(func(tx *sql.Tx) error {
		if u, err = db.identitySignInTx(tx, s, now); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE login_starts SET next_step = 'device', username = ?, created_at = ?
			WHERE id = ? AND purpose = 'device' AND next_step = 'code' AND expires_at > ?`,
			s.Username, toNS(now), s.StartID, toNS(now))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrLoginExpired
		}
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return u, nil
}

// NewBoundAccount is an account CreateBoundAccount makes for a person a
// company login vouched for.
type NewBoundAccount struct {
	ProviderID string
	Identity   Identity       // Subject, Email and DisplayName; the rest is filled in
	QuotaBytes int64          // 0 = no limit
	PickKey    string         // the pick's subject when created from a pick; "" otherwise
	Session    *NewWebSession // nil: no web session is minted
}

// NewWebSession is the web session CreateBoundAccount mints with the account;
// Limited says whether it is held to the limits of a sign-in that ends on a
// schedule (sessionlimit.go), asked in the mint's transaction.
type NewWebSession struct {
	Label   string
	Keep    bool
	Limited LimitedBy
}

// CreateBoundAccount creates an account for a person the provider vouched
// for, bound to their identity, in one write transaction:
//
//   - the provider is on and ready (providerReady: ErrNoSuchProvider for
//     one that is not stored, ErrProviderNotReady otherwise);
//   - the login's pushed directory, when it is active, assigns the person
//     (pushedAssignedTx: ErrNotAssigned);
//   - the identity must not exist yet (ErrIdentityTaken, which the caller
//     answers by signing in to the account it is bound to);
//   - with PickKey set, that pick must still exist (ErrNoAccess); either
//     way the person's pick, if any, is deleted (deletePick);
//   - the username is UsernameFrom the identity's name and email, with "-2",
//     "-3"… appended to the first free one (the base cut so the whole stays
//     within 32 characters);
//   - the account is a user with the quota, holding ProviderPasswordMarker;
//   - the account joins the provider's default groups (joinDefaultGroups);
//   - with Session set, a web session marked SignInMethodProvider, limited
//     when Session.Limited answers so of the login as this transaction
//     reads it, is minted and its raw value answered (""
//     otherwise);
//   - while the login's pushed directory is active, the account joins the
//     HyperDrop groups of the pushed groups the person's row is a member of
//     (keepSubjectGroupsTx).
//
// Two finishes of one sign-in serialize on the write transaction, so exactly
// one creates the account.
func (db *DB) CreateBoundAccount(a NewBoundAccount, now time.Time) (u User, rawSession string, err error) {
	u, rawSession, _, err = db.CreateBoundAccountGroups(a, now)
	return u, rawSession, err
}

// CreateBoundAccountGroups is CreateBoundAccount answering the changes it
// made to the HyperDrop groups, which wake the change watchers.
func (db *DB) CreateBoundAccountGroups(a NewBoundAccount, now time.Time) (u User, rawSession string, groups []SCIMGroupChange, err error) {
	err = db.write(func(tx *sql.Tx) error {
		if err := providerExists(tx, a.ProviderID); err != nil {
			return err
		}
		if err := providerReady(tx, a.ProviderID); err != nil {
			return err
		}
		if err := pushedAssignedTx(tx, a.ProviderID, a.Identity.Subject); err != nil {
			return err
		}
		u, rawSession, err = createBoundAccountTx(tx, a, UsernameFrom(a.Identity.DisplayName, a.Identity.Email), now)
		if err != nil {
			return err
		}
		groups, err = keepSubjectGroupsTx(tx, a.ProviderID, a.Identity.Subject, now)
		return err
	})
	if err != nil {
		return User{}, "", nil, err
	}
	if len(groups) > 0 {
		db.notify()
	}
	return u, rawSession, groups, nil
}

// createBoundAccountTx is CreateBoundAccount inside the caller's
// transaction, with neither of its checks of the provider: the identity must
// not exist yet (ErrIdentityTaken), the pick it names must (ErrNoAccess), and
// the account is named freeUsername(base). The provider must be stored. A
// login that is off or not ready still gets the account, so the caller
// decides whether the login's state matters.
func createBoundAccountTx(tx *sql.Tx, a NewBoundAccount, base string, now time.Time) (u User, rawSession string, err error) {
	if _, err := identityWhere(tx, `provider_id = ? AND subject = ?`, a.ProviderID, a.Identity.Subject); err == nil {
		return User{}, "", ErrIdentityTaken
	} else if !errors.Is(err, ErrNoSuchIdentity) {
		return User{}, "", err
	}
	if a.PickKey != "" {
		res, err := tx.Exec(`DELETE FROM login_picks WHERE provider_id = ? AND subject = ?`, a.ProviderID, a.PickKey)
		if err != nil {
			return User{}, "", err
		}
		if n, err := res.RowsAffected(); err != nil {
			return User{}, "", err
		} else if n == 0 {
			return User{}, "", ErrNoAccess
		}
	}
	if a.PickKey != a.Identity.Subject {
		if err := deletePick(tx, a.ProviderID, a.Identity.Subject); err != nil {
			return User{}, "", err
		}
	}
	name, err := freeUsername(tx, base)
	if err != nil {
		return User{}, "", err
	}
	quota := a.QuotaBytes
	if _, err := insertUser(tx, name, ProviderPasswordMarker, RoleUser, Settings{QuotaBytes: &quota}); err != nil {
		return User{}, "", err
	}
	id := a.Identity
	id.ProviderID, id.Username = a.ProviderID, name
	if err := insertIdentity(tx, id, now); err != nil {
		return User{}, "", err
	}
	groups, err := providerDefaultGroupsTx(tx, a.ProviderID)
	if err != nil {
		return User{}, "", err
	}
	if err := joinDefaultGroups(tx, name, groups, now); err != nil {
		return User{}, "", err
	}
	if a.Session != nil {
		limited, err := limitedTx(tx, a.ProviderID, a.Session.Limited)
		if err != nil {
			return User{}, "", err
		}
		if rawSession, err = mintWebSessionTx(tx, name, a.Session.Label, a.Session.Keep, webEnd{Limited: limited}, now, now); err != nil {
			return User{}, "", err
		}
		if err := stampProviderSession(tx, rawSession); err != nil {
			return User{}, "", err
		}
	}
	u, err = scanUser(tx, name)
	return u, rawSession, err
}

// freeUsername answers base, or the first of base-2 … base-20 no account
// holds, else base with a random suffix of six hex digits (firstFree),
// cutting base so the name stays within usernameMax.
func freeUsername(tx *sql.Tx, base string) (string, error) {
	suffixed := func(suffix string) string {
		name := base
		if len(name) > usernameMax-len(suffix) {
			name = name[:usernameMax-len(suffix)]
		}
		return name + suffix
	}
	return firstFree(func(n int) string {
		if n == 1 {
			return base
		}
		return suffixed("-" + strconv.Itoa(n))
	}, func() string { return suffixed("-" + randomHex(3)) }, func(name string) (bool, error) {
		err := newNameRefusal(tx, name)
		if errors.Is(err, ErrExists) {
			return false, nil
		}
		return err == nil, err
	})
}

// The bounds of a free-name search: numberedProbes numbered names, then
// randomProbes random ones. Each probe is one read inside the write, so a
// name held a thousand times still costs a create numberedProbes reads, not
// a thousand.
const (
	numberedProbes = 20
	randomProbes   = 8
)

// firstFree answers the first name free says is free among numbered(1) …
// numbered(numberedProbes), then randomProbes names random answers; an
// error from free ends the search with it, and a search that finds no free
// name answers an error.
func firstFree(numbered func(n int) string, random func() string, free func(name string) (bool, error)) (string, error) {
	for i := 1; i <= numberedProbes+randomProbes; i++ {
		name := random()
		if i <= numberedProbes {
			name = numbered(i)
		}
		ok, err := free(name)
		if err != nil {
			return "", err
		}
		if ok {
			return name, nil
		}
	}
	return "", errors.New("metadb: no free name after every probe")
}
