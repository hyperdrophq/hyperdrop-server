package metadb

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Token is one device's bearer credential, or a browser's web session
// (Kind TokenKindWeb, websessions.go). The raw value is never stored, only
// its hash: a device token's SHA-256 (TokenHash), a web session's
// WebSessionHash.
type Token struct {
	ID             string
	SHA256         string
	Label          string
	CreatedAt      time.Time
	LastUsedAt     time.Time // zero when never used
	ClientVersion  string
	ClientPlatform string
	ViaToken       string // the id of the token that approved this one; "" when none or gone
	// Kind is TokenKindWeb for a web session, TokenKindAgent for an AI
	// app's connection (agentconnections.go) and "" for a device token.
	// IdleUntil, ElevatedUntil, Keep and Limited are a web session's and
	// zero on a device token; an agent connection's IdleUntil is the instant
	// it ends unless collected, zero once it is.
	Kind          string
	IdleUntil     time.Time // the session ends at this instant unless used
	ExpiresAt     time.Time // the sign-in ends at this instant whatever its use; zero on a device token that never ends
	ElevatedUntil time.Time // admin changes are allowed until this instant; zero = never
	Keep          bool      // kept on the signer's own computer: 30 days, sliding, or held to the limited ones
	Limited       bool      // the session's ExpiresAt is a fixed end no use moves (sessionlimit.go)
	// RenewAt is when the sign-in ends whatever its use, the account then
	// signing in again: a device token's ExpiresAt, a limited session's;
	// nil for a sign-in with no such end.
	RenewAt *time.Time
	// SignInMethod is SignInMethodPhone for a computer a signed-in phone
	// approved (desktopsignin.go), SignInMethodApproved for a browser or a
	// phone another device approved, SignInMethodPassword for a web session
	// the password signed in, SignInMethodProvider for an app or a web session
	// a company login signed in, SignInMethodHandoff for a web session one of
	// the account's apps opened, and "" for any other sign-in.
	// ApprovedByLabel is the approving device's label at the approval, or
	// for an app a company login signed in by a typed code who approved it
	// ("a browser with a typed code"); it stays after that device goes,
	// unlike ViaToken.
	SignInMethod    string
	ApprovedByLabel string
	// Slid is set on the Token UserByWebSession answers when that lookup
	// moved a kept session's limits, so the caller re-sets the cookie's
	// lifetime with them; it is never stored.
	Slid bool
}

// User is one account and everything it owns except its shares.
type User struct {
	Username          string
	PasswordHash      string
	Role              string
	CreatedAt         time.Time
	Disabled          bool
	AccountExpiresAt  *time.Time
	QuotaBytes        int64
	NoEmbed           bool
	SourceRoots       []string
	Tokens            []Token
	SignInOffAt       *time.Time // when an administrator turned sign-in off; nil = on (CanSignIn)
	DisplayName       string     // the name an administrator gave the account; "" = none
	TOTPStored        string     // the secret as the row holds it, sealed (totpseal.go); "" = off
	TOTPConfirmedAt   *time.Time // nil while enrolment is unfinished
	TOTPLastStep      int64
	RecoveryCodesLeft int
}

func (u User) IsAdmin() bool          { return u.Role == RoleAdmin }
func (u User) TwoFactorEnabled() bool { return u.TOTPStored != "" && u.TOTPConfirmedAt != nil }
func (u User) Active(now time.Time) bool {
	return !u.Disabled && (u.AccountExpiresAt == nil || now.Before(*u.AccountExpiresAt))
}

// Settings carries the fields an update may change. A pointer field is
// applied; nil leaves that setting alone.
type Settings struct {
	QuotaBytes         *int64
	NoEmbed, Disabled  *bool
	AccountExpiresAt   *time.Time
	ClearAccountExpiry bool
	SourceRoots        *[]string
	Role               *string
	// DisplayName sets the account's name; nil leaves it, "" clears it. The
	// caller cleans the text (accountrule.CleanDisplayName).
	DisplayName *string
	// SignInOff turns the account's sign-in off or back on (setSignInOff),
	// in the transaction that sets Password, so one edit can turn it on and
	// give the account a password; an administrator holding the marker is
	// turned on only with one.
	SignInOff *bool
	// SignInOffUnstepped says SignInOff was judged to change nothing, so it
	// was decided without the caller's step-up: a SignInOff that would
	// change the row's state when the write runs is refused
	// ErrStepUpRequired.
	SignInOffUnstepped bool
	// Password sets a new password, which signs out every device and clears
	// the account's invite (setPassword), in the transaction that applies
	// the rest, so an edit that cannot set it changes nothing.
	Password *string
	// Groups sets the account's groups to exactly these ids (setMemberships):
	// an id that is no group refuses the edit with ErrNotFound. On a new
	// account it replaces the default groups.
	Groups *[]string
	// GroupsBy is who is recorded as having added the memberships Groups
	// creates; empty records no one.
	GroupsBy string
	// LimitedLogin reports whether a company login's sign-ins end on a
	// schedule, the caller's judgement of the login (nil judges none). A
	// demotion that writes the password marker (dropDemotedPassword) gives
	// the account's sign-ins an end when it answers true for a login that is
	// on and the account is bound to.
	LimitedLogin func(LoginProvider) bool
	// Now is when the edit is written: the start of any end it gives the
	// account's sign-ins. Zero is time.Now().
	Now time.Time
}

var nameRe = regexp.MustCompile(`^[a-z0-9._-]{3,32}$`)

func ValidUsername(name string) bool { return nameRe.MatchString(name) }
func ValidRole(role string) bool     { return role == RoleAdmin || role == RoleUser }

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

const userCols = `username, password_hash, role, created_at, disabled, account_expires_at,
	quota_bytes, no_embed, totp_secret, totp_confirmed_at, totp_last_step`

// isAdmin is the SQL condition of an admin's users row. It spells the role as
// a literal, which is what lets a statement read the partial index
// users_admins: SQLite cannot match a bound value against that index's
// condition.
const isAdmin = `role = '` + RoleAdmin + `'`

// tokensOf is the rest of scanUser's token query, after the columns.
const tokensOf = ` FROM tokens WHERE username = ? ORDER BY created_at, id` // #nosec G101 -- a SQL fragment naming the tokens table

// tokenCols are the token columns scanUser reads, in scanToken's order.
var tokenCols = []string{"id", "sha256", "label", "created_at", "last_used_at", "client_version", "client_platform",
	"via_token", "kind", "idle_until", "expires_at", "elevated_until", "keep", "sign_in_method", "approved_by_label", "limited"}

// asIsTokenCols is tokenCols for a volume opened as is, which may predate the
// additive columns only the serving open adds: each one the volume lacks
// reads as NULL, so its tokens read as device tokens with no approver and no
// sign-in method.
func asIsTokenCols(tx *sql.Tx) (string, error) {
	have, err := queryStrings(tx, `SELECT name FROM pragma_table_info('tokens')`)
	if err != nil {
		return "", err
	}
	cols := make([]string, len(tokenCols))
	for i, c := range tokenCols {
		cols[i] = c
		if !slices.Contains(have, c) {
			cols[i] = "NULL"
		}
	}
	return strings.Join(cols, ", "), nil
}

// asIsUserCols is the additive users columns scanUser reads after userCols,
// each one a volume opened as is lacks reading as NULL.
func asIsUserCols(tx *sql.Tx) (string, error) {
	have, err := queryStrings(tx, `SELECT name FROM pragma_table_info('users')`)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, c := range []string{"sign_in_off_at", "display_name"} {
		if slices.Contains(have, c) {
			b.WriteString(", " + c)
		} else {
			b.WriteString(", NULL")
		}
	}
	return b.String(), nil
}

// scanToken reads one row of scanUser's token query.
func scanToken(rows *sql.Rows) (Token, error) { return scanTokenAfter(rows) }

// scanTokenAfter is scanToken for a row that holds the columns before read
// ahead of tokenCols.
func scanTokenAfter(rows *sql.Rows, before ...any) (Token, error) {
	var tok Token
	var c int64
	var lu, idle, expires, elevated, keep, limited sql.NullInt64
	var via, kind, method, approvedBy sql.NullString
	if err := rows.Scan(append(before, &tok.ID, &tok.SHA256, &tok.Label, &c, &lu, &tok.ClientVersion, &tok.ClientPlatform, &via,
		&kind, &idle, &expires, &elevated, &keep, &method, &approvedBy, &limited)...); err != nil {
		return Token{}, err
	}
	tok.ViaToken, tok.Kind = via.String, kind.String
	tok.SignInMethod, tok.ApprovedByLabel = method.String, approvedBy.String
	tok.CreatedAt = fromNS(c)
	for _, f := range []struct {
		v  sql.NullInt64
		to *time.Time
	}{{lu, &tok.LastUsedAt}, {idle, &tok.IdleUntil}, {expires, &tok.ExpiresAt}, {elevated, &tok.ElevatedUntil}} {
		if f.v.Valid {
			*f.to = fromNS(f.v.Int64)
		}
	}
	tok.Keep, tok.Limited = keep.Int64 == 1, limited.Int64 == 1
	tok.RenewAt = tokenRenewAt(tok)
	return tok, nil
}

// scanUser reads one users row and its child rows. Runs inside the caller's tx.
func scanUser(tx *sql.Tx, name string) (User, error) {
	var u User
	var created int64
	var expires, confirmed sql.NullInt64
	var secret sql.NullString
	var off sql.NullInt64
	var display sql.NullString
	err := tx.QueryRow(`SELECT `+userCols+`, sign_in_off_at, display_name FROM users WHERE username = ?`, name).Scan(
		&u.Username, &u.PasswordHash, &u.Role, &created, &u.Disabled, &expires,
		&u.QuotaBytes, &u.NoEmbed, &secret, &confirmed, &u.TOTPLastStep, &off, &display)
	if noSuchColumn(err) {
		// A volume opened as is may predate the additive user columns; each
		// one it lacks reads as NULL (sign-in on, no name).
		var extra string
		if extra, err = asIsUserCols(tx); err == nil {
			err = tx.QueryRow(`SELECT `+userCols+extra+` FROM users WHERE username = ?`, name).Scan(
				&u.Username, &u.PasswordHash, &u.Role, &created, &u.Disabled, &expires,
				&u.QuotaBytes, &u.NoEmbed, &secret, &confirmed, &u.TOTPLastStep, &off, &display)
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, err
	}
	u.CreatedAt = fromNS(created)
	u.AccountExpiresAt = fromNSPtr(expires)
	u.TOTPStored = secret.String
	u.TOTPConfirmedAt = fromNSPtr(confirmed)
	u.SignInOffAt = fromNSPtr(off)
	u.DisplayName = display.String
	if u.SourceRoots, err = queryStrings(tx, `SELECT root FROM user_source_roots WHERE username = ? ORDER BY root`, name); err != nil {
		return User{}, err
	}
	rows, err := tx.Query(`SELECT `+strings.Join(tokenCols, ", ")+tokensOf, name)
	if noSuchColumn(err) {
		// A volume opened as is may predate the additive token columns
		// (asIsTokenCols). The serving path never meets this, so it pays
		// for no schema probe.
		var cols string
		if cols, err = asIsTokenCols(tx); err == nil {
			rows, err = tx.Query(`SELECT `+cols+tokensOf, name)
		}
	}
	if err != nil {
		return User{}, err
	}
	err = eachRow(rows, func() error {
		tok, err := scanToken(rows)
		if err != nil {
			return err
		}
		u.Tokens = append(u.Tokens, tok)
		return nil
	})
	if err != nil {
		return User{}, err
	}
	if err := tx.QueryRow(`SELECT count(*) FROM recovery_codes WHERE username = ?`, name).Scan(&u.RecoveryCodesLeft); err != nil {
		return User{}, err
	}
	return u, nil
}

// ErrLastAdmin is an edit or a delete that would leave the server with no
// admin able to sign in, or that takes away the last admin whose access has
// no end date.
var ErrLastAdmin = errors.New("this would leave the server without an active administrator")

// adminStanding counts the admins other than except that are active at now
// and able to sign in (their sign-in is not off and they hold a password of
// their own, not the marker) and, of those, the ones whose access never
// expires.
func adminStanding(tx *sql.Tx, now time.Time, except string) (c adminCount, err error) {
	const query = `SELECT count(*), coalesce(sum(account_expires_at IS NULL), 0) FROM users
		WHERE ` + isAdmin + ` AND disabled = 0 AND (account_expires_at IS NULL OR account_expires_at > ?) AND username <> ?
		AND password_hash <> ?`
	args := []any{toNS(now), except, ProviderPasswordMarker}
	err = tx.QueryRow(query+` AND sign_in_off_at IS NULL`, args...).Scan(&c.active, &c.lasting)
	if noSuchColumn(err) {
		err = tx.QueryRow(query, args...).Scan(&c.active, &c.lasting)
	}
	return
}

// adminCount is adminStanding's answer: the active admins, and how many of
// them never expire.
type adminCount struct{ active, lasting int }

// leftWithoutAdmin is the verdict on an account change: it took away the
// last active admin, or the last admin that never expires. A change that
// moves neither count to zero is allowed, so an edit on a volume that
// already holds no such admin is not blocked by it.
func leftWithoutAdmin(before, after adminCount) error {
	if (after.active == 0 && before.active > 0) || (after.lasting == 0 && before.lasting > 0) {
		return ErrLastAdmin
	}
	return nil
}

// keepsAnAdmin runs change inside tx and refuses it with ErrLastAdmin when it
// takes the server's last admin away (leftWithoutAdmin): two admins expiring
// each other, or demoting, suspending or deleting each other at once, each
// pass the rule that keeps an admin from locking themselves out, and the
// server would be left with no admin to undo it.
func keepsAnAdmin(tx *sql.Tx, change func() error) error {
	now := time.Now()
	before, err := adminStanding(tx, now, "")
	if err != nil {
		return err
	}
	if err := change(); err != nil {
		return err
	}
	after, err := adminStanding(tx, now, "")
	if err != nil {
		return err
	}
	return leftWithoutAdmin(before, after)
}

// applySettings writes the pointer fields of s onto an existing account's
// row, refused with ErrLastAdmin when the edit would leave the server
// without an admin (keepsAnAdmin). Runs inside tx.
func applySettings(tx *sql.Tx, name string, s Settings) error {
	if s.Role == nil && s.Disabled == nil && s.AccountExpiresAt == nil && s.SignInOff == nil {
		return writeSettings(tx, name, s)
	}
	return keepsAnAdmin(tx, func() error { return writeSettings(tx, name, s) })
}

// writeSettings writes the pointer fields of s onto the row. A suspended or
// expired account's grant cookies stop at their next use, since the cookie's
// session is checked live on each request (api's grantHolderViews), so no
// share's grant_gen moves. An edit that moves the account in or out of
// standing (not suspended and not expired, judged now) writes a content row
// for each of its shares that is shared (recordOwnersShares), since Shared
// with me lists an owner's shares only while the owner stands: each viewer's
// feed reads that share again, Removed while the owner does not stand. Runs
// inside tx.
func writeSettings(tx *sql.Tx, name string, s Settings) error {
	if s.Disabled == nil && s.AccountExpiresAt == nil && !s.ClearAccountExpiry {
		return writeFields(tx, name, s)
	}
	now := time.Now()
	before, err := standsTx(tx, name, now)
	if err != nil {
		return err
	}
	if err := writeFields(tx, name, s); err != nil {
		return err
	}
	after, err := standsTx(tx, name, now)
	if err != nil || before == after {
		return err
	}
	return recordOwnersShares(tx, name, now)
}

// standsTx reports whether the account is neither suspended nor expired at
// now, the standing Shared with me asks of a share's owner (sharedCond).
func standsTx(tx *sql.Tx, name string, now time.Time) (ok bool, err error) {
	err = tx.QueryRow(`SELECT disabled = 0 AND (account_expires_at IS NULL OR account_expires_at > ?)
		FROM users WHERE username = ?`, toNS(now), name).Scan(&ok)
	return ok, err
}

// recordOwnersShares writes one content row for every share the owner owns
// that holds a grant, in id order: what recordContentChange writes for each.
func recordOwnersShares(tx *sql.Tx, owner string, now time.Time) error {
	_, err := recordGrantChanges(tx, now, `SELECT '`+grantAnyone+`', s.id, '`+grantChangeContent+`', 0, NULL
		FROM shares s WHERE s.owner = ? AND (EXISTS (SELECT 1 FROM share_user_grants ug WHERE ug.share_id = s.id)
			OR EXISTS (SELECT 1 FROM share_group_grants gg WHERE gg.share_id = s.id)) ORDER BY s.id`, owner)
	return err
}

// writeFields is writeSettings' writes onto the row.
func writeFields(tx *sql.Tx, name string, s Settings) error {
	set := func(col string, v any) error {
		_, err := tx.Exec(`UPDATE users SET `+col+` = ? WHERE username = ?`, v, name)
		return err
	}
	if s.Role != nil {
		if !ValidRole(*s.Role) {
			return fmt.Errorf("%w: role %q", ErrBadRequest, *s.Role)
		}
		if *s.Role == RoleAdmin && s.Password == nil {
			if err := refuseMarkerAdmin(tx, name); err != nil {
				return err
			}
		}
		if *s.Role == RoleUser && s.Password == nil {
			now := s.Now
			if now.IsZero() {
				now = time.Now()
			}
			if err := dropDemotedPassword(tx, name, s.LimitedLogin, now); err != nil {
				return err
			}
		}
		if *s.Role == RoleUser && s.Password != nil {
			if err := refuseDemotedPassword(tx, name); err != nil {
				return err
			}
		}
		if err := set("role", *s.Role); err != nil {
			return err
		}
	}
	if s.DisplayName != nil {
		var v any
		if *s.DisplayName != "" {
			v = *s.DisplayName
		}
		if err := set("display_name", v); err != nil {
			return err
		}
	}
	if s.QuotaBytes != nil {
		if err := set("quota_bytes", *s.QuotaBytes); err != nil {
			return err
		}
	}
	if s.NoEmbed != nil {
		if err := set("no_embed", *s.NoEmbed); err != nil {
			return err
		}
	}
	if s.Disabled != nil {
		if err := set("disabled", *s.Disabled); err != nil {
			return err
		}
	}
	if s.AccountExpiresAt != nil {
		if err := set("account_expires_at", toNS(secs(*s.AccountExpiresAt))); err != nil {
			return err
		}
	}
	if s.ClearAccountExpiry {
		if err := set("account_expires_at", nil); err != nil {
			return err
		}
	}
	if s.SourceRoots != nil {
		if _, err := tx.Exec(`DELETE FROM user_source_roots WHERE username = ?`, name); err != nil {
			return err
		}
		for _, r := range *s.SourceRoots {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO user_source_roots(username, root) VALUES(?, ?)`, name, r); err != nil {
				return err
			}
		}
	}
	if s.SignInOff != nil {
		if s.SignInOffUnstepped {
			off, err := signInOffAtTx(tx, name)
			if err != nil {
				return err
			}
			if *s.SignInOff != (off != nil) {
				return ErrStepUpRequired
			}
		}
		if err := setSignInOff(tx, name, *s.SignInOff, s.Password != nil, time.Now()); err != nil {
			return err
		}
	}
	if s.Groups != nil {
		if err := setMemberships(tx, name, *s.Groups, s.GroupsBy, time.Now()); err != nil {
			return err
		}
	}
	if s.Password != nil {
		return setPassword(tx, name, *s.Password, true)
	}
	return nil
}

// NewNameRefusal answers what creating an account named name would be refused
// for, as CreateUser refuses it, so a caller can ask before spending anything.
func (db *DB) NewNameRefusal(name string) error {
	return db.read(func(tx *sql.Tx) error { return newNameRefusal(tx, name) })
}

func newNameRefusal(tx *sql.Tx, name string) error {
	if !ValidUsername(name) {
		return fmt.Errorf("%w (got %q)", ErrBadName, name)
	}
	if _, err := scanUser(tx, name); err == nil {
		return fmt.Errorf("%w: %s", ErrExists, name)
	} else if !errors.Is(err, ErrUserNotFound) {
		return err
	}
	return nil
}

// createUser creates an account under the name and role rules and applies s;
// the account is in Everyone (insertUser) and, unless s sets Groups, joins
// the default groups (joinDefaultGroups). Runs inside tx.
func createUser(tx *sql.Tx, name, password, role string, s Settings) (User, error) {
	if !ValidRole(role) {
		return User{}, fmt.Errorf("%w: role %q", ErrBadRequest, role)
	}
	if err := newNameRefusal(tx, name); err != nil {
		return User{}, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), BcryptCost)
	if err != nil {
		return User{}, err
	}
	u, err := insertUser(tx, name, string(hash), role, s)
	if err != nil || s.Groups != nil {
		return u, err
	}
	ids, err := defaultGroupsTx(tx)
	if err != nil {
		return User{}, err
	}
	return u, joinDefaultGroups(tx, name, ids, time.Now())
}

// insertUser writes a new account's row with the password hash as given,
// puts it in Everyone (joinEveryone) and applies s, answering the account
// read back. The caller has validated the role and the name
// (newNameRefusal). Runs inside tx.
func insertUser(tx *sql.Tx, name, hash, role string, s Settings) (User, error) {
	now := time.Now()
	if _, err := tx.Exec(`INSERT INTO users(username, password_hash, role, created_at) VALUES(?, ?, ?, ?)`,
		name, hash, role, toNS(secs(now))); err != nil {
		return User{}, err
	}
	if err := joinEveryone(tx, name, now); err != nil {
		return User{}, err
	}
	if err := writeSettings(tx, name, s); err != nil {
		return User{}, err
	}
	return scanUser(tx, name)
}

// CreateUser creates an account (createUser) in one write transaction. asked
// is true when that create took the server from one account to two while
// who sees whom was never written; the same transaction then writes WhoNobody
// (askWhoSeesWhomTx), so the server asks its admin once.
func (db *DB) CreateUser(name, password, role string, s Settings) (u User, asked bool, err error) {
	err = db.write(func(tx *sql.Tx) error {
		if u, err = createUser(tx, name, password, role, s); err != nil {
			return err
		}
		asked, err = askWhoSeesWhomTx(tx)
		return err
	})
	if err != nil {
		return User{}, false, err
	}
	return u, asked, nil
}

func (db *DB) User(name string) (u User, err error) {
	err = db.read(func(tx *sql.Tx) error { u, err = scanUser(tx, name); return err })
	return
}

// QuotaOf reads one account's quota alone: a check run once per gallery tile has
// no use for the account's tokens and source roots.
func (db *DB) QuotaOf(name string) (quota int64, err error) {
	err = db.read(func(tx *sql.Tx) error {
		err := tx.QueryRow(`SELECT quota_bytes FROM users WHERE username = ?`, name).Scan(&quota)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUserNotFound
		}
		return err
	})
	return
}

// Users answers every account by username, each as User answers it. It reads
// the accounts, their roots, their tokens and their recovery-code counts in
// one statement each (scanUsers), so the cost does not carry four statements
// an account. A volume opened as is that predates a column those statements
// name is read account by account, which knows how to read one.
func (db *DB) Users() (out []User, err error) {
	err = db.read(func(tx *sql.Tx) error {
		out, err = scanUsers(tx)
		if !noSuchColumn(err) {
			return err
		}
		out = nil
		names, err := queryStrings(tx, `SELECT username FROM users ORDER BY username`)
		if err != nil {
			return err
		}
		for _, n := range names {
			u, err := scanUser(tx, n)
			if err != nil {
				return err
			}
			out = append(out, u)
		}
		return nil
	})
	return
}

// scanUsers reads every users row and its child rows, by username: what
// scanUser answers for each name. Runs inside the caller's tx, whose snapshot
// makes the four reads one state.
func scanUsers(tx *sql.Tx) ([]User, error) {
	var out []User
	at := map[string]int{}
	rows, err := tx.Query(`SELECT ` + userCols + `, sign_in_off_at, display_name FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	err = eachRow(rows, func() error {
		var u User
		var created int64
		var expires, confirmed, off sql.NullInt64
		var secret, display sql.NullString
		if err := rows.Scan(&u.Username, &u.PasswordHash, &u.Role, &created, &u.Disabled, &expires,
			&u.QuotaBytes, &u.NoEmbed, &secret, &confirmed, &u.TOTPLastStep, &off, &display); err != nil {
			return err
		}
		u.DisplayName = display.String
		u.CreatedAt = fromNS(created)
		u.AccountExpiresAt = fromNSPtr(expires)
		u.TOTPStored = secret.String
		u.TOTPConfirmedAt = fromNSPtr(confirmed)
		u.SignInOffAt = fromNSPtr(off)
		at[u.Username] = len(out)
		out = append(out, u)
		return nil
	})
	if err != nil {
		return nil, err
	}
	// A child row always names an account of the same snapshot: each table
	// references users.
	if rows, err = tx.Query(`SELECT username, root FROM user_source_roots ORDER BY username, root`); err != nil {
		return nil, err
	}
	err = eachRow(rows, func() error {
		var name, root string
		if err := rows.Scan(&name, &root); err != nil {
			return err
		}
		u := &out[at[name]]
		u.SourceRoots = append(u.SourceRoots, root)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if rows, err = tx.Query(`SELECT username, ` + strings.Join(tokenCols, ", ") + ` FROM tokens ORDER BY username, created_at, id`); err != nil {
		return nil, err
	}
	err = eachRow(rows, func() error {
		var name string
		tok, err := scanTokenAfter(rows, &name)
		if err != nil {
			return err
		}
		u := &out[at[name]]
		u.Tokens = append(u.Tokens, tok)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if rows, err = tx.Query(`SELECT username, count(*) FROM recovery_codes GROUP BY username`); err != nil {
		return nil, err
	}
	err = eachRow(rows, func() error {
		var name string
		var n int
		if err := rows.Scan(&name, &n); err != nil {
			return err
		}
		out[at[name]].RecoveryCodesLeft = n
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (db *DB) UpdateUser(name string, s Settings) (User, error) {
	return db.UpdateUserAccess(name, s, nil, false)
}

// DeleteUser removes an account and its tokens, roots, recovery codes,
// memberships and grants. An account that still owns shares answers
// ErrConflict: the caller deletes the shares first, so an account can never
// vanish under its content. The last admin answers ErrLastAdmin
// (keepsAnAdmin). Its grant cookies die with its tokens.
// The account's own grantee journal rows are retagged to the grantee "",
// which names no account, so an account later made under the same name
// reads none of them; they stay in the journal, since deleting the newest
// rows would move its head below cursors other people's clients hold and
// every such cursor would answer Reset. The prune removes them in time.
// Every grant the account added is recorded as added by its share's owner,
// every group member it added as added by "" (no account), every file it
// committed into another person's share as the owner's and every row it
// declared as declared by nobody, so the account leaves no standing an
// account later made under its name could take up. The share histories keep
// naming it as the actor of what it did. Every share it was shared with
// writes its journal rows, as removing the grant would (recordChange).
// Subscribers are woken, so a watch following that journal learns of it.
func (db *DB) DeleteUser(name string) error {
	return db.commit(func(tx *sql.Tx) error {
		if _, err := scanUser(tx, name); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM shares WHERE owner = ?`, name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: %s still owns %d share(s)", ErrConflict, name, n)
		}
		granted, err := ownedShares(tx, `SELECT ug.share_id, s.owner FROM share_user_grants ug
			JOIN shares s ON s.id = ug.share_id WHERE ug.username = ? ORDER BY ug.share_id`, name)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE grant_changes SET grantee = '' WHERE grantee = ?`, name); err != nil {
			return err
		}
		for _, table := range []string{"share_user_grants", "share_group_grants"} {
			if _, err := tx.Exec(`UPDATE `+table+` SET granted_by = (SELECT owner FROM shares WHERE shares.id = `+table+`.share_id)
				WHERE granted_by = ?`, name); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`UPDATE group_members SET added_by = '' WHERE added_by = ?`, name); err != nil {
			return err
		}
		if err := forgetUploader(tx, name); err != nil {
			return err
		}
		if err := keepsAnAdmin(tx, func() error {
			_, err := tx.Exec(`DELETE FROM users WHERE username = ?`, name)
			return err
		}); err != nil {
			return err
		}
		return recordSharesChanged(tx, granted, time.Now())
	})
}

// forgetUploader takes name off the files it uploaded into other people's
// shares: its uploads read as their owners' from then on (committed_by is
// "<ns> <name>"), and the rows it declared and left pending as declared by
// nobody. With the index files_grantee, which holds those files alone, it
// is a statement for each column, each reading the index; on a volume
// without it (BuildDeferred left it unbuilt) it is one statement, so the
// files are read once.
func forgetUploader(tx *sql.Tx, name string) error {
	var indexed int
	if err := tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = 'files_grantee'`).Scan(&indexed); err != nil {
		return err
	}
	if indexed == 0 {
		_, err := tx.Exec(`UPDATE files SET
			declared_by = CASE WHEN declared_by = ?1 THEN NULL ELSE declared_by END,
			committed_by = CASE WHEN `+committedBy+` = ?1 THEN NULL ELSE committed_by END
			WHERE declared_by = ?1 OR `+committedBy+` = ?1`, name)
		return err
	}
	if _, err := tx.Exec(forgetCommitter, name); err != nil {
		return err
	}
	_, err := tx.Exec(forgetDeclarer, name)
	return err
}

// committedBy is the SQL of the account name a files row's committed_by
// holds after its time.
const committedBy = `substr(committed_by, instr(committed_by, ' ') + 1)`

// forgetCommitter and forgetDeclarer are forgetUploader's two statements on
// a volume with files_grantee. Each names its column as not NULL, in so
// many words or by comparing it, which is what lets it read that index.
const (
	forgetCommitter = `UPDATE files SET committed_by = NULL WHERE committed_by IS NOT NULL AND ` + committedBy + ` = ?`
	forgetDeclarer  = `UPDATE files SET declared_by = NULL WHERE declared_by = ?`
)

// DeleteKeepsAnAdmin answers ErrLastAdmin when deleting name would leave the
// server without an admin, the question a caller asks before it removes
// anything the account owns. DeleteUser asks it again in its own write.
func (db *DB) DeleteKeepsAnAdmin(name string) error {
	return db.read(func(tx *sql.Tx) error {
		now := time.Now()
		before, err := adminStanding(tx, now, "")
		if err != nil {
			return err
		}
		after, err := adminStanding(tx, now, name)
		if err != nil {
			return err
		}
		return leftWithoutAdmin(before, after)
	})
}

// ActiveAdminHasSecondFactor reports whether an admin able to sign in (not
// suspended, access not expired: User.Active) has a confirmed second factor
// (User.TwoFactorEnabled).
func (db *DB) ActiveAdminHasSecondFactor() (found bool, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM users
			WHERE `+isAdmin+` AND disabled = 0 AND (account_expires_at IS NULL OR account_expires_at > ?)
			AND totp_secret IS NOT NULL AND totp_secret <> '' AND totp_confirmed_at IS NOT NULL)`,
			toNS(time.Now())).Scan(&found)
	})
	return
}

func adminNames(tx *sql.Tx) ([]string, error) {
	return queryStrings(tx, `SELECT username FROM users WHERE `+isAdmin+` ORDER BY username`)
}

func (db *DB) AdminNames() (out []string, err error) {
	err = db.read(func(tx *sql.Tx) error { out, err = adminNames(tx); return err })
	return
}

// EnsureAdmin creates the first administrator on a volume that has none.
// Once any admin exists it does nothing, whatever the arguments.
func (db *DB) EnsureAdmin(name, password string) error {
	return db.write(func(tx *sql.Tx) error {
		admins, err := adminNames(tx)
		if err != nil {
			return err
		}
		if len(admins) > 0 {
			return nil
		}
		if name == "" {
			name = DefaultAdminName
		}
		if !ValidUsername(name) {
			return fmt.Errorf("HYPERDROP_ADMIN_USER: %w (got %q)", ErrBadName, name)
		}
		if password == "" {
			return errors.New("no admin account exists and HYPERDROP_ADMIN_PASSWORD is not set")
		}
		_, err = createUser(tx, name, password, RoleAdmin, Settings{})
		return err
	})
}

// ResetAdmin sets an admin's password, revoking its tokens and turning its
// sign-in back on when it is off (rescuePassword), or creates the admin when
// the name is new. With no name it picks the only admin, or the default name
// on an empty volume, and refuses to guess between several.
func (db *DB) ResetAdmin(name, password string) (chosen string, err error) {
	if password == "" {
		return "", errors.New("HYPERDROP_ADMIN_PASSWORD is not set")
	}
	err = db.write(func(tx *sql.Tx) error {
		admins, err := adminNames(tx)
		if err != nil {
			return err
		}
		if name == "" {
			switch len(admins) {
			case 0:
				name = DefaultAdminName
			case 1:
				name = admins[0]
			default:
				return fmt.Errorf("several admin accounts exist (%s); set HYPERDROP_ADMIN_USER to the one to reset",
					strings.Join(admins, ", "))
			}
		}
		if !ValidUsername(name) {
			return fmt.Errorf("HYPERDROP_ADMIN_USER: %w (got %q)", ErrBadName, name)
		}
		u, err := scanUser(tx, name)
		if errors.Is(err, ErrUserNotFound) {
			_, err = createUser(tx, name, password, RoleAdmin, Settings{})
			chosen = name
			return err
		}
		if err != nil {
			return err
		}
		if !u.IsAdmin() {
			return fmt.Errorf("%s is not an admin account; set HYPERDROP_ADMIN_USER to an admin or a new name", name)
		}
		chosen = name
		return rescuePassword(tx, name, password)
	})
	return
}
