package metadb

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"hyperdrop/server/internal/scim"
	"hyperdrop/server/internal/volsecret"
)

// SCIM provisioning's storage. A company login's directory pushes its people
// and groups with a token whose SHA-256 the login keeps
// (login_providers.scim_token_hash); each person is a scim_users row, each
// group a scim_groups row with its members in scim_group_members, every row
// owned by the login and named by an id this server mints (a UUIDv4).
//
// A row's subject is the value of the login's match attribute
// (ProviderSettings.SCIMMatch: the externalId, or the userName) that a
// sign-in proves, the one tie between a pushed person and an account. It is
// set once, from the first usable value, and never overwritten: a later
// different usable value marks the row SCIMStateConflict until a push
// carries the subject's value again or an administrator resolves it.
//
// Every write reads the login's directory state in its own transaction.
// While the directory is not active a write changes the three SCIM tables
// alone and its SCIMEffect is zero: no account is made or signed out and no
// group changes. While it is active the same transaction also changes
// accounts and groups as scimactivate.go says.

// A SCIM user row's state.
const (
	// SCIMStateOK is a row whose subject is set and matches what was pushed.
	SCIMStateOK = ""
	// SCIMStateNoID is a row that has never carried a usable match value,
	// so it has no subject.
	SCIMStateNoID = "no-id"
	// SCIMStateConflict is a row whose match value moved off its subject,
	// or, under the userName match, a person active again after more than
	// SCIMReactivateAfter inactive.
	SCIMStateConflict = "conflict"
)

const (
	// SCIMMaxUsers is the most SCIM users one login keeps.
	SCIMMaxUsers = 250_000
	// SCIMMaxGroups is the most SCIM groups one login keeps.
	SCIMMaxGroups = 20_000
	// SCIMMatchExternalID is the match read from a row's externalId, the
	// one a login whose settings name none uses.
	SCIMMatchExternalID = "externalId"
	// SCIMMatchUserName is the match read from a row's userName.
	SCIMMatchUserName = "userName"
	// SCIMReactivateAfter is how long a person under the userName match may
	// be inactive before being active again marks their row a conflict: by
	// then the provider may have given the name to someone else.
	SCIMReactivateAfter = 30 * 24 * time.Hour
)

// Why a SCIM user row is in conflict.
const (
	// SCIMConflictMatch is a row whose match value moved off its subject. A
	// push carrying the subject's value again ends it.
	SCIMConflictMatch = "match"
	// SCIMConflictReturned is a row under the userName match active again
	// after more than SCIMReactivateAfter inactive. Only an administrator
	// ends it.
	SCIMConflictReturned = "returned"
)

// scimSubjectMax is the longest usable match value, in bytes.
const scimSubjectMax = 256

var (
	// ErrSCIMUniqueness is a SCIM user whose userName (in any case) or
	// externalId another user of the login holds, or whose match value
	// another user of the login holds as its subject, or a group whose
	// displayName (in any case) another group of the login holds.
	ErrSCIMUniqueness = errors.New("another resource of this directory already holds that name or id")
	// ErrSCIMFull is a SCIM user or group past what one login keeps
	// (SCIMMaxUsers, SCIMMaxGroups), or a group of more than scim.MaxMembers
	// members.
	ErrSCIMFull = errors.New("this directory holds as many resources as a login keeps")
	// ErrNoSuchSCIM names no SCIM row of the login.
	ErrNoSuchSCIM = errors.New("no such SCIM resource")
	// ErrNoSCIMToken is a SCIM token read or revoked where none is set.
	ErrNoSCIMToken = errors.New("no SCIM token is set")
	// ErrSCIMNobodyPushed is the match step of a SCIM directory that has
	// pushed nobody yet.
	ErrSCIMNobodyPushed = errors.New("the directory has sent nobody yet")
	// ErrSCIMMatchFixed is a write of details carrying another SCIM match
	// than the login's live details while it holds a SCIM token: a pending
	// write or an adoption.
	ErrSCIMMatchFixed = errors.New("the SCIM match cannot change while a SCIM token is set")
	// ErrSCIMMatchWaiting is a SCIM token for a login whose pending slot
	// holds details carrying another SCIM match than its live details.
	ErrSCIMMatchWaiting = errors.New("the details waiting change the SCIM match")
)

// SCIMUserInput is what a push says of a person. A create reads every value
// and Active nil as true. An update writes only the attributes in Sent, the
// ones the request carried (scim.User's Sent); every other keeps its stored
// value. EmailType is the type Email was pushed with, written with it.
// BadExternalID is the refusal of a bad externalId the push sent and the
// decoding held back (scim.User's BadExternalID): a login matching by the
// externalId refuses the write with it, and one matching by the userName
// writes the rest, its externalId as stored (scimLogin.badExternalID).
type SCIMUserInput struct {
	UserName, ExternalID, DisplayName, GivenName, FamilyName, Formatted, Email string
	EmailType                                                                  string
	Active                                                                     *bool
	Sent                                                                       scim.Attrs
	BadExternalID                                                              *scim.Error
}

// SCIMUser is a stored SCIM user. Subject is its match value once set ("" =
// none), State SCIMStateOK, SCIMStateNoID or SCIMStateConflict,
// ConflictReason why a conflict was raised (SCIMConflictMatch or
// SCIMConflictReturned, "" in any other state), Username the account bound
// at the login to Subject ("" none), read by join and never stored on the
// row, InactiveSince when Active last turned false (nil while active), and
// EmailType the type Email was pushed with ("" none).
type SCIMUser struct {
	ID, UserName, ExternalID, DisplayName, GivenName, FamilyName, Formatted, Email string
	EmailType                                                                      string
	Subject, State, ConflictReason, Username                                       string
	Active                                                                         bool
	InactiveSince                                                                  *time.Time
	CreatedAt, ModifiedAt                                                          time.Time
}

// input is u's values as an update's change receives them, none marked
// sent.
func (u SCIMUser) input() SCIMUserInput {
	active := u.Active
	return SCIMUserInput{UserName: u.UserName, ExternalID: u.ExternalID, DisplayName: u.DisplayName,
		GivenName: u.GivenName, FamilyName: u.FamilyName, Formatted: u.Formatted, Email: u.Email, EmailType: u.EmailType,
		Active: &active}
}

// SCIMGroupInput is what a push says of a group. Members are SCIM user ids.
// A create reads every value; an update writes only the attributes in Sent,
// every other keeping its stored value.
type SCIMGroupInput struct {
	DisplayName, ExternalID string
	Members                 []string
	Sent                    scim.Attrs
}

// SCIMGroup is a stored SCIM group: GroupID is the HyperDrop group made for
// it ("" none), which follows it unless a revoke released it
// (releaseSCIMGroupsTx). Members are listed only when asked for, sorted.
type SCIMGroup struct {
	SCIMGroupInput
	ID, GroupID           string
	CreatedAt, ModifiedAt time.Time
}

// SCIMGroupChange is one HyperDrop group a SCIM write made, renamed, deleted
// or changed the members of; the audit entries of the write are made from it
// after the transaction commits.
type SCIMGroupChange struct {
	GroupID, Name, OldName string
	Created, Deleted       bool
	Added, Removed         []string
}

// SCIMEffect is what a write did beyond the SCIM rows: Made the account it
// provisioned, Account the account bound to the row's subject, Unbound the
// account a resolve unbound, Ended whether it ended that account's sign-ins,
// Conflict whether it put the row in conflict, Left whether it stopped
// letting Account's person in (a deactivation, a DELETE or a new conflict
// of a row that let them in), whether or not a sign-in ended, Returned
// whether it let Account's person in again (an inactive row turned active
// whose bound account the login last recorded as no member), Groups the
// HyperDrop groups it changed. While the directory is not active a push's
// effect is zero, and a resolve's holds Unbound and the groups the unbound
// account left (leaveSubjectGroupsTx).
type SCIMEffect struct {
	Made, Account, Unbound          string
	Ended, Conflict, Left, Returned bool
	Groups                          []SCIMGroupChange
}

// SCIMFilter is a list's one filter: Attr ("userName", "externalId" or "id"
// for users, "displayName", "externalId" or "id" for groups) equal to Value.
// userName and displayName compare in any case. The zero SCIMFilter is no
// filter.
type SCIMFilter struct{ Attr, Value string }

// scimFold is the folded form a userName or displayName is compared in: the
// NFC spelling, each letter replaced by its key under Unicode's simple case
// folding (foldRune), put in NFC again. Σ, σ and ς are one letter and the
// Kelvin sign is a k, while a letter whose full folding is several (ß to ss,
// ﬁ to fi, İ to i with a dot) keeps its own key, as identity providers
// compare names. Uniqueness, the filters and the order of the people list
// all read it.
func scimFold(s string) string {
	return norm.NFC.String(strings.Map(foldRune, norm.NFC.String(s)))
}

// foldRune is r's key under simple case folding: of the letters
// unicode.SimpleFold says r is equivalent to (its orbit, r included), the
// lowest that is lower case, else the lowest. ASCII is lowered directly.
func foldRune(r rune) rune {
	if r < utf8.RuneSelf {
		if 'A' <= r && r <= 'Z' {
			r += 'a' - 'A'
		}
		return r
	}
	lowest, lower := r, rune(-1)
	for c := unicode.SimpleFold(r); ; c = unicode.SimpleFold(c) {
		lowest = min(lowest, c)
		if unicode.IsLower(c) && (lower < 0 || c < lower) {
			lower = c
		}
		if c == r {
			break
		}
	}
	if lower >= 0 {
		return lower
	}
	return lowest
}

// usableSubject reports whether a match value can be a subject: non-empty,
// at most scimSubjectMax bytes, holding no control character.
func usableSubject(v string) bool {
	return v != "" && len(v) <= scimSubjectMax && !strings.ContainsFunc(v, unicode.IsControl)
}

// newSCIMID is a new random UUIDv4, lowercase, the shape scim.ValidID
// accepts.
func newSCIMID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("metadb: crypto/rand failed: " + err.Error())
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// scimLogin is what a SCIM write reads of its login: the match attribute
// (SCIMMatchExternalID or SCIMMatchUserName) and the directory state.
type scimLogin struct{ match, state string }

// loadSCIMLogin reads the login providerID's match and directory state, or
// answers ErrNoSuchProvider. Runs inside tx.
func loadSCIMLogin(tx *sql.Tx, providerID string) (scimLogin, error) {
	var settings, state sql.NullString
	err := tx.QueryRow(`SELECT settings, directory_state FROM login_providers WHERE id = ?`, providerID).Scan(&settings, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return scimLogin{}, ErrNoSuchProvider
	}
	if err != nil {
		return scimLogin{}, err
	}
	var s ProviderSettings
	if settings.Valid {
		if err := json.Unmarshal([]byte(settings.String), &s); err != nil {
			return scimLogin{}, fmt.Errorf("metadb: login settings: %w", err)
		}
	}
	return scimLogin{match: SCIMMatchOf(s), state: state.String}, nil
}

// SCIMMatchOf is the SCIM match the settings s tie pushed people by:
// SCIMMatchUserName when they name it, else SCIMMatchExternalID.
func SCIMMatchOf(s ProviderSettings) string {
	if s.SCIMMatch == SCIMMatchUserName {
		return SCIMMatchUserName
	}
	return SCIMMatchExternalID
}

// matchKeptTx refuses, inside tx, ErrSCIMMatchFixed when the login id holds
// a SCIM token and the settings s carry another SCIM match than its live
// details, so the match never changes under a token; ErrNoSuchProvider for
// an unknown login.
func matchKeptTx(tx *sql.Tx, id string, s ProviderSettings) error {
	l, err := loadSCIMLogin(tx, id)
	if err != nil {
		return err
	}
	var hash sql.NullString
	if err := tx.QueryRow(`SELECT scim_token_hash FROM login_providers WHERE id = ?`, id).Scan(&hash); err != nil {
		return err
	}
	if hash.Valid && SCIMMatchOf(s) != l.match {
		return ErrSCIMMatchFixed
	}
	return nil
}

// SCIMHeld names the token a SCIM write is made under (HeldToken), which the
// write's own transaction checks the login still holds (loadSCIMLoginHeld).
// Its zero value names no token and is refused like a token the login does
// not hold, so a write that names none commits nothing.
type SCIMHeld struct {
	hash string
	any  bool
}

// HeldToken names the SCIM token whose SHA-256 is hash.
func HeldToken(hash string) SCIMHeld { return SCIMHeld{hash: hash} }

// AnySCIMToken is a write made under no request's token, which the login's
// stored token does not decide.
var AnySCIMToken = SCIMHeld{any: true}

// loadSCIMLoginHeld is loadSCIMLogin for a write made under held: the login
// must still hold exactly the token held names, or the write is
// ErrNoSCIMToken; AnySCIMToken alone skips the check. A request is admitted
// by its token before its body is read, so this check, in the write's own
// transaction, is what keeps a request admitted under a token the
// administrator has since rotated or revoked from changing anything. Runs
// inside tx.
func loadSCIMLoginHeld(tx *sql.Tx, providerID string, held SCIMHeld) (scimLogin, error) {
	l, err := loadSCIMLogin(tx, providerID)
	if err != nil || held.any {
		return l, err
	}
	var hash sql.NullString
	if err := tx.QueryRow(`SELECT scim_token_hash FROM login_providers WHERE id = ?`, providerID).Scan(&hash); err != nil {
		return scimLogin{}, err
	}
	if held.hash == "" || !hash.Valid || subtle.ConstantTimeCompare([]byte(hash.String), []byte(held.hash)) != 1 {
		return scimLogin{}, ErrNoSCIMToken
	}
	return l, nil
}

// badExternalID is the refusal of the write of in: the bad externalId it
// sent when the login matches by the externalId, nil otherwise.
func (l scimLogin) badExternalID(in SCIMUserInput) error {
	if in.BadExternalID == nil || l.match != SCIMMatchExternalID {
		return nil
	}
	return in.BadExternalID
}

// matchValue is the value of the match attribute among u's.
func (l scimLogin) matchValue(u SCIMUser) string {
	if l.match == SCIMMatchUserName {
		return u.UserName
	}
	return u.ExternalID
}

// SetSCIMToken stores hash as the login's SCIM token, replacing any, stamped
// now. A login whose directory is none goes to DirectoryConnecting
// (setDirectoryStateTx); a connecting or active one keeps its state. An
// unknown login is ErrNoSuchProvider, and one whose pending slot holds
// details carrying another SCIM match than its live details (externalId
// for a login with none) ErrSCIMMatchWaiting, judged in the same
// transaction, since adopting them would change the match under the token.
// A slot that does not open under the volume's key is no refusal: it can
// never be adopted.
func (db *DB) SetSCIMToken(providerID, hash string, now time.Time) error {
	return db.write(func(tx *sql.Tx) error {
		login, err := loadSCIMLogin(tx, providerID)
		if err != nil {
			return err
		}
		pend, err := db.openPendingTx(tx, providerID)
		switch {
		case errors.Is(err, ErrLoginExpired), errors.Is(err, volsecret.ErrUnreadable):
		case err != nil:
			return err
		case SCIMMatchOf(pend.Settings) != login.match:
			return ErrSCIMMatchWaiting
		}
		if _, err := tx.Exec(`UPDATE login_providers SET scim_token_hash = ?, scim_token_at = ? WHERE id = ?`,
			hash, toNS(now), providerID); err != nil {
			return err
		}
		if login.state != "" {
			return nil
		}
		return setDirectoryStateTx(tx, providerID, DirectoryConnecting, now)
	})
}

// RevokeSCIMToken removes the login's SCIM token, takes its directory to
// none at now (setDirectoryStateTx) and releases the groups it pushed
// (releaseSCIMGroupsTx), in one write. The pushed rows stay. A login holding
// no token is ErrNoSCIMToken, an unknown one ErrNoSuchProvider.
func (db *DB) RevokeSCIMToken(providerID string, now time.Time) error {
	return db.write(func(tx *sql.Tx) error {
		var hash sql.NullString
		err := tx.QueryRow(`SELECT scim_token_hash FROM login_providers WHERE id = ?`, providerID).Scan(&hash)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoSuchProvider
		}
		if err != nil {
			return err
		}
		if !hash.Valid {
			return ErrNoSCIMToken
		}
		if _, err := tx.Exec(`UPDATE login_providers SET scim_token_hash = NULL, scim_token_at = NULL WHERE id = ?`,
			providerID); err != nil {
			return err
		}
		if err := releaseSCIMGroupsTx(tx, providerID); err != nil {
			return err
		}
		return setDirectoryStateTx(tx, providerID, "", now)
	})
}

// SCIMTokenHolder answers the login holding a SCIM token and the token's
// hash, or ErrNoSCIMToken when no login holds one.
func (db *DB) SCIMTokenHolder() (providerID, hash string, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT id, scim_token_hash FROM login_providers WHERE scim_token_hash IS NOT NULL
			ORDER BY created_at, id LIMIT 1`).Scan(&providerID, &hash)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNoSCIMToken
	}
	return providerID, hash, err
}

// TouchSCIM records now as the login's last SCIM request when the one
// recorded is a minute old or more, or none is; a request inside the minute
// takes no write. An unknown login is ErrNoSuchProvider.
func (db *DB) TouchSCIM(providerID string, now time.Time) error {
	var last sql.NullInt64
	err := db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT scim_last_request_at FROM login_providers WHERE id = ?`, providerID).Scan(&last)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoSuchProvider
	}
	if err != nil {
		return err
	}
	if last.Valid && now.Sub(fromNS(last.Int64)) < time.Minute {
		return nil
	}
	return db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE login_providers SET scim_last_request_at = ?1
			WHERE id = ?2 AND (scim_last_request_at IS NULL OR scim_last_request_at <= ?3)`,
			toNS(now), providerID, toNS(now.Add(-time.Minute)))
		return err
	})
}

const scimUserCols = `s.id, coalesce(s.external_id, ''), s.user_name, coalesce(s.display_name, ''),
	coalesce(s.given_name, ''), coalesce(s.family_name, ''), coalesce(s.formatted, ''), coalesce(s.email, ''),
	s.active, coalesce(s.subject, ''), coalesce(s.state, ''), coalesce(s.conflict_reason, ''), s.inactive_since,
	s.created_at, s.modified_at, coalesce(i.username, ''), coalesce(s.email_type, '')`

// scimUserFrom is the FROM clause scimUserCols read: each row with the
// identity bound at its login to its subject.
const scimUserFrom = ` FROM scim_users s
	LEFT JOIN user_identities i ON i.provider_id = s.provider_id AND i.subject = s.subject`

// scimUserFromBy is scimUserFrom reading scim_users through the named index.
// A read by subject or externalId names its column's index: SQLite's
// planner, holding no statistics, otherwise walks every row of the login by
// the primary key whenever the read needs a column the index does not hold.
func scimUserFromBy(index string) string {
	return ` FROM scim_users s INDEXED BY ` + index + `
	LEFT JOIN user_identities i ON i.provider_id = s.provider_id AND i.subject = s.subject`
}

// scanSCIMUser reads one row of scimUserCols, then any columns after them
// into extra.
func scanSCIMUser(row interface{ Scan(...any) error }, extra ...any) (SCIMUser, error) {
	var u SCIMUser
	var active int
	var inactive sql.NullInt64
	var created, modified int64
	dest := append([]any{&u.ID, &u.ExternalID, &u.UserName, &u.DisplayName, &u.GivenName, &u.FamilyName, &u.Formatted,
		&u.Email, &active, &u.Subject, &u.State, &u.ConflictReason, &inactive, &created, &modified, &u.Username,
		&u.EmailType}, extra...)
	if err := row.Scan(dest...); err != nil {
		return SCIMUser{}, err
	}
	u.Active, u.InactiveSince = active != 0, fromNSPtr(inactive)
	u.CreatedAt, u.ModifiedAt = fromNS(created), fromNS(modified)
	return u, nil
}

// scimUserWhere reads the one user of the login the condition selects, or
// answers ErrNoSuchSCIM. where names the row as s.
func scimUserWhere(tx *sql.Tx, providerID, where string, args ...any) (SCIMUser, error) {
	u, err := scanSCIMUser(tx.QueryRow(`SELECT `+scimUserCols+scimUserFrom+` WHERE s.provider_id = ? AND `+where,
		append([]any{providerID}, args...)...))
	if errors.Is(err, sql.ErrNoRows) {
		return SCIMUser{}, ErrNoSuchSCIM
	}
	return u, err
}

// checkSCIMUserInput refuses a user without a userName.
func checkSCIMUserInput(in SCIMUserInput) error {
	if strings.TrimSpace(in.UserName) == "" {
		return errors.New("metadb: a SCIM user needs a userName")
	}
	return nil
}

// scimSubjectTaken refuses ErrSCIMUniqueness when a user of the login other
// than except holds value as its subject, in any state: a tie, once made,
// is held by one row alone. Runs inside tx.
func scimSubjectTaken(tx *sql.Tx, providerID, except, value string) error {
	if value == "" {
		return nil
	}
	var taken bool
	if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM scim_users WHERE provider_id = ? AND subject = ? AND id <> ?)`,
		providerID, value, except).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return ErrSCIMUniqueness
	}
	return nil
}

// scimUserTaken refuses ErrSCIMUniqueness when a user of the login other
// than except holds in's userName (folded) or its externalId, or holds as
// its subject in's value of the login's match (scimSubjectTaken). Runs
// inside tx.
func scimUserTaken(tx *sql.Tx, l scimLogin, providerID, except string, in SCIMUserInput) error {
	var taken bool
	if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM scim_users WHERE provider_id = ? AND user_name_fold = ? AND id <> ?)`,
		providerID, scimFold(in.UserName), except).Scan(&taken); err != nil {
		return err
	}
	if !taken && in.ExternalID != "" {
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM scim_users WHERE provider_id = ? AND external_id = ? AND id <> ?)`,
			providerID, in.ExternalID, except).Scan(&taken); err != nil {
			return err
		}
	}
	if taken {
		return ErrSCIMUniqueness
	}
	value := in.ExternalID
	if l.match == SCIMMatchUserName {
		value = in.UserName
	}
	return scimSubjectTaken(tx, providerID, except, value)
}

// sentOnto is prev's values with the attributes in marks sent taken from
// in (scim.User.Merge).
func sentOnto(prev SCIMUser, in SCIMUserInput) SCIMUserInput {
	toSCIM := func(in SCIMUserInput) scim.User {
		return scim.User{UserName: in.UserName, ExternalID: in.ExternalID, DisplayName: in.DisplayName, GivenName: in.GivenName,
			FamilyName: in.FamilyName, Formatted: in.Formatted, Email: in.Email, EmailType: in.EmailType, Active: in.Active,
			Sent: in.Sent}
	}
	cur := toSCIM(prev.input())
	cur.Merge(toSCIM(in))
	return SCIMUserInput{UserName: cur.UserName, ExternalID: cur.ExternalID, DisplayName: cur.DisplayName,
		GivenName: cur.GivenName, FamilyName: cur.FamilyName, Formatted: cur.Formatted, Email: cur.Email, EmailType: cur.EmailType,
		Active: cur.Active}
}

// settleSCIMUser is the row in makes of prev (nil on a create) at now under
// the login's match: the subject rule, the reactivation rule of the
// userName match, and when the row last turned inactive.
func settleSCIMUser(l scimLogin, prev *SCIMUser, in SCIMUserInput, now time.Time) SCIMUser {
	var next SCIMUser
	wasActive := true
	if prev != nil {
		next, wasActive = *prev, prev.Active
	} else {
		next.CreatedAt = now
	}
	next.UserName, next.ExternalID, next.DisplayName = in.UserName, in.ExternalID, in.DisplayName
	next.GivenName, next.FamilyName, next.Formatted, next.Email = in.GivenName, in.FamilyName, in.Formatted, in.Email
	next.EmailType = in.EmailType
	next.Active = wasActive
	if in.Active != nil {
		next.Active = *in.Active
	}
	next.ModifiedAt = now
	value := l.matchValue(next)
	switch {
	case next.Subject == "":
		next.State = SCIMStateNoID
		if usableSubject(value) {
			next.Subject, next.State = value, SCIMStateOK
		}
	case value == next.Subject:
		// The subject's value coming back ends a conflict the tie rule
		// raised, and no other.
		if next.State == SCIMStateConflict && next.ConflictReason == SCIMConflictMatch {
			next.State, next.ConflictReason = SCIMStateOK, ""
		}
	case usableSubject(value):
		next.State = SCIMStateConflict
		if next.ConflictReason != SCIMConflictReturned {
			next.ConflictReason = SCIMConflictMatch
		}
	}
	switch {
	case !next.Active && wasActive:
		next.InactiveSince = &now
	case next.Active && !wasActive:
		if l.match == SCIMMatchUserName && next.Subject != "" && prev.InactiveSince != nil &&
			now.Sub(*prev.InactiveSince) > SCIMReactivateAfter {
			next.State, next.ConflictReason = SCIMStateConflict, SCIMConflictReturned
		}
		next.InactiveSince = nil
	}
	return next
}

// SCIMCreateUser stores a new user of the login pushed at now and answers it.
// While the directory is active an active row with a usable subject admits
// its person in the same write (scimUserEffectTx: the account bound to the
// subject, or one made for it); while it is not, a person activating would
// make an account for can take back the match step (scimOwesMatchTx). A
// bad externalId held back from the push (in.BadExternalID) is refused with
// its *scim.Error when the login matches by the externalId and left out
// otherwise (scimLogin.badExternalID). A userName (in any case) or
// externalId another user of the login holds is ErrSCIMUniqueness, a login already holding its most users ErrSCIMFull, an
// unknown login ErrNoSuchProvider, and a login no longer holding the token
// held names (the one the request carried) ErrNoSCIMToken
// (loadSCIMLoginHeld); a refusal writes nothing.
func (db *DB) SCIMCreateUser(providerID string, in SCIMUserInput, now time.Time, held SCIMHeld) (u SCIMUser, eff SCIMEffect, err error) {
	if err := checkSCIMUserInput(in); err != nil {
		return SCIMUser{}, SCIMEffect{}, err
	}
	err = db.write(func(tx *sql.Tx) error {
		login, err := loadSCIMLoginHeld(tx, providerID, held)
		if err != nil {
			return err
		}
		if err := login.badExternalID(in); err != nil {
			return err
		}
		if err := scimUserTaken(tx, login, providerID, "", in); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM scim_users WHERE provider_id = ?`, providerID).Scan(&n); err != nil {
			return err
		}
		if n >= db.scimMaxUsers {
			return ErrSCIMFull
		}
		next := settleSCIMUser(login, nil, in, now)
		next.ID = newSCIMID()
		if err := writeSCIMUser(tx, providerID, next, true); err != nil {
			return err
		}
		if err := scimOwesMatchTx(tx, providerID, login, nil, next); err != nil {
			return err
		}
		if login.state == DirectoryActive {
			if eff, err = scimUserEffectTx(tx, providerID, nil, next, now); err != nil {
				return err
			}
		}
		u, err = scimUserWhere(tx, providerID, `s.id = ?`, next.ID)
		return err
	})
	if err != nil {
		return SCIMUser{}, SCIMEffect{}, err
	}
	db.notifyEffect(eff)
	return u, eff, nil
}

// notifyEffect wakes the change watchers when a SCIM write changed accounts
// or groups.
func (db *DB) notifyEffect(eff SCIMEffect) {
	if eff.Made != "" || eff.Unbound != "" || eff.Ended || eff.Left || eff.Returned || len(eff.Groups) > 0 {
		db.notify()
	}
}

// writeSCIMUser inserts u as a row of the login, or with update rewrites the
// row it names. Runs inside tx.
func writeSCIMUser(tx *sql.Tx, providerID string, u SCIMUser, insert bool) error {
	args := []any{nullIfEmpty(u.ExternalID), u.UserName, scimFold(u.UserName), nullIfEmpty(u.DisplayName),
		nullIfEmpty(u.GivenName), nullIfEmpty(u.FamilyName), nullIfEmpty(u.Formatted), nullIfEmpty(u.Email), u.Active,
		nullIfEmpty(u.Subject), nullIfEmpty(u.State), nullIfEmpty(u.ConflictReason), toNSPtr(u.InactiveSince),
		toNS(u.ModifiedAt), nullIfEmpty(u.EmailType), providerID, u.ID}
	if insert {
		_, err := tx.Exec(`INSERT INTO scim_users(external_id, user_name, user_name_fold, display_name, given_name,
			family_name, formatted, email, active, subject, state, conflict_reason, inactive_since, modified_at, email_type,
			provider_id, id, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, append(args, toNS(u.CreatedAt))...)
		return err
	}
	_, err := tx.Exec(`UPDATE scim_users SET external_id = ?, user_name = ?, user_name_fold = ?, display_name = ?,
		given_name = ?, family_name = ?, formatted = ?, email = ?, active = ?, subject = ?, state = ?, conflict_reason = ?,
		inactive_since = ?, modified_at = ?, email_type = ? WHERE provider_id = ? AND id = ?`, args...)
	return err
}

// SCIMUpdateUser rewrites the user id of the login at now. change receives
// the row's current values (Active set, nothing marked sent) and edits them;
// the attributes it marks in Sent are written, and every other keeps its
// stored value. The match attribute of a row with a subject is never
// emptied: an empty value sent for it is ignored. While the directory is
// active the change acts on accounts and groups in the same write
// (scimUserEffectTx); while it is not, it can take back the match step
// (scimOwesMatchTx). change runs inside the
// write and must not use db; its error is answered with nothing written. A
// malformed or unknown id is ErrNoSuchSCIM; the refusals of SCIMCreateUser
// apply.
func (db *DB) SCIMUpdateUser(providerID, id string, change func(*SCIMUserInput) error, now time.Time, held SCIMHeld) (u SCIMUser, eff SCIMEffect, err error) {
	if !scim.ValidID(id) {
		return SCIMUser{}, SCIMEffect{}, ErrNoSuchSCIM
	}
	err = db.write(func(tx *sql.Tx) error {
		login, err := loadSCIMLoginHeld(tx, providerID, held)
		if err != nil {
			return err
		}
		prev, err := scimUserWhere(tx, providerID, `s.id = ?`, id)
		if err != nil {
			return err
		}
		in := prev.input()
		if err := change(&in); err != nil {
			return err
		}
		if err := login.badExternalID(in); err != nil {
			return err
		}
		in = sentOnto(prev, in)
		if prev.Subject != "" && login.match == SCIMMatchExternalID && in.ExternalID == "" {
			in.ExternalID = prev.ExternalID
		}
		if err := checkSCIMUserInput(in); err != nil {
			return err
		}
		if err := scimUserTaken(tx, login, providerID, id, in); err != nil {
			return err
		}
		next := settleSCIMUser(login, &prev, in, now)
		if err := writeSCIMUser(tx, providerID, next, false); err != nil {
			return err
		}
		if err := scimOwesMatchTx(tx, providerID, login, &prev, next); err != nil {
			return err
		}
		if login.state == DirectoryActive {
			if eff, err = scimUserEffectTx(tx, providerID, &prev, next, now); err != nil {
				return err
			}
		}
		u, err = scimUserWhere(tx, providerID, `s.id = ?`, id)
		return err
	})
	if err != nil {
		return SCIMUser{}, SCIMEffect{}, err
	}
	db.notifyEffect(eff)
	return u, eff, nil
}

// SCIMDeleteUser forgets the user id of the login and its memberships of the
// login's groups; the identity bound to its subject stays. While the
// directory is active the subject of a row not in conflict is recorded
// deactivated and signed out in the same write (Ended), Account names the
// account bound to it, Left says whether the row let its person in, and the
// pushed groups the row let its person into are kept (keepSCIMGroupTx). A
// malformed or unknown id is ErrNoSuchSCIM; held is SCIMCreateUser's.
func (db *DB) SCIMDeleteUser(providerID, id string, now time.Time, held SCIMHeld) (eff SCIMEffect, err error) {
	if !scim.ValidID(id) {
		return SCIMEffect{}, ErrNoSuchSCIM
	}
	err = db.write(func(tx *sql.Tx) error {
		login, err := loadSCIMLoginHeld(tx, providerID, held)
		if err != nil {
			return err
		}
		prev, err := scimUserWhere(tx, providerID, `s.id = ?`, id)
		if err != nil {
			return err
		}
		groups, err := scimGroupsOfTx(tx, providerID, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM scim_users WHERE provider_id = ? AND id = ?`, providerID, id); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM scim_group_members WHERE provider_id = ? AND scim_user_id = ?`, providerID, id); err != nil {
			return err
		}
		if login.state != DirectoryActive {
			return nil
		}
		if prev.Subject != "" && prev.State != SCIMStateConflict {
			if eff.Ended, err = scimSignOutTx(tx, providerID, prev.Subject, scimCheckDeactivated, now); err != nil {
				return err
			}
		}
		if eff.Account, err = boundAccountTx(tx, providerID, prev.Subject); err != nil {
			return err
		}
		eff.Left = prev.admitted() && eff.Account != ""
		if prev.admitted() {
			eff.Groups, err = keepSCIMGroupsTx(tx, providerID, groups, now)
		}
		return err
	})
	if err != nil {
		return SCIMEffect{}, err
	}
	db.notifyEffect(eff)
	return eff, nil
}

// SCIMUser answers the user id of the login, or ErrNoSuchSCIM for a
// malformed or unknown id.
func (db *DB) SCIMUser(providerID, id string) (u SCIMUser, err error) {
	if !scim.ValidID(id) {
		return SCIMUser{}, ErrNoSuchSCIM
	}
	err = db.read(func(tx *sql.Tx) error {
		u, err = scimUserWhere(tx, providerID, `s.id = ?`, id)
		return err
	})
	return u, err
}

// scimBySubjectSQL reads the user of the login ?1 whose subject is ?2.
var scimBySubjectSQL = `SELECT ` + scimUserCols + scimUserFromBy("scim_users_subject") + ` WHERE s.provider_id = ? AND s.subject = ?`

// SCIMBySubject answers the user of the login whose subject is subject, or
// ErrNoSuchSCIM.
func (db *DB) SCIMBySubject(providerID, subject string) (u SCIMUser, err error) {
	if subject == "" {
		return SCIMUser{}, ErrNoSuchSCIM
	}
	err = db.read(func(tx *sql.Tx) error {
		u, err = scanSCIMUser(tx.QueryRow(scimBySubjectSQL, providerID, subject))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoSuchSCIM
		}
		return err
	})
	return u, err
}

// scimAssignedSQL answers, for the login ?1, whether its active directory
// (?3) refuses the subject ?2: no row of it is active and in the OK state.
const scimAssignedSQL = `SELECT directory_state IS ?3 AND scim_token_hash IS NOT NULL AND NOT EXISTS (
		SELECT 1 FROM scim_users INDEXED BY scim_users_subject WHERE provider_id = ?1 AND subject = ?2
			AND active = 1 AND state IS NULL)
	FROM login_providers WHERE id = ?1`

// pushedAssignedTx answers ErrNotAssigned when the directory of the login
// providerID is active and the login holds a SCIM token, so the rows its
// directory pushed say who is a member, and subject has no row there that
// is active and in the OK state; nil otherwise, and for a login that is not
// stored. Every mint of a sign-in the login vouches for asks it inside the
// transaction that mints, so a deactivation or an activation committed
// before the mint is the answer it reads.
func pushedAssignedTx(tx *sql.Tx, providerID, subject string) error {
	var refused bool
	err := tx.QueryRow(scimAssignedSQL, providerID, subject, DirectoryActive).Scan(&refused)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return err
	case refused:
		return ErrNotAssigned
	}
	return nil
}

// accountAssignedTx is pushedAssignedTx for a sign-in of the account u that
// one of its own devices approved: nil for an administrator, who signs in
// with a password whatever the directory says, for an account bound to no
// login, and for one bound to a login that is not ready (providerReady),
// which vouches for nobody; otherwise the answer of the login it is bound
// to (the identity IdentityOf answers) about its subject there. Runs inside
// tx.
func accountAssignedTx(tx *sql.Tx, u User) error {
	if u.IsAdmin() {
		return nil
	}
	id, err := identityWhere(tx, `username = ? ORDER BY bound_at, provider_id LIMIT 1`, u.Username)
	if errors.Is(err, ErrNoSuchIdentity) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := providerReady(tx, id.ProviderID); errors.Is(err, ErrProviderNotReady) {
		return nil
	} else if err != nil {
		return err
	}
	return pushedAssignedTx(tx, id.ProviderID, id.Subject)
}

// scimWhere is the condition and its arguments f selects rows of table alias
// s by, for a resource whose folded name column is foldCol and whose name
// attribute is nameAttr; none answers "1". An id filter naming a malformed
// id selects nothing, and runs no query on it. An attribute the resource is
// not filtered by is an error.
func scimWhere(f SCIMFilter, nameAttr, foldCol string) (string, []any, error) {
	switch f.Attr {
	case "":
		return "1", nil, nil
	case nameAttr:
		return `s.` + foldCol + ` = ?`, []any{scimFold(f.Value)}, nil
	case "externalId":
		return `s.external_id = ?`, []any{f.Value}, nil
	case "id":
		if !scim.ValidID(f.Value) {
			return "0", nil, nil
		}
		return `s.id = ?`, []any{f.Value}, nil
	}
	return "", nil, fmt.Errorf("metadb: no SCIM filter on %q", f.Attr)
}

// scimPage is the LIMIT and OFFSET of the 1-based page start of count rows.
func scimPage(start, count int) (limit, offset int) {
	return max(count, 0), max(start, 1) - 1
}

// scimUsersPageSQL is SCIMUsers' page of the login ?1's users the filter on
// attr selects, where being its condition (scimWhere), then LIMIT and OFFSET;
// a filter on externalId reads through its index.
func scimUsersPageSQL(attr, where string) string {
	from := scimUserFrom
	if attr == "externalId" {
		from = scimUserFromBy("scim_users_external")
	}
	return `SELECT ` + scimUserCols + from + ` WHERE s.provider_id = ? AND ` + where + ` ORDER BY s.id LIMIT ? OFFSET ?`
}

// SCIMUsers answers the page of the login's users f selects, starting at the
// 1-based start and at most count long, in the order of their ids, with how
// many f selects in all.
func (db *DB) SCIMUsers(providerID string, f SCIMFilter, start, count int) (out []SCIMUser, total int, err error) {
	where, args, err := scimWhere(f, "userName", "user_name_fold")
	if err != nil {
		return nil, 0, err
	}
	limit, offset := scimPage(start, count)
	err = db.read(func(tx *sql.Tx) error {
		args := append([]any{providerID}, args...)
		if err := tx.QueryRow(`SELECT count(*) FROM scim_users s WHERE s.provider_id = ? AND `+where, args...).Scan(&total); err != nil {
			return err
		}
		if limit == 0 {
			return nil
		}
		rows, err := tx.Query(scimUsersPageSQL(f.Attr, where), append(args, limit, offset)...)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			u, err := scanSCIMUser(rows)
			out = append(out, u)
			return err
		})
	})
	return out, total, err
}

// The states SCIMPeople lists a user in. A user is in exactly one: the
// first that holds of conflict (SCIMStateConflict), inactive, no-id
// (SCIMStateNoID) and member (active, in SCIMStateOK).
const (
	SCIMListConflict = "conflict"
	SCIMListInactive = "inactive"
	SCIMListNoID     = "no-id"
	SCIMListMember   = "member"
)

// SCIMListState is the one state SCIMPeople lists the user u in.
func SCIMListState(u SCIMUser) string {
	switch {
	case u.State == SCIMStateConflict:
		return SCIMListConflict
	case !u.Active:
		return SCIMListInactive
	case u.State == SCIMStateNoID:
		return SCIMListNoID
	}
	return SCIMListMember
}

// scimPeopleWhere maps each state SCIMPeople lists to its condition, the
// rows SCIMListState puts in that state and no other ("" every row).
var scimPeopleWhere = map[string]string{
	"":               "1",
	SCIMListConflict: "s.state = 'conflict'",
	SCIMListInactive: "s.active = 0 AND s.state IS NOT 'conflict'",
	SCIMListNoID:     "s.active = 1 AND s.state = 'no-id'",
	SCIMListMember:   "s.active = 1 AND s.state IS NULL",
}

// SCIMPeople answers at most limit of the login's users in state, one of
// the states SCIMListState answers ("" every one), ordered by folded
// userName after the cursor after ("" the first page), and the cursor of
// the next page, "" when there is none. A limit of 0 or less lists every
// one.
func (db *DB) SCIMPeople(providerID, state, after string, limit int) (out []SCIMUser, next string, err error) {
	where, ok := scimPeopleWhere[state]
	if !ok {
		return nil, "", fmt.Errorf("metadb: no SCIM people in state %q", state)
	}
	n := -1
	if limit > 0 {
		n = limit + 1
	}
	var folds []string
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT `+scimUserCols+`, s.user_name_fold`+scimUserFrom+`
			WHERE s.provider_id = ? AND s.user_name_fold > ? AND `+where+` ORDER BY s.user_name_fold LIMIT ?`,
			providerID, after, n)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var fold string
			u, err := scanSCIMUser(rows, &fold)
			if err != nil {
				return err
			}
			out, folds = append(out, u), append(folds, fold)
			return nil
		})
	})
	if err != nil {
		return nil, "", err
	}
	if limit > 0 && len(out) > limit {
		out, next = out[:limit], folds[limit-1]
	}
	return out, next, nil
}

// SCIMPeopleCursor is the cursor SCIMPeople lists the users after the user
// u at: its folded userName.
func SCIMPeopleCursor(u SCIMUser) string { return scimFold(u.UserName) }

const scimGroupCols = `s.id, coalesce(s.external_id, ''), s.display_name, coalesce(s.group_id, ''), s.created_at, s.modified_at`

func scanSCIMGroup(row interface{ Scan(...any) error }) (SCIMGroup, error) {
	var g SCIMGroup
	var created, modified int64
	if err := row.Scan(&g.ID, &g.ExternalID, &g.DisplayName, &g.GroupID, &created, &modified); err != nil {
		return SCIMGroup{}, err
	}
	g.CreatedAt, g.ModifiedAt = fromNS(created), fromNS(modified)
	return g, nil
}

// scimGroupTx reads the group id of the login, with its members when
// members is set, or answers ErrNoSuchSCIM. Runs inside tx.
func scimGroupTx(tx *sql.Tx, providerID, id string, members bool) (SCIMGroup, error) {
	g, err := scanSCIMGroup(tx.QueryRow(`SELECT `+scimGroupCols+` FROM scim_groups s WHERE s.provider_id = ? AND s.id = ?`,
		providerID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return SCIMGroup{}, ErrNoSuchSCIM
	}
	if err != nil || !members {
		return g, err
	}
	g.Members, err = scimMembersTx(tx, providerID, id)
	return g, err
}

// scimMembersTx is the SCIM user ids of the group id of the login, sorted.
// Runs inside tx.
func scimMembersTx(tx *sql.Tx, providerID, id string) ([]string, error) {
	groupMemberReads.Add(1)
	members, err := queryStrings(tx, `SELECT scim_user_id FROM scim_group_members
		WHERE provider_id = ? AND scim_group_id = ? ORDER BY scim_user_id`, providerID, id)
	if members == nil && err == nil {
		members = []string{}
	}
	return members, err
}

// checkSCIMGroupInput refuses a group without a displayName, and one of
// more than scim.MaxMembers members with ErrSCIMFull.
func checkSCIMGroupInput(in SCIMGroupInput) error {
	if strings.TrimSpace(in.DisplayName) == "" {
		return errors.New("metadb: a SCIM group needs a displayName")
	}
	if len(in.Members) > scim.MaxMembers {
		return ErrSCIMFull
	}
	return nil
}

// scimGroupTaken refuses ErrSCIMUniqueness when a group of the login other
// than except holds displayName, folded. Runs inside tx.
func scimGroupTaken(tx *sql.Tx, providerID, except, displayName string) error {
	var taken bool
	if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM scim_groups WHERE provider_id = ? AND display_fold = ? AND id <> ?)`,
		providerID, scimFold(displayName), except).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return ErrSCIMUniqueness
	}
	return nil
}

// setSCIMMembers makes the members of the group id of the login exactly the
// users of members that are rows of the login; an entry that is no ValidID,
// names no user of the login or repeats one is dropped. Runs inside tx.
func setSCIMMembers(tx *sql.Tx, providerID, id string, members []string) error {
	current, err := scimMembersTx(tx, providerID, id)
	if err != nil {
		return err
	}
	want := make(map[string]bool, len(members))
	for _, m := range members {
		if scim.ValidID(m) {
			want[m] = true
		}
	}
	for _, m := range current {
		if want[m] {
			delete(want, m)
			continue
		}
		if _, err := tx.Exec(`DELETE FROM scim_group_members WHERE provider_id = ? AND scim_group_id = ? AND scim_user_id = ?`,
			providerID, id, m); err != nil {
			return err
		}
	}
	if len(want) == 0 {
		return nil
	}
	add, err := tx.Prepare(`INSERT INTO scim_group_members(provider_id, scim_group_id, scim_user_id)
		SELECT ?1, ?2, id FROM scim_users WHERE provider_id = ?1 AND id = ?3`)
	if err != nil {
		return err
	}
	defer add.Close()
	for m := range want {
		if _, err := add.Exec(providerID, id, m); err != nil {
			return err
		}
	}
	return nil
}

// SCIMCreateGroup stores a new group of the login pushed at now, with the
// members that name users of the login, and answers it with its members.
// While the directory is active the group gets its HyperDrop group and
// members in the same write (keepSCIMGroupTx). A displayName (in any case)
// another group of the login holds is
// ErrSCIMUniqueness; a login already holding its most groups, or more than
// scim.MaxMembers members, ErrSCIMFull; an unknown login ErrNoSuchProvider;
// held is SCIMCreateUser's. A refusal writes nothing.
func (db *DB) SCIMCreateGroup(providerID string, in SCIMGroupInput, now time.Time, held SCIMHeld) (g SCIMGroup, eff SCIMEffect, err error) {
	if err := checkSCIMGroupInput(in); err != nil {
		return SCIMGroup{}, SCIMEffect{}, err
	}
	err = db.write(func(tx *sql.Tx) error {
		login, err := loadSCIMLoginHeld(tx, providerID, held)
		if err != nil {
			return err
		}
		if err := scimGroupTaken(tx, providerID, "", in.DisplayName); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM scim_groups WHERE provider_id = ?`, providerID).Scan(&n); err != nil {
			return err
		}
		if n >= db.scimMaxGroups {
			return ErrSCIMFull
		}
		id := newSCIMID()
		if _, err := tx.Exec(`INSERT INTO scim_groups(provider_id, id, external_id, display_name, display_fold,
			created_at, modified_at) VALUES(?, ?, ?, ?, ?, ?, ?)`, providerID, id, nullIfEmpty(in.ExternalID),
			in.DisplayName, scimFold(in.DisplayName), toNS(now), toNS(now)); err != nil {
			return err
		}
		if err := setSCIMMembers(tx, providerID, id, in.Members); err != nil {
			return err
		}
		if login.state == DirectoryActive {
			if eff.Groups, err = keepSCIMGroupsTx(tx, providerID, []string{id}, now); err != nil {
				return err
			}
		}
		g, err = scimGroupTx(tx, providerID, id, true)
		return err
	})
	if err != nil {
		return SCIMGroup{}, SCIMEffect{}, err
	}
	db.notifyEffect(eff)
	return g, eff, nil
}

// SCIMUpdateGroup rewrites the group id of the login at now and answers it
// with its members. change receives the group's current values, members
// included and nothing marked sent, and edits them; the attributes it marks
// in Sent are written, and every other keeps its stored value. While the
// directory is active its HyperDrop group is renamed and its members
// written in the same write (keepSCIMGroupTx). change runs inside the write
// and must not use db; its error is answered with nothing written. A
// malformed or unknown id is ErrNoSuchSCIM; the refusals of SCIMCreateGroup
// apply.
func (db *DB) SCIMUpdateGroup(providerID, id string, change func(*SCIMGroupInput) error, now time.Time, held SCIMHeld) (g SCIMGroup, eff SCIMEffect, err error) {
	if !scim.ValidID(id) {
		return SCIMGroup{}, SCIMEffect{}, ErrNoSuchSCIM
	}
	err = db.write(func(tx *sql.Tx) error {
		login, err := loadSCIMLoginHeld(tx, providerID, held)
		if err != nil {
			return err
		}
		prev, err := scimGroupTx(tx, providerID, id, true)
		if err != nil {
			return err
		}
		cur := scim.Group{DisplayName: prev.DisplayName, ExternalID: prev.ExternalID, Members: slices.Clone(prev.Members)}
		in := prev.SCIMGroupInput
		if err := change(&in); err != nil {
			return err
		}
		cur.Merge(scim.Group{DisplayName: in.DisplayName, ExternalID: in.ExternalID, Members: in.Members, Sent: in.Sent})
		in = SCIMGroupInput{DisplayName: cur.DisplayName, ExternalID: cur.ExternalID, Members: cur.Members}
		if err := checkSCIMGroupInput(in); err != nil {
			return err
		}
		if err := scimGroupTaken(tx, providerID, id, in.DisplayName); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE scim_groups SET external_id = ?, display_name = ?, display_fold = ?, modified_at = ?
			WHERE provider_id = ? AND id = ?`, nullIfEmpty(in.ExternalID), in.DisplayName, scimFold(in.DisplayName),
			toNS(now), providerID, id); err != nil {
			return err
		}
		if err := setSCIMMembers(tx, providerID, id, in.Members); err != nil {
			return err
		}
		if login.state == DirectoryActive {
			if eff.Groups, err = keepSCIMGroupsTx(tx, providerID, []string{id}, now); err != nil {
				return err
			}
		}
		g, err = scimGroupTx(tx, providerID, id, true)
		return err
	})
	if err != nil {
		return SCIMGroup{}, SCIMEffect{}, err
	}
	db.notifyEffect(eff)
	return g, eff, nil
}

// SCIMDeleteGroup forgets the group id of the login and its members. While
// the directory is active the HyperDrop group that follows it is deleted in
// the same write, its grants with it (dropSCIMGroupTx); otherwise the next
// activation deletes it (dropOrphanSCIMGroupsTx). A malformed or unknown id
// is ErrNoSuchSCIM; held is SCIMCreateUser's.
func (db *DB) SCIMDeleteGroup(providerID, id string, now time.Time, held SCIMHeld) (eff SCIMEffect, err error) {
	if !scim.ValidID(id) {
		return SCIMEffect{}, ErrNoSuchSCIM
	}
	err = db.write(func(tx *sql.Tx) error {
		login, err := loadSCIMLoginHeld(tx, providerID, held)
		if err != nil {
			return err
		}
		prev, err := scimGroupTx(tx, providerID, id, false)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM scim_groups WHERE provider_id = ? AND id = ?`, providerID, id); err != nil {
			return err
		}
		if login.state != DirectoryActive {
			return nil
		}
		c, changed, err := dropSCIMGroupTx(tx, providerID, prev, now)
		if changed {
			eff.Groups = []SCIMGroupChange{c}
		}
		return err
	})
	if err != nil {
		return SCIMEffect{}, err
	}
	db.notifyEffect(eff)
	return eff, nil
}

// SCIMGroup answers the group id of the login, with its members when members
// is set, or ErrNoSuchSCIM for a malformed or unknown id.
func (db *DB) SCIMGroup(providerID, id string, members bool) (g SCIMGroup, err error) {
	if !scim.ValidID(id) {
		return SCIMGroup{}, ErrNoSuchSCIM
	}
	err = db.read(func(tx *sql.Tx) error {
		g, err = scimGroupTx(tx, providerID, id, members)
		return err
	})
	return g, err
}

// SCIMGroups answers the page of the login's groups f selects, starting at
// the 1-based start and at most count long, in the order of their ids, each
// with its members when members is set, and how many f selects in all.
func (db *DB) SCIMGroups(providerID string, f SCIMFilter, start, count int, members bool) (out []SCIMGroup, total int, err error) {
	where, args, err := scimWhere(f, "displayName", "display_fold")
	if err != nil {
		return nil, 0, err
	}
	limit, offset := scimPage(start, count)
	err = db.read(func(tx *sql.Tx) error {
		args := append([]any{providerID}, args...)
		if err := tx.QueryRow(`SELECT count(*) FROM scim_groups s WHERE s.provider_id = ? AND `+where, args...).Scan(&total); err != nil {
			return err
		}
		if limit == 0 {
			return nil
		}
		rows, err := tx.Query(`SELECT `+scimGroupCols+` FROM scim_groups s WHERE s.provider_id = ? AND `+where+
			` ORDER BY s.id LIMIT ? OFFSET ?`, append(args, limit, offset)...)
		if err != nil {
			return err
		}
		if err := eachRow(rows, func() error {
			g, err := scanSCIMGroup(rows)
			out = append(out, g)
			return err
		}); err != nil {
			return err
		}
		if !members {
			return nil
		}
		for i := range out {
			if out[i].Members, err = scimMembersTx(tx, providerID, out[i].ID); err != nil {
				return err
			}
		}
		return nil
	})
	return out, total, err
}
