package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"hyperdrop/server/internal/scim"
)

// What a SCIM directory does once it is active (DirectoryActive): it is the
// authority on who is a member of its login. A write of a pushed person or
// group, in its own transaction, then also changes accounts:
//
//   - a person whose row turns active with a usable subject (SCIMStateOK)
//     gets the account bound to that subject at the login, or one made for
//     them (provisionAccountTx); one active again is recorded a member;
//   - a person turned inactive, or deleted, is recorded deactivated and
//     signed out (pushCheckTx); a row newly in conflict signs its subject
//     out as not in the tenant;
//   - each pushed group has a HyperDrop group that follows it
//     (SCIMGroupPrefix + its id) and holds the accounts bound to its active
//     members in SCIMStateOK.
//
// Activation (ActivateSCIM) brings the accounts to what the rows say in one
// write; deactivation (DeactivateSCIM) only moves the state back to
// connecting.

// SCIMGroupPrefix starts the external id (groups.external_id) of a HyperDrop
// group that follows a pushed group: "scim/<scim group id>".
const SCIMGroupPrefix = "scim/"

// The membership answers a SCIM write records (recordCheckTx).
const (
	scimCheckMember      = "member"
	scimCheckDeactivated = "deactivated"
	scimCheckNotInTenant = "not_in_tenant"
)

// scimSignOutNamesMax is the most names SCIMPreview lists.
const scimSignOutNamesMax = 100

// ErrSCIMUnusableMatch is a conflict resolved while the row's current match
// value cannot be a subject (empty, longer than scimSubjectMax bytes, or
// holding a control character).
var ErrSCIMUnusableMatch = errors.New("this person's matching value cannot identify them")

// ErrGroupManaged is a hand rename, delete, follow or unfollow of a group a
// SCIM directory manages (IsSCIMGroup).
var ErrGroupManaged = errors.New("this group is managed by a company login's SCIM directory")

// IsSCIMGroup reports whether a SCIM directory manages the group: it follows
// a login's pushed group (its external id starts with SCIMGroupPrefix).
func IsSCIMGroup(g Group) bool {
	return g.ProviderID != "" && strings.HasPrefix(g.ExternalID, SCIMGroupPrefix)
}

// SCIMPreview is what activating a login's directory would do now: Pushed
// rows, Usable of them with a subject, Matched of those whose subject is
// bound at the login, ToMake active rows in SCIMStateOK whose subject is not
// bound (an account each), Conflicts rows in SCIMStateConflict; SignOut the
// accounts bound at the login holding a live sign-in a non-member answer
// ends (endedByAnswer) whose subject has no active row in SCIMStateOK,
// SignOutNames the display names (else usernames) of at most
// scimSignOutNamesMax of them, sorted; AdminPushed whether the acting
// administrator's own identity at the login has an active row in
// SCIMStateOK.
type SCIMPreview struct {
	Pushed, Usable, Matched, ToMake, Conflicts, SignOut int
	SignOutNames                                        []string
	AdminPushed                                         bool
}

// SCIMNotReady is an activation refused before anything is written: Reason
// is "test-first" (the login holds no verified credentials), "mapping" (the
// acting administrator is not an active pushed person in SCIMStateOK) or
// "match-first" (the step matching existing accounts is not done).
type SCIMNotReady struct{ Reason string }

func (e *SCIMNotReady) Error() string {
	return "metadb: the SCIM directory cannot be activated yet: " + e.Reason
}

// SCIMSignOutChanged is an activation refused because it would now sign out
// Now accounts, not the number the administrator confirmed.
type SCIMSignOutChanged struct{ Now int }

func (e *SCIMSignOutChanged) Error() string {
	return fmt.Sprintf("metadb: activating the SCIM directory now signs out %d accounts", e.Now)
}

// SCIMActivation is what an activation did: SignedOut accounts it signed out
// and Made accounts it made, each named by username in SignedOutNames and
// MadeNames, every one of them; ReturnedNames the bound accounts it let back
// in, by username (scimReturnsTx); Groups HyperDrop groups it made or
// changed, each a GroupChanges entry.
type SCIMActivation struct {
	SignedOut, Made, Groups                  int
	SignedOutNames, MadeNames, ReturnedNames []string
	GroupChanges                             []SCIMGroupChange
}

// scimBy is who a SCIM write records as making a change: the login, as a
// sync of a followed group records itself.
func scimBy(providerID string) string { return "provider:" + providerID }

// admitted reports whether the row lets its person in: active, with a
// subject, in SCIMStateOK.
func (u SCIMUser) admitted() bool { return u.Active && u.Subject != "" && u.State == SCIMStateOK }

// personName is the name the row's person goes by: the displayName, else the
// formatted name, else the given and family names.
func (u SCIMUser) personName() string {
	for _, n := range []string{u.DisplayName, u.Formatted, u.GivenName + " " + u.FamilyName} {
		if n = strings.TrimSpace(n); n != "" {
			return n
		}
	}
	return ""
}

// provisionAccountTx makes the account of the pushed person u, whose subject
// no identity of the login holds: a user named
// freeUsername(UsernameFrom(name, email or userName)), with the login's
// default quota and default groups, holding ProviderPasswordMarker, bound to
// u's subject with the answer member at now, and no session. The login need
// not be on. It answers the account's username. Runs inside tx.
func provisionAccountTx(tx *sql.Tx, providerID string, u SCIMUser, now time.Time) (username string, err error) {
	var quota int64
	err = tx.QueryRow(`SELECT default_quota_bytes FROM login_providers WHERE id = ?`, providerID).Scan(&quota)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNoSuchProvider
	}
	if err != nil {
		return "", err
	}
	name, email := u.personName(), u.Email
	if email == "" {
		email = u.UserName
	}
	at := now
	acct, _, err := createBoundAccountTx(tx, NewBoundAccount{ProviderID: providerID, QuotaBytes: quota,
		Identity: Identity{Subject: u.Subject, Email: u.Email, DisplayName: name, LastCheck: scimCheckMember, LastCheckAt: &at}},
		UsernameFrom(name, email), now)
	if err != nil {
		return "", err
	}
	return acct.Username, nil
}

// boundAccountTx answers the account bound at the login to subject, "" for
// none. Runs inside tx.
func boundAccountTx(tx *sql.Tx, providerID, subject string) (string, error) {
	if subject == "" {
		return "", nil
	}
	id, err := identityWhere(tx, `provider_id = ? AND subject = ?`, providerID, subject)
	if errors.Is(err, ErrNoSuchIdentity) {
		return "", nil
	}
	return id.Username, err
}

// pushCheckTx records a SCIM directory's answer status for subject at the
// login, signing the account out with revoke (recordCheckTx), or answers
// ErrNoSuchIdentity. A push is ordered by its commit, not by its clock: an
// answer recorded at a later instant (a sign-in that recorded a member while
// the push waited for the write) never makes it skip, so it is stored at the
// later of now and that instant and always signs out what it ends. Runs
// inside tx.
func pushCheckTx(tx *sql.Tx, providerID, subject, status string, revoke bool, now time.Time) (ended bool, err error) {
	id, err := identityWhere(tx, `provider_id = ? AND subject = ?`, providerID, subject)
	if err != nil {
		return false, err
	}
	if id.LastCheckAt != nil && id.LastCheckAt.After(now) {
		now = *id.LastCheckAt
	}
	return recordCheckTx(tx, providerID, subject, status, revoke, now)
}

// scimSignOutTx records status for subject at the login and signs its account
// out (pushCheckTx with revoke), answering whether that ended anything; a
// subject no account is bound to ends nothing. Runs inside tx.
func scimSignOutTx(tx *sql.Tx, providerID, subject, status string, now time.Time) (bool, error) {
	ended, err := pushCheckTx(tx, providerID, subject, status, true, now)
	if errors.Is(err, ErrNoSuchIdentity) {
		return false, nil
	}
	return ended, err
}

// scimReturnsTx reports whether letting the person of subject in brings an
// account back: one is bound to subject at the login and the login's last
// recorded answer about it says it is no member. A subject no account is
// bound to, or one never answered about, brings nobody back. Runs inside
// tx.
func scimReturnsTx(tx *sql.Tx, providerID, subject string) (bool, error) {
	if subject == "" {
		return false, nil
	}
	id, err := identityWhere(tx, `provider_id = ? AND subject = ?`, providerID, subject)
	if errors.Is(err, ErrNoSuchIdentity) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return id.LastCheck != "" && id.LastCheck != scimCheckMember, nil
}

// scimAdmitTx lets the pushed person u in: the account bound to u's subject
// is recorded a member (pushCheckTx), or, with none bound, one is made
// (provisionAccountTx), whose username it answers. Runs inside tx.
func scimAdmitTx(tx *sql.Tx, providerID string, u SCIMUser, now time.Time) (made string, err error) {
	_, err = pushCheckTx(tx, providerID, u.Subject, scimCheckMember, false, now)
	if errors.Is(err, ErrNoSuchIdentity) {
		return provisionAccountTx(tx, providerID, u, now)
	}
	return "", err
}

// scimUserEffectTx is what a write taking a user row of the login from prev
// (nil for a create) to next does to accounts while the directory is
// active, in this order: a row newly in conflict signs its subject out as
// not in the tenant (Conflict); a row turned inactive signs its subject out
// as deactivated; either one Left when the row let its person in and an
// account is bound to its subject; a row that now lets its person in and did
// not admits them (scimAdmitTx: Made, and Returned when its subject's bound
// account was last recorded as no member, scimReturnsTx: a person
// reactivated, created again after a DELETE, or out of a conflict). Account
// is the account bound to next's subject afterwards. When whether the row lets its person in changed, every pushed
// group it is a member of is kept (keepSCIMGroupTx). Runs inside tx.
func scimUserEffectTx(tx *sql.Tx, providerID string, prev *SCIMUser, next SCIMUser, now time.Time) (eff SCIMEffect, err error) {
	was := prev != nil && prev.admitted()
	switch {
	case next.State == SCIMStateConflict && (prev == nil || prev.State != SCIMStateConflict):
		eff.Conflict, eff.Left = true, was
		eff.Ended, err = scimSignOutTx(tx, providerID, next.Subject, scimCheckNotInTenant, now)
	case next.State != SCIMStateConflict && next.Subject != "" && prev != nil && prev.Active && !next.Active:
		eff.Left = was
		eff.Ended, err = scimSignOutTx(tx, providerID, next.Subject, scimCheckDeactivated, now)
	case next.admitted() && !was:
		eff.Returned, err = scimReturnsTx(tx, providerID, next.Subject)
		if err == nil {
			eff.Made, err = scimAdmitTx(tx, providerID, next, now)
		}
	}
	if err != nil {
		return SCIMEffect{}, err
	}
	if eff.Account, err = boundAccountTx(tx, providerID, next.Subject); err != nil {
		return SCIMEffect{}, err
	}
	eff.Left = eff.Left && eff.Account != ""
	if was == next.admitted() {
		return eff, nil
	}
	groups, err := scimGroupsOfTx(tx, providerID, next.ID)
	if err != nil {
		return SCIMEffect{}, err
	}
	eff.Groups, err = keepSCIMGroupsTx(tx, providerID, groups, now)
	return eff, err
}

// scimGroupsOfTx answers the pushed groups of the login the user id is a
// member of, by id. Runs inside tx.
func scimGroupsOfTx(tx *sql.Tx, providerID, userID string) ([]string, error) {
	return queryStrings(tx, `SELECT scim_group_id FROM scim_group_members WHERE provider_id = ? AND scim_user_id = ?
		ORDER BY scim_group_id`, providerID, userID)
}

// keepSCIMGroupsTx keeps each pushed group of ids (keepSCIMGroupTx) and
// answers the changes it made, in ids' order. Runs inside tx.
func keepSCIMGroupsTx(tx *sql.Tx, providerID string, ids []string, now time.Time) ([]SCIMGroupChange, error) {
	var out []SCIMGroupChange
	for _, id := range ids {
		c, changed, err := keepSCIMGroupTx(tx, providerID, id, now)
		if err != nil {
			return nil, err
		}
		if changed {
			out = append(out, c)
		}
	}
	return out, nil
}

// keepSubjectGroupsTx keeps, while the directory of the login is active,
// every pushed group of the login that a row holding subject is a member of
// (keepSCIMGroupsTx), so the HyperDrop groups hold the accounts bound to
// their members once an account is bound to subject or unbound from it. It
// answers the changes it made; while the directory is not active, or for a
// login that is not stored, it changes nothing. Runs inside tx.
func keepSubjectGroupsTx(tx *sql.Tx, providerID, subject string, now time.Time) ([]SCIMGroupChange, error) {
	active, err := directoryActiveTx(tx, providerID)
	if err != nil || !active {
		return nil, err
	}
	ids, err := subjectSCIMGroupsTx(tx, providerID, subject)
	if err != nil {
		return nil, err
	}
	return keepSCIMGroupsTx(tx, providerID, ids, now)
}

// leaveSubjectGroupsTx takes the account username, unbound from subject at
// the login in this transaction, out of the HyperDrop groups of the pushed
// groups a row holding subject is a member of, and answers the changes it
// made. While the directory is active those groups are kept
// (keepSubjectGroupsTx), which takes the account out; in any other state
// each group that still follows its pushed group (one a deactivation froze)
// loses the account and gains nobody, so an unbound account keeps no
// pushed group's access whatever the directory's state. Runs inside tx.
func leaveSubjectGroupsTx(tx *sql.Tx, providerID, subject, username string, now time.Time) ([]SCIMGroupChange, error) {
	active, err := directoryActiveTx(tx, providerID)
	if err != nil {
		return nil, err
	}
	if active {
		return keepSubjectGroupsTx(tx, providerID, subject, now)
	}
	ids, err := subjectSCIMGroupsTx(tx, providerID, subject)
	if err != nil {
		return nil, err
	}
	var out []SCIMGroupChange
	for _, id := range ids {
		sg, err := scimGroupTx(tx, providerID, id, false)
		if err != nil {
			return nil, err
		}
		g, found, err := scimHyperDropGroupTx(tx, providerID, sg)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		var member bool
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM group_members WHERE group_id = ? AND username = ?)`,
			g.ID, username).Scan(&member); err != nil {
			return nil, err
		}
		if !member {
			continue
		}
		if err := removeMembers(tx, g, []string{username}, now); err != nil {
			return nil, err
		}
		out = append(out, SCIMGroupChange{GroupID: g.ID, Name: g.Name, Removed: []string{username}})
	}
	return out, nil
}

// directoryActiveTx reports whether the directory of the login is active;
// false for a login that is not stored. Runs inside tx.
func directoryActiveTx(tx *sql.Tx, providerID string) (bool, error) {
	var state sql.NullString
	err := tx.QueryRow(`SELECT directory_state FROM login_providers WHERE id = ?`, providerID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && state.String == DirectoryActive, err
}

// subjectSCIMGroupsTx answers the pushed groups of the login that a row
// holding subject is a member of, by id. Runs inside tx.
func subjectSCIMGroupsTx(tx *sql.Tx, providerID, subject string) ([]string, error) {
	return queryStrings(tx, `SELECT DISTINCT m.scim_group_id FROM scim_users s INDEXED BY scim_users_subject
		JOIN scim_group_members m ON m.provider_id = s.provider_id AND m.scim_user_id = s.id
		WHERE s.provider_id = ? AND s.subject = ? ORDER BY m.scim_group_id`, providerID, subject)
}

// scimGroupAccountsTx answers the accounts the HyperDrop group of the pushed
// group id holds: the accounts bound at the login to the subjects of its
// members that are active and in SCIMStateOK, by username. A member value
// that named a group, another login's row or nobody was never stored
// (setSCIMMembers), so it reaches nobody. Runs inside tx.
func scimGroupAccountsTx(tx *sql.Tx, providerID, id string) ([]string, error) {
	groupMemberReads.Add(1)
	return queryStrings(tx, `SELECT DISTINCT i.username FROM scim_group_members m
		JOIN scim_users s ON s.provider_id = m.provider_id AND s.id = m.scim_user_id
		JOIN user_identities i ON i.provider_id = s.provider_id AND i.subject = s.subject
		WHERE m.provider_id = ? AND m.scim_group_id = ? AND s.active = 1 AND s.state IS NULL
		ORDER BY i.username`, providerID, id)
}

// scimHyperDropGroupTx answers the HyperDrop group that follows the pushed
// group sg, found reports false when none does: sg names none, the group is
// gone, or it no longer follows sg. Runs inside tx.
func scimHyperDropGroupTx(tx *sql.Tx, providerID string, sg SCIMGroup) (g Group, found bool, err error) {
	if sg.GroupID == "" {
		return Group{}, false, nil
	}
	g, err = loadGroup(tx, sg.GroupID)
	if errors.Is(err, ErrNotFound) {
		return Group{}, false, nil
	}
	if err != nil {
		return Group{}, false, err
	}
	return g, g.ProviderID == providerID && g.ExternalID == SCIMGroupPrefix+sg.ID, nil
}

// scimReleasedGroupTx answers the group the pushed group sg names when it
// follows nothing: one a revoke released (releaseSCIMGroupsTx) that no
// administrator deleted or linked to a user group since. found reports false
// otherwise. Runs inside tx.
func scimReleasedGroupTx(tx *sql.Tx, sg SCIMGroup) (g Group, found bool, err error) {
	if sg.GroupID == "" {
		return Group{}, false, nil
	}
	g, err = loadGroup(tx, sg.GroupID)
	if errors.Is(err, ErrNotFound) {
		return Group{}, false, nil
	}
	if err != nil {
		return Group{}, false, err
	}
	return g, g.Builtin == "" && g.ProviderID == "" && g.ExternalID == "", nil
}

// keepSCIMGroupTx brings the HyperDrop group of the pushed group id of the
// login to what the directory says: a group a revoke released taken back
// (scimReleasedGroupTx), else made when it has none (named freeGroupName of
// its displayName, created by the login), following SCIMGroupPrefix + id and
// labelled with the displayName; renamed to freeGroupName of the displayName
// when taken back or when its label is not the displayName; and holding
// exactly scimGroupAccountsTx, written as replaceMembers writes and added by
// the login. It answers the change, and whether there was any. Runs inside
// tx.
func keepSCIMGroupTx(tx *sql.Tx, providerID, id string, now time.Time) (c SCIMGroupChange, changed bool, err error) {
	sg, err := scimGroupTx(tx, providerID, id, false)
	if err != nil {
		return SCIMGroupChange{}, false, err
	}
	g, found, err := scimHyperDropGroupTx(tx, providerID, sg)
	if err != nil {
		return SCIMGroupChange{}, false, err
	}
	released := false
	if !found {
		if g, released, err = scimReleasedGroupTx(tx, sg); err != nil {
			return SCIMGroupChange{}, false, err
		}
	}
	switch {
	case !found && !released:
		name, err := freeGroupName(tx, scimGroupBase(sg.DisplayName), "")
		if err != nil {
			return SCIMGroupChange{}, false, err
		}
		if g, err = createGroupTx(tx, name, scimBy(providerID), now); err != nil {
			return SCIMGroupChange{}, false, err
		}
		if err := followUserGroupTx(tx, g.ID, providerID, SCIMGroupPrefix+id, sg.DisplayName); err != nil {
			return SCIMGroupChange{}, false, err
		}
		if _, err := tx.Exec(`UPDATE scim_groups SET group_id = ? WHERE provider_id = ? AND id = ?`, g.ID, providerID, id); err != nil {
			return SCIMGroupChange{}, false, err
		}
		c.Created = true
	case released || g.ExternalLabel != sg.DisplayName:
		name, err := freeGroupName(tx, scimGroupBase(sg.DisplayName), g.ID)
		if err != nil {
			return SCIMGroupChange{}, false, err
		}
		if name != g.Name {
			if err := renameGroupTx(tx, g.ID, name); err != nil {
				return SCIMGroupChange{}, false, err
			}
			c.OldName, g.Name = g.Name, name
		}
		if err := followUserGroupTx(tx, g.ID, providerID, SCIMGroupPrefix+id, sg.DisplayName); err != nil {
			return SCIMGroupChange{}, false, err
		}
	}
	accounts, err := scimGroupAccountsTx(tx, providerID, id)
	if err != nil {
		return SCIMGroupChange{}, false, err
	}
	if c.Added, c.Removed, err = replaceMembers(tx, g, accounts, scimBy(providerID), now); err != nil {
		return SCIMGroupChange{}, false, err
	}
	c.GroupID, c.Name = g.ID, g.Name
	return c, c.Created || c.OldName != "" || len(c.Added) > 0 || len(c.Removed) > 0, nil
}

// dropSCIMGroupTx deletes the HyperDrop group that follows the pushed group
// sg, if one does (deleteGroupTx: its members leave, its grants go), and
// answers the change, and whether there was any. Runs inside tx.
func dropSCIMGroupTx(tx *sql.Tx, providerID string, sg SCIMGroup, now time.Time) (SCIMGroupChange, bool, error) {
	g, found, err := scimHyperDropGroupTx(tx, providerID, sg)
	if err != nil || !found {
		return SCIMGroupChange{}, false, err
	}
	if err := deleteGroupTx(tx, g.ID, scimBy(providerID), now); err != nil {
		return SCIMGroupChange{}, false, err
	}
	return SCIMGroupChange{GroupID: g.ID, Name: g.Name, Deleted: true}, true, nil
}

// scimGroupBase is the HyperDrop group name a pushed displayName becomes
// before numbering: in Unicode NFC, without control or format characters
// (which groupName refuses), trimmed and cut to groupNameMax characters;
// "Group" when nothing is left.
func scimGroupBase(display string) string {
	s := strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cc, unicode.Cf) {
			return -1
		}
		return r
	}, norm.NFC.String(display))
	s = cutRunes(strings.TrimSpace(s), groupNameMax)
	if s == "" {
		return "Group"
	}
	return s
}

// cutRunes is s cut to at most n characters, trimmed at its end.
func cutRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return strings.TrimSpace(string([]rune(s)[:n]))
}

// freeGroupName answers base, or the first of "base 2" … "base 20" that no
// group other than except holds, ignoring case, nor the Everyone group's
// name (nameHeld), else base with a random suffix of six hex digits
// (firstFree); base is cut so a suffixed name stays within groupNameMax
// characters. A group name has no extension, so the suffix always ends it.
// Runs inside tx.
func freeGroupName(tx *sql.Tx, base, except string) (string, error) {
	suffixed := func(suffix string) string { return cutRunes(base, groupNameMax-len(suffix)) + suffix }
	var name string
	_, err := firstFree(func(n int) string {
		if n == 1 {
			return base
		}
		return suffixed(" " + strconv.Itoa(n))
	}, func() string { return suffixed(" " + randomHex(3)) }, func(c string) (bool, error) {
		n, fold, err := groupName(c)
		if err != nil {
			return false, err
		}
		err = nameHeld(tx, fold, except)
		if errors.Is(err, ErrGroupExists) {
			return false, nil
		}
		name = n
		return err == nil, err
	})
	if err != nil {
		return "", err
	}
	return name, nil
}

// scimSignOut is one account an activation signs out: its username, the
// display name its identity carries, and its subject at the login.
type scimSignOut struct{ username, display, subject string }

// The reads of scim_users by subject below name scim_users_subject
// (scimUserFromBy says why).

// scimAdminPushedSQL answers whether the account ?2 is bound at the login ?1
// to the subject of an active row in the OK state.
const scimAdminPushedSQL = `SELECT EXISTS (SELECT 1 FROM user_identities i JOIN scim_users s INDEXED BY scim_users_subject
	ON s.provider_id = i.provider_id AND s.subject = i.subject
	WHERE i.provider_id = ? AND i.username = ? AND s.active = 1 AND s.state IS NULL)`

// scimSignOutSQL lists the accounts bound at the login ?1 whose subject has
// no active row in the OK state and that hold, at ?2, a sign-in a
// non-member answer would end (endedByAnswer over ?3, ?4, ?5): username,
// display name and subject.
var scimSignOutSQL = `SELECT i.username, coalesce(i.display_name, ''), i.subject FROM user_identities i
	WHERE i.provider_id = ?1
		AND NOT EXISTS (SELECT 1 FROM scim_users s INDEXED BY scim_users_subject
			WHERE s.provider_id = ?1 AND s.subject = i.subject AND s.active = 1 AND s.state IS NULL)
		AND EXISTS (SELECT 1 FROM tokens WHERE tokens.username = i.username
			AND (expires_at IS NULL OR expires_at > ?2) AND (kind IS NULL OR idle_until > ?2 OR (kind = 'agent' AND idle_until IS NULL))
			AND ` + endedByAnswer("i.username", "?3", "?4", "?5") + `)
	ORDER BY i.username`

// scimPreviewTx is SCIMPreview at now, answering also the accounts it counts
// in SignOut, by username. Runs inside tx.
func scimPreviewTx(tx *sql.Tx, providerID, admin string, now time.Time) (pv SCIMPreview, out []scimSignOut, err error) {
	if _, err := loadSCIMLogin(tx, providerID); err != nil {
		return SCIMPreview{}, nil, err
	}
	if err := tx.QueryRow(`SELECT count(*), count(s.subject), count(i.username),
		coalesce(sum(s.active = 1 AND s.state IS NULL AND s.subject IS NOT NULL AND i.username IS NULL), 0),
		coalesce(sum(s.state = 'conflict'), 0)
		FROM scim_users s LEFT JOIN user_identities i ON i.provider_id = s.provider_id AND i.subject = s.subject
		WHERE s.provider_id = ?`, providerID).Scan(&pv.Pushed, &pv.Usable, &pv.Matched, &pv.ToMake, &pv.Conflicts); err != nil {
		return SCIMPreview{}, nil, err
	}
	if err := tx.QueryRow(scimAdminPushedSQL, providerID, admin).Scan(&pv.AdminPushed); err != nil {
		return SCIMPreview{}, nil, err
	}
	rows, err := tx.Query(scimSignOutSQL, providerID, toNS(now), RoleAdmin, ProviderPasswordMarker, SignInMethodProvider)
	if err != nil {
		return SCIMPreview{}, nil, err
	}
	if err := eachRow(rows, func() error {
		var o scimSignOut
		if err := rows.Scan(&o.username, &o.display, &o.subject); err != nil {
			return err
		}
		out = append(out, o)
		return nil
	}); err != nil {
		return SCIMPreview{}, nil, err
	}
	pv.SignOut = len(out)
	pv.SignOutNames = []string{}
	for _, o := range out {
		name := o.display
		if name == "" {
			name = o.username
		}
		pv.SignOutNames = append(pv.SignOutNames, name)
	}
	slices.Sort(pv.SignOutNames)
	if len(pv.SignOutNames) > scimSignOutNamesMax {
		pv.SignOutNames = pv.SignOutNames[:scimSignOutNamesMax]
	}
	return pv, out, nil
}

// SetSCIMMatchDone records that an administrator has passed the match step
// of the login's SCIM directory, the step activating it waits for
// (SCIMMatchDone): with the people it pushed there to match the server's
// accounts to, so a login with no directory is ErrNoSCIMToken and one whose
// directory has pushed nobody ErrSCIMNobodyPushed, each writing nothing. An
// unknown login is ErrNoSuchProvider. A person pushed later whom activating
// would make an account for takes the step back while an account the step
// lists remains (scimOwesMatchTx).
func (db *DB) SetSCIMMatchDone(providerID string) error {
	return db.write(func(tx *sql.Tx) error {
		login, err := loadSCIMLogin(tx, providerID)
		if err != nil {
			return err
		}
		if login.state == "" {
			return ErrNoSCIMToken
		}
		var pushed bool
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM scim_users WHERE provider_id = ?)`, providerID).Scan(&pushed); err != nil {
			return err
		}
		if !pushed {
			return ErrSCIMNobodyPushed
		}
		_, err = tx.Exec(`UPDATE login_providers SET scim_match_done = 1 WHERE id = ?`, providerID)
		return err
	})
}

// scimOwesMatchTx takes back the directory's match step (scim_match_done)
// when a SCIM write, while the directory is not active, takes a person from
// prev (nil for a create) to next, one activating would make an account for
// (admitted, with no account bound to its subject) that prev was not, and
// the server holds an account the match step lists
// (unmatchedTeamAccountsFrom): that person may own one of those accounts, so
// activating waits for an administrator to pass the step again. Runs inside
// tx.
func scimOwesMatchTx(tx *sql.Tx, providerID string, l scimLogin, prev *SCIMUser, next SCIMUser) error {
	if l.state == DirectoryActive || !next.admitted() || (prev != nil && prev.admitted() && prev.Subject == next.Subject) {
		return nil
	}
	if bound, err := boundAccountTx(tx, providerID, next.Subject); err != nil || bound != "" {
		return err
	}
	_, err := tx.Exec(`UPDATE login_providers SET scim_match_done = NULL
		WHERE id = ? AND scim_match_done IS NOT NULL AND EXISTS (SELECT 1 `+unmatchedTeamAccountsFrom+`)`,
		providerID, EveryoneID, RoleAdmin)
	return err
}

// SCIMPreview answers what activating the login's directory would do now,
// for the administrator admin (SCIMPreview's fields). An unknown login is
// ErrNoSuchProvider.
func (db *DB) SCIMPreview(providerID, admin string) (pv SCIMPreview, err error) {
	err = db.read(func(tx *sql.Tx) error {
		pv, _, err = scimPreviewTx(tx, providerID, admin, time.Now())
		return err
	})
	return pv, err
}

// ActivateSCIM makes the login's directory the authority on who is a
// member, for the administrator admin who confirmed it signs out signOut
// accounts. It refuses, writing nothing and in this order: a login with no
// directory (ErrNoSCIMToken); one holding no verified credentials
// (SCIMNotReady "test-first"); admin not an active pushed person in
// SCIMStateOK (SCIMNotReady "mapping"); the directory's match step not done
// (SCIMMatchDone; SCIMNotReady "match-first"); a preview at now signing out other than
// signOut accounts (SCIMSignOutChanged). A directory already active writes
// nothing. Otherwise, in one write and in this order: every account the
// preview counts in SignOut is recorded not in the tenant and signed out
// (pushCheckTx); every active row in SCIMStateOK lets its person in as a
// push does (scimAdmitTx, by folded userName): the account bound to its
// subject is recorded a member, named in ReturnedNames when its last
// recorded answer said it was no member (scimReturnsTx), and a subject not
// bound gets an account (provisionAccountTx); every pushed group gets its
// HyperDrop group and members (keepSCIMGroupTx), after every HyperDrop group
// still following a pushed group the directory deleted while it was not
// active is deleted (dropOrphanSCIMGroupsTx); the state becomes
// DirectoryActive (setDirectoryStateTx, which takes the ends off the
// remaining sign-ins the login made); and the login stops making accounts
// for unknown members (auto_create off). An unknown login is
// ErrNoSuchProvider.
func (db *DB) ActivateSCIM(providerID, admin string, signOut int, now time.Time) (a SCIMActivation, err error) {
	err = db.write(func(tx *sql.Tx) error {
		p, err := loadProvider(tx, providerID)
		if err != nil {
			return err
		}
		if p.DirectoryState == "" {
			return ErrNoSCIMToken
		}
		if !p.HasCredentials || p.VerifiedAt == nil {
			return &SCIMNotReady{Reason: "test-first"}
		}
		pv, out, err := scimPreviewTx(tx, providerID, admin, now)
		if err != nil {
			return err
		}
		switch {
		case !pv.AdminPushed:
			return &SCIMNotReady{Reason: "mapping"}
		case !p.SCIMMatchDone:
			return &SCIMNotReady{Reason: "match-first"}
		case pv.SignOut != signOut:
			return &SCIMSignOutChanged{Now: pv.SignOut}
		case p.DirectoryState == DirectoryActive:
			return nil
		}
		for _, o := range out {
			ended, err := pushCheckTx(tx, providerID, o.subject, scimCheckNotInTenant, true, now)
			if err != nil {
				return err
			}
			if ended {
				a.SignedOutNames = append(a.SignedOutNames, o.username)
			}
		}
		admitted, err := scimRowsTx(tx, providerID, `s.active = 1 AND s.state IS NULL AND s.subject IS NOT NULL`)
		if err != nil {
			return err
		}
		for _, u := range admitted {
			returned, err := scimReturnsTx(tx, providerID, u.Subject)
			if err != nil {
				return err
			}
			made, err := scimAdmitTx(tx, providerID, u, now)
			if err != nil {
				return err
			}
			switch {
			case made != "":
				a.MadeNames = append(a.MadeNames, made)
			case returned:
				a.ReturnedNames = append(a.ReturnedNames, u.Username)
			}
		}
		if a.GroupChanges, err = dropOrphanSCIMGroupsTx(tx, providerID, now); err != nil {
			return err
		}
		groups, err := queryStrings(tx, `SELECT id FROM scim_groups WHERE provider_id = ? ORDER BY display_fold`, providerID)
		if err != nil {
			return err
		}
		kept, err := keepSCIMGroupsTx(tx, providerID, groups, now)
		if err != nil {
			return err
		}
		a.GroupChanges = append(a.GroupChanges, kept...)
		if err := setDirectoryStateTx(tx, providerID, DirectoryActive, now); err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE login_providers SET auto_create = 0 WHERE id = ?`, providerID)
		return err
	})
	if err != nil {
		return SCIMActivation{}, err
	}
	a.SignedOut, a.Made, a.Groups = len(a.SignedOutNames), len(a.MadeNames), len(a.GroupChanges)
	db.notify()
	return a, nil
}

// dropOrphanSCIMGroupsTx deletes every HyperDrop group that follows a pushed
// group of the login (SCIMGroupPrefix) no row of scim_groups names: one the
// directory deleted while it was not active, when its writes change no
// group. It answers a change for each, by name. Runs inside tx.
func dropOrphanSCIMGroupsTx(tx *sql.Tx, providerID string, now time.Time) ([]SCIMGroupChange, error) {
	groups, err := queryGroups(tx, `SELECT `+groupCols+` FROM groups g WHERE g.provider_id = ?1
		AND substr(g.external_id, 1, ?2) = ?3
		AND NOT EXISTS (SELECT 1 FROM scim_groups s WHERE s.provider_id = ?1 AND ?3 || s.id = g.external_id)`+groupOrder,
		providerID, len(SCIMGroupPrefix), SCIMGroupPrefix)
	if err != nil {
		return nil, err
	}
	var out []SCIMGroupChange
	for _, g := range groups {
		if err := deleteGroupTx(tx, g.ID, scimBy(providerID), now); err != nil {
			return nil, err
		}
		out = append(out, SCIMGroupChange{GroupID: g.ID, Name: g.Name, Deleted: true})
	}
	return out, nil
}

// releaseSCIMGroupsTx leaves every HyperDrop group that follows a pushed
// group of the login (SCIMGroupPrefix) following nothing, its members kept,
// so it is an ordinary group administrators change by hand. Each pushed
// group still names its released group (scim_groups.group_id), which an
// activation takes back (scimReleasedGroupTx). Runs inside tx.
func releaseSCIMGroupsTx(tx *sql.Tx, providerID string) error {
	_, err := tx.Exec(`UPDATE groups SET `+unlinked+` WHERE provider_id = ?1 AND substr(external_id, 1, ?2) = ?3`,
		providerID, len(SCIMGroupPrefix), SCIMGroupPrefix)
	return err
}

// scimRowsTx answers the user rows of the login the condition selects (the
// row as s, its bound identity as i), by folded userName. Runs inside tx.
func scimRowsTx(tx *sql.Tx, providerID, where string, args ...any) (out []SCIMUser, err error) {
	rows, err := tx.Query(`SELECT `+scimUserCols+scimUserFrom+` WHERE s.provider_id = ? AND `+where+
		` ORDER BY s.user_name_fold`, append([]any{providerID}, args...)...)
	if err != nil {
		return nil, err
	}
	err = eachRow(rows, func() error {
		u, err := scanSCIMUser(rows)
		out = append(out, u)
		return err
	})
	return out, err
}

// DeactivateSCIM takes the login's active directory back to connecting at
// now (setDirectoryStateTx, which gives the sign-ins the login made their
// ends); rows, accounts and groups stay. A directory that is not active is
// left as it is; an unknown login is ErrNoSuchProvider.
func (db *DB) DeactivateSCIM(providerID string, now time.Time) error {
	return db.write(func(tx *sql.Tx) error {
		login, err := loadSCIMLogin(tx, providerID)
		if err != nil || login.state != DirectoryActive {
			return err
		}
		return setDirectoryStateTx(tx, providerID, DirectoryConnecting, now)
	})
}

// ResolveSCIMConflict ends the conflict of the user id of the login at now,
// as an administrator decided. With samePerson the identity bound to the
// row's subject moves to the row's current match value (ErrIdentityTaken
// when another identity of the login holds it); without, the account bound
// to the subject is unbound at this login alone (unbindSubjectTx: Unbound
// names it, and the changes the unbind made to the HyperDrop groups come
// first in Groups). Either way the row's subject becomes its current match value,
// its state SCIMStateOK and its conflict reason none; while the directory is
// active the row then admits its person as any write does
// (scimUserEffectTx: the account bound to the value, or one made for it). A
// malformed or unknown id, or a row not in conflict, is ErrNoSuchSCIM; a
// current match value that cannot be a subject is ErrSCIMUnusableMatch;
// one another row of the login holds as its subject is ErrSCIMUniqueness.
func (db *DB) ResolveSCIMConflict(providerID, id string, samePerson bool, now time.Time) (eff SCIMEffect, err error) {
	if !scim.ValidID(id) {
		return SCIMEffect{}, ErrNoSuchSCIM
	}
	err = db.write(func(tx *sql.Tx) error {
		login, err := loadSCIMLogin(tx, providerID)
		if err != nil {
			return err
		}
		prev, err := scimUserWhere(tx, providerID, `s.id = ?`, id)
		if err != nil {
			return err
		}
		var unbound []SCIMGroupChange
		if prev.State != SCIMStateConflict {
			return ErrNoSuchSCIM
		}
		value := login.matchValue(prev)
		if !usableSubject(value) {
			return ErrSCIMUnusableMatch
		}
		if err := scimSubjectTaken(tx, providerID, id, value); err != nil {
			return err
		}
		old, err := boundAccountTx(tx, providerID, prev.Subject)
		if err != nil {
			return err
		}
		switch {
		case old == "":
		case samePerson && value != prev.Subject:
			if held, err := boundAccountTx(tx, providerID, value); err != nil {
				return err
			} else if held != "" {
				return ErrIdentityTaken
			}
			if _, err := tx.Exec(`UPDATE user_identities SET subject = ? WHERE provider_id = ? AND subject = ?`,
				value, providerID, prev.Subject); err != nil {
				return err
			}
		case !samePerson:
			if _, unbound, err = unbindSubjectTx(tx, providerID, prev.Subject, now); err != nil {
				return err
			}
		}
		next := prev
		next.Subject, next.State, next.ConflictReason, next.ModifiedAt = value, SCIMStateOK, "", now
		if err := writeSCIMUser(tx, providerID, next, false); err != nil {
			return err
		}
		if login.state == DirectoryActive {
			if eff, err = scimUserEffectTx(tx, providerID, &prev, next, now); err != nil {
				return err
			}
		}
		if !samePerson {
			eff.Unbound = old
		}
		eff.Groups = append(unbound, eff.Groups...)
		return nil
	})
	if err != nil {
		return SCIMEffect{}, err
	}
	db.notify()
	return eff, nil
}
