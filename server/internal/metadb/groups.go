package metadb

import (
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Group is one group of accounts. Builtin is "everyone" for the Everyone
// group and "" otherwise; ProviderID and ExternalID name the company-login
// user group it follows, "" for none (grouplinks.go), ExternalLabel is that
// user group's handle, SyncedAt the end of its last sync that worked (nil =
// none yet) and SyncError what kept the last sync from working ("" = it
// worked). Members counts its accounts.
type Group struct {
	ID, Name, Builtin, ProviderID, ExternalID, CreatedBy string
	ExternalLabel, SyncError                             string
	Enabled                                              bool
	CreatedAt                                            time.Time
	SyncedAt                                             *time.Time
	Members                                              int
}

// groupNameMax is the longest group name, in characters.
const groupNameMax = 64

// defaultGroupsSetting is the server setting holding the JSON array of group
// ids an account an administrator creates joins; absent reads as Everyone.
const defaultGroupsSetting = "default_groups"

const groupCols = `g.id, g.name, coalesce(g.builtin, ''), coalesce(g.provider_id, ''), coalesce(g.external_id, ''),
	g.created_by, g.enabled, g.created_at, (SELECT count(*) FROM group_members m WHERE m.group_id = g.id),
	coalesce(g.external_label, ''), g.synced_at, coalesce(g.sync_error, '')`

// groupOrder lists Everyone first, then by folded name.
const groupOrder = ` ORDER BY g.builtin IS NULL, g.name_fold, g.id`

func scanGroup(row interface{ Scan(...any) error }) (Group, error) {
	var g Group
	var created int64
	var synced sql.NullInt64
	if err := row.Scan(&g.ID, &g.Name, &g.Builtin, &g.ProviderID, &g.ExternalID, &g.CreatedBy, &g.Enabled, &created, &g.Members,
		&g.ExternalLabel, &synced, &g.SyncError); err != nil {
		return Group{}, err
	}
	g.CreatedAt, g.SyncedAt = fromNS(created), fromNSPtr(synced)
	return g, nil
}

func queryGroups(tx *sql.Tx, query string, args ...any) ([]Group, error) {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	var out []Group
	err = eachRow(rows, func() error {
		g, err := scanGroup(rows)
		if err != nil {
			return err
		}
		out = append(out, g)
		return nil
	})
	return out, err
}

func loadGroup(tx *sql.Tx, id string) (Group, error) {
	g, err := scanGroup(tx.QueryRow(`SELECT `+groupCols+` FROM groups g WHERE g.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Group{}, notFound("group " + id)
	}
	return g, err
}

// groupExists answers ErrNotFound unless id names a group. Runs inside tx.
func groupExists(tx *sql.Tx, id string) error {
	var one int
	err := tx.QueryRow(`SELECT 1 FROM groups WHERE id = ?`, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return notFound("group " + id)
	}
	return err
}

// groupName answers the stored name, in Unicode NFC, and its fold, trimmed, or ErrBadName
// when it is empty, longer than groupNameMax characters, or holds a control
// or format character (Unicode Cc or Cf: a tab, a zero-width space, a
// direction override), which would let two names look alike.
func groupName(name string) (string, string, error) {
	// One spelling a name: a composed and a decomposed "Café" are the same
	// group, stored composed.
	name = strings.TrimSpace(norm.NFC.String(name))
	if name == "" || utf8.RuneCountInString(name) > groupNameMax {
		return "", "", &namedError{msg: "a group name is 1 to 64 characters", is: ErrBadName}
	}
	if strings.ContainsFunc(name, func(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf) }) {
		return "", "", &namedError{msg: "a group name holds no control or invisible formatting characters", is: ErrBadName}
	}
	return name, strings.ToLower(name), nil
}

// nameHeld refuses ErrGroupExists when a group other than except holds the
// fold. The Everyone group's name is held whether or not its row exists yet,
// so creating Everyone never meets a group already named that way.
func nameHeld(tx *sql.Tx, fold, except string) error {
	if fold == "everyone" {
		return ErrGroupExists
	}
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM groups WHERE name_fold = ? AND id <> ?`, fold, except).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrGroupExists
	}
	return nil
}

// CreateGroup creates an enabled group named name (trimmed, 1 to 64
// characters, ErrBadName), refused with ErrGroupExists when another group's
// name is the same ignoring case.
func (db *DB) CreateGroup(name, by string, now time.Time) (g Group, err error) {
	if _, _, err := groupName(name); err != nil {
		return Group{}, err
	}
	err = db.write(func(tx *sql.Tx) error {
		g, err = createGroupTx(tx, name, by, now)
		return err
	})
	return g, err
}

// createGroupTx is CreateGroup inside the caller's transaction.
func createGroupTx(tx *sql.Tx, name, by string, now time.Time) (Group, error) {
	name, fold, err := groupName(name)
	if err != nil {
		return Group{}, err
	}
	if err := nameHeld(tx, fold, ""); err != nil {
		return Group{}, err
	}
	id := randomHex(8)
	if _, err := tx.Exec(`INSERT INTO groups(id, name, name_fold, enabled, created_by, created_at) VALUES(?, ?, ?, 1, ?, ?)`,
		id, name, fold, by, toNS(now)); err != nil {
		return Group{}, err
	}
	return loadGroup(tx, id)
}

// Group answers one group, or ErrNotFound.
func (db *DB) Group(id string) (g Group, err error) {
	err = db.read(func(tx *sql.Tx) error { g, err = loadGroup(tx, id); return err })
	return g, err
}

// Groups answers every group, Everyone first, then by name ignoring case.
func (db *DB) Groups() (out []Group, err error) {
	err = db.read(func(tx *sql.Tx) error {
		out, err = queryGroups(tx, `SELECT `+groupCols+` FROM groups g`+groupOrder)
		return err
	})
	return out, err
}

// GroupsOf answers the groups the account belongs to, in Groups' order. It
// reads the account's memberships and each of those groups, never the other
// groups.
func (db *DB) GroupsOf(username string) (out []Group, err error) {
	err = db.read(func(tx *sql.Tx) error {
		out, err = queryGroups(tx, `SELECT `+groupCols+` FROM group_members mine
			CROSS JOIN groups g ON g.id = mine.group_id
			WHERE mine.username = ?`+groupOrder, username)
		return err
	})
	return out, err
}

// RenameGroup renames a group under CreateGroup's name rules. The Everyone
// group is refused with ErrBuiltinGroup, a group a SCIM directory manages
// (IsSCIMGroup) with ErrGroupManaged, an unknown id with ErrNotFound.
func (db *DB) RenameGroup(id, name string) error {
	return db.write(func(tx *sql.Tx) error {
		if err := refuseManaged(tx, id); err != nil {
			return err
		}
		return renameGroupTx(tx, id, name)
	})
}

// renameGroupTx is RenameGroup inside the caller's transaction, renaming a
// managed group too.
func renameGroupTx(tx *sql.Tx, id, name string) error {
	g, err := loadGroup(tx, id)
	if err != nil {
		return err
	}
	if g.Builtin != "" {
		return ErrBuiltinGroup
	}
	name, fold, err := groupName(name)
	if err != nil {
		return err
	}
	if err := nameHeld(tx, fold, id); err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE groups SET name = ?, name_fold = ? WHERE id = ?`, name, fold, id)
	return err
}

// refuseManaged answers ErrGroupManaged when the group id is one a SCIM
// directory manages (IsSCIMGroup), and ErrNotFound when it is no group.
// Runs inside tx.
func refuseManaged(tx *sql.Tx, id string) error {
	g, err := loadGroup(tx, id)
	if err != nil {
		return err
	}
	if IsSCIMGroup(g) {
		return ErrGroupManaged
	}
	return nil
}

// DeleteGroup deletes a group with its memberships and grants, and takes it
// out of every list of default groups. Every member leaves first, as
// RemoveGroupMember leaves (leaveGroup), and every share it was granted
// records the group's removal by by in its history and writes its journal
// rows, as removing the grant would (recordChange). The Everyone group
// is refused with ErrBuiltinGroup, a group a SCIM directory manages
// (IsSCIMGroup) with ErrGroupManaged, an unknown id with ErrNotFound.
func (db *DB) DeleteGroup(id, by string, now time.Time) error {
	return db.commit(func(tx *sql.Tx) error {
		if err := refuseManaged(tx, id); err != nil {
			return err
		}
		return deleteGroupTx(tx, id, by, now)
	})
}

// deleteGroupTx is DeleteGroup inside the caller's transaction, deleting a
// managed group too.
func deleteGroupTx(tx *sql.Tx, id, by string, now time.Time) error {
	g, err := loadGroup(tx, id)
	if err != nil {
		return err
	}
	if g.Builtin != "" {
		return ErrBuiltinGroup
	}
	members, err := memberNamesTx(tx, id)
	if err != nil {
		return err
	}
	if err := removeMembers(tx, g, members, now); err != nil {
		return err
	}
	if err := dropDefaultGroup(tx, id); err != nil {
		return err
	}
	shares, err := ownedShares(tx, `SELECT gg.share_id, s.owner FROM share_group_grants gg
		JOIN shares s ON s.id = gg.share_id WHERE gg.group_id = ? ORDER BY gg.share_id`, id)
	if err != nil {
		return err
	}
	for _, s := range shares {
		if err := recordEvent(tx, s.id, by, ShareEventRemove, g.Name, now); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM groups WHERE id = ?`, id); err != nil {
		return err
	}
	return recordSharesChanged(tx, shares, now)
}

// dropDefaultGroup removes the group id from the server's default groups
// and from every login's, where each is stored. Runs inside tx.
func dropDefaultGroup(tx *sql.Tx, id string) error {
	without := func(raw string) (string, bool, error) {
		ids, err := parseGroupIDs(raw, true)
		if err != nil || !slices.Contains(ids, id) {
			return "", false, err
		}
		out, err := encodeGroupIDs(slices.DeleteFunc(ids, func(g string) bool { return g == id }))
		return out, true, err
	}
	raw, held, err := settingTx(tx, defaultGroupsSetting)
	if err != nil {
		return err
	}
	if held {
		out, changed, err := without(raw)
		if err != nil {
			return err
		}
		if changed {
			if err := setMeta(tx, settingPrefix+defaultGroupsSetting, out); err != nil {
				return err
			}
		}
	}
	type stored struct{ id, raw string }
	var providers []stored
	rows, err := tx.Query(`SELECT id, default_groups FROM login_providers WHERE default_groups IS NOT NULL`)
	if err != nil {
		return err
	}
	if err := eachRow(rows, func() error {
		var s stored
		if err := rows.Scan(&s.id, &s.raw); err != nil {
			return err
		}
		providers = append(providers, s)
		return nil
	}); err != nil {
		return err
	}
	for _, p := range providers {
		out, changed, err := without(p.raw)
		if err != nil {
			return err
		}
		if !changed {
			continue
		}
		if _, err := tx.Exec(`UPDATE login_providers SET default_groups = ? WHERE id = ?`, out, p.id); err != nil {
			return err
		}
	}
	return nil
}

// GroupMembersPage answers the group and up to limit of its accounts whose
// username sorts after the cursor ("" for the first page), by username, or
// ErrNotFound for an unknown group. Callers pass limit of at most 1 beyond
// the page they show to learn whether more remain.
func (db *DB) GroupMembersPage(id, after string, limit int) (g Group, out []Person, err error) {
	err = db.read(func(tx *sql.Tx) error {
		if g, err = loadGroup(tx, id); err != nil {
			return err
		}
		out, err = queryPeople(tx, `SELECT u.username, `+displayNameOf+` FROM group_members m
			JOIN users u ON u.username = m.username WHERE m.group_id = ? AND u.username > ? ORDER BY u.username LIMIT ?`,
			id, after, limit)
		return err
	})
	if err != nil {
		return Group{}, nil, err
	}
	return g, out, nil
}

// GroupIDsByAccount answers every account's group ids, sorted, for the
// accounts that belong to any group.
func (db *DB) GroupIDsByAccount() (out map[string][]string, err error) {
	out = map[string][]string{}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT username, group_id FROM group_members ORDER BY username, group_id`)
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

func memberNamesTx(tx *sql.Tx, id string) ([]string, error) {
	groupMemberReads.Add(1)
	return queryStrings(tx, `SELECT username FROM group_members WHERE group_id = ? ORDER BY username`, id)
}

// AddGroupMember adds the account to the group (ErrNotFound for an unknown
// group, ErrUserNotFound for an unknown account, ErrGroupFollows for a group
// that follows a user group); adding a member again changes nothing. A new
// member of an enabled group gets a grant row for every share the group
// holds that it does not own.
func (db *DB) AddGroupMember(id, username, by string, now time.Time) error {
	return db.commit(func(tx *sql.Tx) error {
		g, err := loadGroup(tx, id)
		if err != nil {
			return err
		}
		if err := refuseFollowed(g); err != nil {
			return err
		}
		_, err = joinGroup(tx, id, username, by, now)
		return err
	})
}

// RemoveGroupMember removes the account from the group (ErrNotFound for an
// unknown group, ErrBuiltinGroup for Everyone, which holds every account,
// ErrGroupFollows for a group that follows a user group); removing a
// non-member changes nothing. The leave is leaveGroup's.
func (db *DB) RemoveGroupMember(id, username string, now time.Time) error {
	return db.commit(func(tx *sql.Tx) error {
		g, err := loadGroup(tx, id)
		if err != nil {
			return err
		}
		if g.Builtin != "" {
			return ErrBuiltinGroup
		}
		if err := refuseFollowed(g); err != nil {
			return err
		}
		_, err = leaveGroup(tx, g, []string{username}, now)
		return err
	})
}

// replaceMembers makes the existing group's members exactly usernames,
// writing only the difference: accounts that leave do so as leaveGroup
// removes a member, accounts that join as joinGroup adds one. It answers
// the accounts that joined, in usernames' order, and those that left, in
// the order the members are listed (memberNamesTx). Runs inside tx.
func replaceMembers(tx *sql.Tx, g Group, usernames []string, by string, now time.Time) (joined, leaving []string, err error) {
	want := unique(usernames)
	have, err := memberNamesTx(tx, g.ID)
	if err != nil {
		return nil, nil, err
	}
	wanted := make(map[string]bool, len(want))
	for _, u := range want {
		wanted[u] = true
	}
	member := make(map[string]bool, len(have))
	for _, u := range have {
		member[u] = true
		if !wanted[u] {
			leaving = append(leaving, u)
		}
	}
	if err := removeMembers(tx, g, leaving, now); err != nil {
		return nil, nil, err
	}
	// A member who stays is no join: its row stands, and its account
	// exists, since a deleted account takes its memberships with it.
	for _, u := range want {
		if member[u] {
			continue
		}
		ok, err := insertMember(tx, g.ID, u, by, now)
		if err != nil {
			return nil, nil, err
		}
		if ok {
			joined = append(joined, u)
		}
	}
	if err := announceGroupShares(tx, g.ID, joined, now); err != nil {
		return nil, nil, err
	}
	return joined, leaving, nil
}

// unique answers ids without repeats, in their first order.
func unique(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// joinGroup adds the account to the existing group and answers whether it
// was not a member before; an unknown account is ErrUserNotFound. A new
// member of an enabled group gets its shares announced (announceGroupShares).
func joinGroup(tx *sql.Tx, groupID, username, by string, now time.Time) (bool, error) {
	joined, err := insertMember(tx, groupID, username, by, now)
	if err != nil || !joined {
		return false, err
	}
	return true, announceGroupShares(tx, groupID, []string{username}, now)
}

// insertMember is joinGroup without the announcement: it adds the account
// to the existing group and answers whether it was not a member before; an
// unknown account is ErrUserNotFound.
func insertMember(tx *sql.Tx, groupID, username, by string, now time.Time) (bool, error) {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM users WHERE username = ?`, username).Scan(&n); err != nil {
		return false, err
	}
	if n == 0 {
		return false, ErrUserNotFound
	}
	res, err := tx.Exec(`INSERT INTO group_members(group_id, username, added_at, added_by) VALUES(?, ?, ?, ?)
		ON CONFLICT(group_id, username) DO NOTHING`, groupID, username, toNS(now), by)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	return true, nil
}

// announceGroupShares writes each account of usernames, which holds no
// name twice, a grant row for every share the group is granted that the
// account does not own and whose grant another account made
// (grantsReaching), when the group is enabled: a client synced before the
// account joined learns of them on its next read of the journal. The rows
// are written account by account, each account's by share id.
func announceGroupShares(tx *sql.Tx, groupID string, usernames []string, now time.Time) error {
	if len(usernames) == 0 {
		return nil
	}
	_, err := recordGrantChanges(tx, now, `SELECT j.value, gg.share_id, '`+grantChangeGrant+`', 0, NULL
		FROM json_each(?) j CROSS JOIN share_group_grants gg
		JOIN groups g ON g.id = gg.group_id AND g.enabled = 1
		JOIN shares s ON s.id = gg.share_id
		WHERE gg.group_id = ? AND s.owner <> j.value AND gg.granted_by <> j.value
		ORDER BY j.key, gg.share_id`, idSet(usernames), groupID)
	return err
}

// leaveGroup removes the accounts from the group and answers how many were
// members (removeMembers).
func leaveGroup(tx *sql.Tx, g Group, usernames []string, now time.Time) (int, error) {
	var leaving []string
	for _, u := range unique(usernames) {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM group_members WHERE group_id = ? AND username = ?`, g.ID, u).Scan(&n); err != nil {
			return 0, err
		}
		if n > 0 {
			leaving = append(leaving, u)
		}
	}
	return len(leaving), removeMembers(tx, g, leaving, now)
}

// removeMembers removes members, each a member of the group without
// repeats, from it; when there is any, resetMembers runs for them first.
func removeMembers(tx *sql.Tx, g Group, members []string, now time.Time) error {
	if len(members) == 0 {
		return nil
	}
	if err := resetMembers(tx, g, members, now); err != nil {
		return err
	}
	for _, u := range members {
		if _, err := tx.Exec(`DELETE FROM group_members WHERE group_id = ? AND username = ?`, g.ID, u); err != nil {
			return err
		}
	}
	return nil
}

// resetMembers is what losing the group's access costs, for the accounts
// named: when the group is enabled and holds grants, each account gets a
// reset row. Their grant cookies stop at their next use, since the access
// rule is checked live on each request (api's grantHolderViews), so no
// share's grant_gen moves and the other viewers' cookies hold. A disabled
// group, or one holding no grant, gave no access, so nothing is written.
func resetMembers(tx *sql.Tx, g Group, usernames []string, now time.Time) error {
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
	return recordResets(tx, usernames, now)
}

// checkGroups answers ids without repeats, or ErrNotFound naming the first
// that is no group.
func checkGroups(tx *sql.Tx, ids []string) ([]string, error) {
	ids = unique(ids)
	for _, id := range ids {
		if _, err := loadGroup(tx, id); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// setMemberships makes the account's groups exactly ids (ErrNotFound for an
// id that is no group), joining and leaving as AddGroupMember and
// RemoveGroupMember do: a change that would join or leave a group that
// follows a user group is ErrGroupFollows. Everyone is kept whether or not
// ids names it. Runs inside tx.
func setMemberships(tx *sql.Tx, username string, ids []string, by string, now time.Time) error {
	want, err := checkGroups(tx, ids)
	if err != nil {
		return err
	}
	have, err := queryStrings(tx, `SELECT group_id FROM group_members WHERE username = ? ORDER BY group_id`, username)
	if err != nil {
		return err
	}
	var leaving []Group
	for _, id := range have {
		if id == EveryoneID || slices.Contains(want, id) {
			continue
		}
		g, err := loadGroup(tx, id)
		if err != nil {
			return err
		}
		if err := refuseFollowed(g); err != nil {
			return err
		}
		leaving = append(leaving, g)
	}
	for _, id := range want {
		if slices.Contains(have, id) {
			continue
		}
		g, err := loadGroup(tx, id)
		if err != nil {
			return err
		}
		if err := refuseFollowed(g); err != nil {
			return err
		}
	}
	for _, g := range leaving {
		if _, err := leaveGroup(tx, g, []string{username}, now); err != nil {
			return err
		}
	}
	for _, id := range want {
		if _, err := joinGroup(tx, id, username, by, now); err != nil {
			return err
		}
	}
	return nil
}

// joinDefaultGroups adds a new account to each of ids that names a group,
// skipping any that does not. added_by is empty: no person chose these
// joins. Like joinEveryone it announces nothing to the account being
// created.
func joinDefaultGroups(tx *sql.Tx, username string, ids []string, now time.Time) error {
	for _, id := range unique(ids) {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM groups WHERE id = ?`, id).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		if _, err := insertMember(tx, id, username, "", now); err != nil {
			return err
		}
	}
	return nil
}

// parseGroupIDs reads a stored JSON array of group ids; NULL or absent
// (ok false) reads as none. Every account is in Everyone without naming it.
func parseGroupIDs(raw string, ok bool) ([]string, error) {
	if !ok {
		return []string{}, nil
	}
	var ids []string
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		return nil, err
	}
	if ids == nil {
		ids = []string{}
	}
	return ids, nil
}

// encodeGroupIDs is the stored JSON array of ids; none is "[]".
func encodeGroupIDs(ids []string) (string, error) {
	if ids == nil {
		ids = []string{}
	}
	b, err := json.Marshal(ids)
	return string(b), err
}

func defaultGroupsTx(tx *sql.Tx) ([]string, error) {
	raw, stored, err := settingTx(tx, defaultGroupsSetting)
	if err != nil {
		return nil, err
	}
	return parseGroupIDs(raw, stored)
}

// DefaultGroups answers the group ids an account an administrator creates
// joins besides Everyone: the stored setting, or none when none is stored.
func (db *DB) DefaultGroups() (ids []string, err error) {
	err = db.read(func(tx *sql.Tx) error { ids, err = defaultGroupsTx(tx); return err })
	return ids, err
}

// SetDefaultGroups stores the group ids an account an administrator creates
// joins, without repeats; an id that is no group refuses the whole call
// with ErrNotFound, and a group that follows a user group with
// ErrGroupFollows. An empty list is stored as none.
func (db *DB) SetDefaultGroups(ids []string) error {
	return db.write(func(tx *sql.Tx) error {
		ids, err := checkDefaultGroups(tx, ids)
		if err != nil {
			return err
		}
		raw, err := encodeGroupIDs(ids)
		if err != nil {
			return err
		}
		return setMeta(tx, settingPrefix+defaultGroupsSetting, raw)
	})
}
