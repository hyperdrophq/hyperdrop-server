package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"hyperdrop/server/internal/metadb"
)

// Groups, on a Teams server, for administrators: GET|POST /api/groups,
// GET|PATCH|DELETE /api/groups/{id} and PUT|DELETE
// /api/groups/{id}/members/{name}. Every one is registered
// h.teamsOn(h.admin(x)) (a read h.adminRead): with Teams off each answers
// 404 teams-off, and a caller who is not an administrator is refused 403, so
// no one else reads a group, its members or its list. Every write goes
// through the metadb group functions, which bump the generations and write
// the feed rows a lost or gained access owes.

var (
	// errNoGroup is the one answer for an id that names no group, including
	// one that cannot be a group's.
	errNoGroup = refuse(http.StatusNotFound, "not-found", "There is no group with that id.")
	// errTeamsOffGroups refuses a group field on a server that is not set up
	// for Teams.
	errTeamsOffGroups = refuse(http.StatusConflict, "teams-off", "Turn Teams on before choosing groups.")
	// errFollowedGroup refuses a manual change of a group's members when the
	// group follows a company login's user group, where the login's label
	// cannot be read (followedRefusal names it otherwise).
	errFollowedGroup = refuse(http.StatusConflict, "not-allowed",
		"This group follows a company login's user group. Change it there.")
	// errTooManyGroups refuses a list of group ids longer than any account
	// could hold.
	errTooManyGroups = refuse(http.StatusBadRequest, "invalid", "that names too many groups")
)

const (
	// groupMembersDefault and groupMembersMax bound a page of one group's
	// members: a company's Everyone may hold thousands.
	groupMembersDefault = 500
	groupMembersMax     = 2000
	// groupIDsMax is the most group ids a list a request names may hold.
	groupIDsMax = 1000
)

// validGroupID reports whether id has a group id's shape: the built-in
// group's, or the 16 lowercase hexadecimal characters a made group's id is.
// A path wildcard arrives percent-decoded, so it is checked before any query.
func validGroupID(id string) bool {
	if id == metadb.EveryoneID {
		return true
	}
	if len(id) != 16 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// adminGroupOut is a group as the list and the writes answer it: memberCount
// is how many accounts it holds.
type adminGroupOut struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Builtin     string      `json:"builtin,omitempty"`
	Enabled     bool        `json:"enabled"`
	MemberCount int         `json:"memberCount"`
	ProviderID  string      `json:"providerId,omitempty"`
	ExternalID  string      `json:"externalId,omitempty"`
	Follows     *followsOut `json:"follows,omitempty"`
}

func toAdminGroupOut(g metadb.Group) adminGroupOut {
	return adminGroupOut{ID: g.ID, Name: g.Name, Builtin: g.Builtin, Enabled: g.Enabled, MemberCount: g.Members,
		ProviderID: g.ProviderID, ExternalID: g.ExternalID, Follows: followsOf(g)}
}

// groupMemberOut is one account of a group.
type groupMemberOut struct {
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
}

// groupDetailOut is GET /api/groups/{id}: the group, how many accounts it
// holds, and one page of them by username.
type groupDetailOut struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Builtin     string           `json:"builtin,omitempty"`
	Enabled     bool             `json:"enabled"`
	ProviderID  string           `json:"providerId,omitempty"`
	ExternalID  string           `json:"externalId,omitempty"`
	Follows     *followsOut      `json:"follows,omitempty"`
	MemberCount int              `json:"memberCount"`
	Members     []groupMemberOut `json:"members"`
	NextCursor  string           `json:"nextCursor,omitempty"`
}

// listGroups is GET /api/groups: every group, Everyone first, then by name,
// each with its member count → {"groups": [...]}.
func (h *handler) listGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := h.db.Groups()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := make([]adminGroupOut, 0, len(groups))
	for _, g := range groups {
		out = append(out, toAdminGroupOut(g))
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": out})
}

// createGroup is POST /api/groups {"name"} → 201, the group. A name another
// group holds, ignoring case, is 409 group-exists; one that is empty or
// longer than 64 characters is 400 bad-name.
func (h *handler) createGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if !decodeJSONBody(w, r, 4<<10, &req) {
		return
	}
	g, err := h.db.CreateGroup(req.Name, reqUser(r).Username, time.Now())
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, toAdminGroupOut(g))
}

// getGroup is GET /api/groups/{id}?limit=&after= → the group with its member
// count and a page of its members by username: limit is 500 by default and
// at most 2,000 (an unusable value is ignored), after the previous page's
// nextCursor (nextCursor is absent on the last page).
func (h *handler) getGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validGroupID(id) {
		writeRefusal(w, errNoGroup)
		return
	}
	g, err := h.db.Group(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	query := r.URL.Query()
	limit := limitParam(query, groupMembersDefault, groupMembersMax)
	page, err := h.db.GroupMembersPage(id, query.Get("after"), limit+1)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := groupDetailOut{ID: g.ID, Name: g.Name, Builtin: g.Builtin, Enabled: g.Enabled, ProviderID: g.ProviderID,
		ExternalID: g.ExternalID, Follows: followsOf(g), MemberCount: g.Members, Members: []groupMemberOut{}}
	if len(page) > limit {
		page = page[:limit]
		out.NextCursor = page[limit-1].Username
	}
	for _, p := range page {
		out.Members = append(out.Members, groupMemberOut{Username: p.Username, DisplayName: p.DisplayName})
	}
	writeJSON(w, http.StatusOK, out)
}

// patchGroup is PATCH /api/groups/{id} {"name"?, "enabled"?, "follows"?}
// → the group. At least one is named; "enabled" is the Everyone switch and
// is 400 invalid on any other group, and renaming Everyone is 409
// builtin-group. "follows" {"provider","userGroup"} makes the group follow
// that user group of the company login (Everyone 409 builtin-group), which
// replaces its members, hand-added ones included, by the user group's at
// once; the answer then carries "sync" (groupSyncOut). "follows": null
// stops following and keeps the members. Every refusal, the directory's
// included (planFollow), comes before anything is written.
func (h *handler) patchGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    *string      `json:"name"`
		Enabled *bool        `json:"enabled"`
		Follows followsField `json:"follows"`
	}
	if !decodeJSONBody(w, r, 4<<10, &req) {
		return
	}
	if req.Name == nil && req.Enabled == nil && !req.Follows.set {
		writeErrorCode(w, http.StatusBadRequest, "invalid",
			`expected {"name": "<name>"}, {"enabled": true or false} (Everyone only) or {"follows": {"provider", "userGroup"} or null}`)
		return
	}
	if req.Follows.v != nil && !req.Follows.v.valid() {
		writeErrorCode(w, http.StatusBadRequest, "invalid", `expected "follows": {"provider": "<login id>", "userGroup": "<user group id>"}`)
		return
	}
	id := r.PathValue("id")
	if !validGroupID(id) {
		writeRefusal(w, errNoGroup)
		return
	}
	g, err := h.db.Group(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if req.Enabled != nil && g.Builtin == "" {
		writeErrorCode(w, http.StatusBadRequest, "invalid", `"enabled" is the switch of the Everyone group only`)
		return
	}
	if req.Name != nil && g.Builtin != "" {
		writeRefusal(w, metadb.ErrBuiltinGroup)
		return
	}
	var plan followPlan
	ctx := r.Context()
	if req.Follows.v != nil {
		if g.Builtin != "" {
			writeRefusal(w, metadb.ErrNotFollowable)
			return
		}
		if !h.syncs.claim(groupClaim(id)) {
			writeRefusal(w, errGroupSyncing)
			return
		}
		defer h.syncs.release(groupClaim(id))
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, h.groupCallTimeout())
		defer cancel()
		var ok bool
		if plan, ok = h.planFollow(ctx, w, g, *req.Follows.v); !ok {
			return
		}
	}
	if req.Name != nil {
		if err := h.db.RenameGroup(id, *req.Name); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if req.Enabled != nil {
		if err := h.db.SetEveryoneEnabled(*req.Enabled, time.Now()); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	var synced *groupSyncOut
	switch {
	case req.Follows.v != nil:
		res, err := h.followGroup(ctx, g, plan, time.Now())
		if err == nil {
			err = res.err
		}
		if err != nil {
			writeRefusal(w, err)
			return
		}
		synced = &res.out
	case req.Follows.set:
		if err := h.db.UnfollowUserGroup(id); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	g, err = h.db.Group(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, patchedGroupOut{adminGroupOut: toAdminGroupOut(g), Sync: synced})
}

// patchedGroupOut is a PATCH's answer: the group, and what following a user
// group did to its members when the PATCH made it follow one.
type patchedGroupOut struct {
	adminGroupOut
	Sync *groupSyncOut `json:"sync,omitempty"`
}

// deleteGroup is DELETE /api/groups/{id} → 204: the group, its memberships
// and its grants go, and every share it was granted loses it, recorded in
// that share's history as removed by the caller. Everyone is
// 409 builtin-group.
func (h *handler) deleteGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validGroupID(id) {
		writeRefusal(w, errNoGroup)
		return
	}
	if err := h.db.DeleteGroup(id, reqUser(r).Username, time.Now()); err != nil {
		writeRefusal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// groupMember is the shared start of the two member routes: the group named
// in the path, refused when it follows a company login's user group, and the
// account named, which must exist (an administrator sees every account, so
// naming one is fine). It answers false after writing the refusal.
func (h *handler) groupMember(w http.ResponseWriter, r *http.Request) (id, name string, ok bool) {
	id, name = r.PathValue("id"), r.PathValue("name")
	if !validGroupID(id) {
		writeRefusal(w, errNoGroup)
		return "", "", false
	}
	g, err := h.db.Group(id)
	if err != nil {
		writeRefusal(w, err)
		return "", "", false
	}
	if g.ProviderID != "" {
		writeRefusal(w, h.followedRefusal(g))
		return "", "", false
	}
	if !metadb.ValidUsername(name) {
		writeRefusal(w, metadb.ErrUserNotFound)
		return "", "", false
	}
	if _, err := h.db.User(name); err != nil {
		writeRefusal(w, err)
		return "", "", false
	}
	return id, name, true
}

// putGroupMember is PUT /api/groups/{id}/members/{name} → 204. Adding a
// member again changes nothing; a new member of an enabled group is shown the
// shares the group was granted, and the administrator is recorded as the one
// who added them.
func (h *handler) putGroupMember(w http.ResponseWriter, r *http.Request) {
	id, name, ok := h.groupMember(w, r)
	if !ok {
		return
	}
	if err := h.db.AddGroupMember(id, name, reqUser(r).Username, time.Now()); err != nil {
		writeRefusal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// deleteGroupMember is DELETE /api/groups/{id}/members/{name} → 204.
// Removing a non-member changes nothing; a member who leaves a group that
// holds grants loses that access at once.
func (h *handler) deleteGroupMember(w http.ResponseWriter, r *http.Request) {
	id, name, ok := h.groupMember(w, r)
	if !ok {
		return
	}
	if err := h.db.RemoveGroupMember(id, name, time.Now()); err != nil {
		writeRefusal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// groupIDs validates a list of group ids a request names: no more than
// groupIDsMax, each of a group's shape and naming a group that exists, else
// the ordinary not-found. It answers the ids without repeats.
func (h *handler) groupIDs(ids []string) ([]string, error) {
	out, _, err := h.groupsNamed(ids)
	return out, err
}

// groupsNamed is groupIDs with each group as read, keyed by id: each group
// is read once, however often ids names it.
func (h *handler) groupsNamed(ids []string) ([]string, map[string]metadb.Group, error) {
	if len(ids) > groupIDsMax {
		return nil, nil, errTooManyGroups
	}
	out := make([]string, 0, len(ids))
	byID := make(map[string]metadb.Group, len(ids))
	for _, id := range ids {
		if !validGroupID(id) {
			return nil, nil, errNoGroup
		}
		if _, read := byID[id]; read {
			continue
		}
		g, err := h.db.Group(id)
		if errors.Is(err, metadb.ErrNotFound) {
			return nil, nil, errNoGroup
		} else if err != nil {
			return nil, nil, err
		}
		byID[id] = g
		out = append(out, id)
	}
	return out, byID, nil
}

// accountGroups validates the "groups" an account create or edit names
// (username is "" for a create): refused 409 teams-off while Teams is off,
// 404 not-found for an id that names no group, and 409 not-allowed when the
// change would add the account to, or take it out of, a group that follows a
// company login's user group. It sets s to apply the groups, recording actor
// as the one who added each membership. A nil list asks nothing.
func (h *handler) accountGroups(s *metadb.Settings, groups *[]string, actor, username string) error {
	if groups == nil {
		return nil
	}
	if !h.teamsOnNow() {
		return errTeamsOffGroups
	}
	ids, named, err := h.groupsNamed(*groups)
	if err != nil {
		return err
	}
	var have []metadb.Group
	if username != "" {
		if have, err = h.db.GroupsOf(username); err != nil {
			return err
		}
	}
	member := make(map[string]bool, len(have))
	for _, g := range have {
		member[g.ID] = true
		if _, kept := named[g.ID]; g.ProviderID != "" && !kept {
			return h.followedRefusal(g)
		}
	}
	for _, id := range ids {
		if g := named[id]; g.ProviderID != "" && !member[id] {
			return h.followedRefusal(g)
		}
	}
	s.Groups, s.GroupsBy = &ids, actor
	return nil
}

// withGroups adds the account's group ids to out when the server is set up
// for Teams.
func (h *handler) withGroups(out *userOut) error {
	if !h.teamsOnNow() {
		return nil
	}
	gs, err := h.db.GroupsOf(out.Username)
	if err != nil {
		return err
	}
	for _, g := range gs {
		out.Groups = append(out.Groups, g.ID)
	}
	return nil
}
