package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// Groups, for administrators: GET|POST /api/groups, GET|PATCH|DELETE
// /api/groups/{id} and PUT|DELETE /api/groups/{id}/members/{name}. Every one
// is registered h.admin(x) (a read h.adminRead): a caller who is not an
// administrator is refused 403, so no one else reads a group, its members or
// its list. Every write goes
// through the metadb group functions, which bump the generations and write
// the feed rows a lost or gained access owes.

var (
	// errNoGroup is the one answer for an id that names no group, including
	// one that cannot be a group's.
	errNoGroup = refuse(http.StatusNotFound, "not-found", "There is no group with that id.")
	// errFollowedGroup refuses a manual change of a group's members when the
	// group follows a company login's user group, where the login's label
	// cannot be read (followedRefusal names it otherwise).
	errFollowedGroup = refuse(http.StatusConflict, "not-allowed",
		"This group follows a company login's user group. Change it there.")
	// errManagedGroup refuses a hand change to a group a company login's
	// directory pushes, where the login's label cannot be read
	// (managedRefusal names it otherwise).
	errManagedGroup = refuse(http.StatusConflict, "not-allowed",
		"This group is managed by a company login's directory. Change it there.")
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
	MemberCount int         `json:"memberCount"`
	ProviderID  string      `json:"providerId,omitempty"`
	ExternalID  string      `json:"externalId,omitempty"`
	Follows     *followsOut `json:"follows,omitempty"`
}

func toAdminGroupOut(g metadb.Group) adminGroupOut {
	return adminGroupOut{ID: g.ID, Name: g.Name, Builtin: g.Builtin, MemberCount: g.Members,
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
	h.auditAccount(r, auditlog.ActGroupCreated, g.Name)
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
	query := r.URL.Query()
	limit := limitParam(query, groupMembersDefault, groupMembersMax)
	g, page, err := h.db.GroupMembersPage(id, query.Get("after"), limit+1)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := groupDetailOut{ID: g.ID, Name: g.Name, Builtin: g.Builtin, ProviderID: g.ProviderID,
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

// patchGroup is PATCH /api/groups/{id} {"name"?, "follows"?} → the group.
// At least one is named, and renaming Everyone is 409 builtin-group.
// "follows" {"provider","userGroup"} makes the group follow that user group
// of the company login (Everyone 409 builtin-group), which replaces its
// members, hand-added ones included, by the user group's at once; the answer
// then carries "sync" (groupSyncOut). On a locked server a user group the
// group does not follow already is refused provider-not-ready with the
// reason "code" (requireLoginUnlock). "follows": null stops following and
// keeps the members. A group the company's directory pushes takes neither
// (409 not-allowed, managedRefusal). Every refusal, the directory's
// included (planFollow), comes before anything is written.
func (h *handler) patchGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    *string      `json:"name"`
		Follows followsField `json:"follows"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
	if err == nil {
		err = decodeRequest(body, &req)
	}
	if err != nil || (req.Name == nil && !req.Follows.set) {
		writeInvalidBody(w, err, `expected {"name": "<name>"} or {"follows": {"provider", "userGroup"} or null}`)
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
	if metadb.IsSCIMGroup(g) {
		writeRefusal(w, h.managedRefusal(g))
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
		if !followsAlready(g, req.Follows.v.Provider, req.Follows.v.UserGroup) {
			if err := h.requireLoginUnlock(); err != nil {
				writeRefusal(w, err)
				return
			}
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
			writeRefusal(w, h.groupRefusal(g, err))
			return
		}
	}
	before := g
	if req.Name != nil {
		h.auditGroupRenamed(r, before.Name, *req.Name)
	}
	var synced *groupSyncOut
	switch {
	case req.Follows.v != nil:
		res, err := h.followGroup(ctx, g, plan, time.Now())
		if err == nil {
			err = res.err
		}
		if err != nil {
			writeRefusal(w, h.groupRefusal(g, err))
			return
		}
		synced = &res.out
		h.auditGroupFollows(r, before, plan.found.Label())
		h.auditGroupSynced(r, before, res)
	case req.Follows.set:
		if err := h.db.UnfollowUserGroup(id); err != nil {
			writeRefusal(w, h.groupRefusal(g, err))
			return
		}
		h.auditGroupFollows(r, before, "")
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
// 409 builtin-group, and a group the company's directory pushes 409
// not-allowed (managedRefusal).
func (h *handler) deleteGroup(w http.ResponseWriter, r *http.Request) {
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
	if metadb.IsSCIMGroup(g) {
		writeRefusal(w, h.managedRefusal(g))
		return
	}
	name := h.auditGroupName(id)
	if err := h.db.DeleteGroup(id, reqUser(r).Username, time.Now()); err != nil {
		writeRefusal(w, h.groupRefusal(g, err))
		return
	}
	h.auditAccount(r, auditlog.ActGroupDeleted, name)
	w.WriteHeader(http.StatusNoContent)
}

// groupMember is the shared start of the two member routes: the group named
// in the path, refused when it follows a company login's user group, and the
// account named, which must exist (an administrator sees every account, so
// naming one is fine). It answers false after writing the refusal.
func (h *handler) groupMember(w http.ResponseWriter, r *http.Request) (g metadb.Group, name string, ok bool) {
	id, name := r.PathValue("id"), r.PathValue("name")
	if !validGroupID(id) {
		writeRefusal(w, errNoGroup)
		return metadb.Group{}, "", false
	}
	g, err := h.db.Group(id)
	if err != nil {
		writeRefusal(w, err)
		return metadb.Group{}, "", false
	}
	if g.ProviderID != "" {
		writeRefusal(w, h.followedRefusal(g))
		return metadb.Group{}, "", false
	}
	if !metadb.ValidUsername(name) {
		writeRefusal(w, metadb.ErrUserNotFound)
		return metadb.Group{}, "", false
	}
	if _, err := h.db.User(name); err != nil {
		writeRefusal(w, err)
		return metadb.Group{}, "", false
	}
	return g, name, true
}

// putGroupMember is PUT /api/groups/{id}/members/{name} → 204. Adding a
// member again changes nothing; a new member of an enabled group is shown the
// shares the group was granted, and the administrator is recorded as the one
// who added them.
func (h *handler) putGroupMember(w http.ResponseWriter, r *http.Request) {
	g, name, ok := h.groupMember(w, r)
	if !ok {
		return
	}
	was := h.auditInGroup(name, g.ID)
	if err := h.db.AddGroupMember(g.ID, name, reqUser(r).Username, time.Now()); err != nil {
		writeRefusal(w, h.groupRefusal(g, err))
		return
	}
	if !was {
		h.auditMember(r, auditlog.ActGroupMemberAdded, name, g.Name)
	}
	w.WriteHeader(http.StatusNoContent)
}

// deleteGroupMember is DELETE /api/groups/{id}/members/{name} → 204.
// Removing a non-member changes nothing; a member who leaves a group that
// holds grants loses that access at once.
func (h *handler) deleteGroupMember(w http.ResponseWriter, r *http.Request) {
	g, name, ok := h.groupMember(w, r)
	if !ok {
		return
	}
	was := h.auditInGroup(name, g.ID)
	if err := h.db.RemoveGroupMember(g.ID, name, time.Now()); err != nil {
		writeRefusal(w, h.groupRefusal(g, err))
		return
	}
	if was {
		h.auditMember(r, auditlog.ActGroupMemberRemoved, name, g.Name)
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

// groupRefusal is err, a write to the group g refused, as the route
// answers it: a refusal because the company's directory manages the group
// (metadb.ErrGroupManaged) names the login (managedRefusal), and one
// because the group follows a user group (metadb.ErrGroupFollows) names it
// as followedRefusal does.
func (h *handler) groupRefusal(g metadb.Group, err error) error {
	switch {
	case errors.Is(err, metadb.ErrGroupManaged):
		return h.managedRefusal(g)
	case errors.Is(err, metadb.ErrGroupFollows) && g.ProviderID != "":
		return h.followedRefusal(g)
	}
	return err
}

// accountGroups validates the "groups" an account create or edit names
// (username is "" for a create): 404 not-found for an id that names no
// group, and 409 not-allowed when the change would add the account to, or
// take it out of, a group that follows a company login's user group. It sets
// s to apply the groups, recording actor as the one who added each
// membership; the account stays in Everyone whatever the list names. A nil
// list asks nothing.
func (h *handler) accountGroups(s *metadb.Settings, groups *[]string, actor, username string) error {
	if groups == nil {
		return nil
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

// withGroups adds the account's group ids to out.
func (h *handler) withGroups(out *userOut) error {
	gs, err := h.db.GroupsOf(out.Username)
	if err != nil {
		return err
	}
	for _, g := range gs {
		out.Groups = append(out.Groups, g.ID)
	}
	return nil
}
