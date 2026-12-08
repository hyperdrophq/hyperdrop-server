package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// A group can follow a user group of the company login: its members are
// then the people in the user group who have an account here, taken from
// the directory when it starts to follow, by the group pass every 15
// minutes (grouppass.go), by the daily sync and by Sync now, and no hand
// edit changes them while it follows. Every sync writes through
// metadb.SyncGroupMembers alone, and only on a positive answer: a user group
// the directory still lists, and the people it holds (none included). Any
// other answer (the plan has no user groups, the app may not read them, the
// user group is gone or left the listing, the directory did not answer)
// keeps the members and records why on the group.
//
// The routes, each an admin's (h.admin(x), a write from the web needing the
// session's elevation):
//   - GET /api/login-providers/{id}/usergroups, the picker's list;
//   - PATCH /api/groups/{id} with "follows" (groupsapi.go's patchGroup), to
//     follow a user group or stop;
//   - POST /api/groups/{id}/sync, Sync now.

const (
	// groupCallLimit bounds what one admin request asks the directory about
	// user groups.
	groupCallLimit = 20 * time.Second
	// userGroupIDMax and providerIDMax bound the ids a follow names.
	userGroupIDMax = 256
	providerIDMax  = 64
)

// What a followed group records as its last sync's error: the plan has no
// user groups, the app may not read them, the user group is gone (deleted,
// disabled, or no longer in the listing of the ticked workspaces), or the
// directory did not answer (unreachable, rate-limited, or out of time).
const (
	groupSyncPlan        = "plan"
	groupSyncScope       = "scope"
	groupSyncGone        = "gone"
	groupSyncUnavailable = "unavailable"
)

var (
	errNotFollowingAny = refuse(http.StatusConflict, "conflict", "This group doesn't follow a user group.")
	errGroupSyncing    = refuse(http.StatusConflict, "conflict", "This group is being synced right now. Try again in a moment.")
)

// followsOut is what a group that follows a user group says about it: the
// login, the user group's id ("<workspace>/<id>") and handle (label,
// "@<handle>"), when its members were last taken from it (null before the
// first sync that worked), the error of the last sync ("" when it worked,
// then omitted), and whether the company's directory pushes it (managed,
// metadb.IsSCIMGroup: no hand change reaches it; omitted when false).
type followsOut struct {
	Provider  string     `json:"provider"`
	UserGroup string     `json:"userGroup"`
	Label     string     `json:"label"`
	SyncedAt  *time.Time `json:"syncedAt"`
	SyncError string     `json:"syncError,omitempty"`
	Managed   bool       `json:"managed,omitempty"`
}

// followsOf is g's follows, nil when it follows nothing.
func followsOf(g metadb.Group) *followsOut {
	if g.ProviderID == "" {
		return nil
	}
	return &followsOut{Provider: g.ProviderID, UserGroup: g.ExternalID, Label: g.ExternalLabel, SyncedAt: g.SyncedAt,
		SyncError: g.SyncError, Managed: metadb.IsSCIMGroup(g)}
}

// userGroupOut is one user group of the picker's list.
type userGroupOut struct {
	ID      string `json:"id"`
	Handle  string `json:"handle"`
	Name    string `json:"name"`
	Members int    `json:"members"`
}

// groupSyncOut is what a sync did to a group's members: the accounts it
// added and removed, by username, how many members it holds after, and the
// error the directory answered instead ("" when it worked, then omitted).
type groupSyncOut struct {
	Added     []string `json:"added"`
	Removed   []string `json:"removed"`
	Members   int      `json:"members"`
	SyncError string   `json:"syncError,omitempty"`
}

// groupSync is the outcome of one sync of a followed group: what it changed
// (groupSyncOut), whether the directory limited the rate and how long it
// asked to be left alone (0 when it named no time), and err for a sync
// that did not run to an answer (a storage failure, or
// metadb.ErrNotFollowing when the group's link changed while the directory
// was read), which records nothing.
type groupSync struct {
	out        groupSyncOut
	limited    bool
	retryAfter time.Duration
	err        error
}

// followedRefusal is the refusal of a hand change to the members of g, a
// group that follows a user group: it names the company login by its label,
// and for a group the company's directory pushes is managedRefusal.
func (h *handler) followedRefusal(g metadb.Group) error {
	if metadb.IsSCIMGroup(g) {
		return h.managedRefusal(g)
	}
	p, err := h.db.LoginProvider(g.ProviderID)
	if err != nil || p.Label == "" {
		return errFollowedGroup
	}
	return refuse(http.StatusConflict, "not-allowed", "This group follows a user group in "+p.Label+"; change its members there.")
}

// managedRefusal is the refusal of any hand change to g, a group the
// company's directory pushes (metadb.IsSCIMGroup): its name, its members,
// what it follows, or the group itself. It names the company login by its
// label.
func (h *handler) managedRefusal(g metadb.Group) error {
	p, err := h.db.LoginProvider(g.ProviderID)
	if err != nil || p.Label == "" {
		return errManagedGroup
	}
	return refuse(http.StatusConflict, "not-allowed", "Managed by "+p.Label+"; change it there.")
}

// followedByHand is the groups following a user group of the login id that
// an administrator made follow it: a group the company's directory pushes
// (metadb.IsSCIMGroup) changes only through that directory's requests, so
// no sync reading the provider ever reaches one.
func (h *handler) followedByHand(id string) ([]metadb.Group, error) {
	groups, err := h.db.FollowingGroups(id)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(groups, metadb.IsSCIMGroup), nil
}

// groupCallTimeout is the bound on an admin request's calls about user
// groups.
func (h *handler) groupCallTimeout() time.Duration {
	if h.groupCallBudget > 0 {
		return h.groupCallBudget
	}
	return groupCallLimit
}

// userGroupsOf answers the company login id with its user groups: an
// unknown login is not-found, and one that is off, unverified, or whose
// directory has no user groups is provider-not-ready.
func (h *handler) userGroupsOf(ctx context.Context, id string) (metadb.LoginProvider, companylogin.UserGroups, error) {
	_, roster, p, err := h.logins.provider(ctx, id)
	if errors.Is(err, metadb.ErrProviderNotReady) {
		return p, nil, providerNotReady(p.Label)
	}
	if err != nil {
		return p, nil, err
	}
	ug, ok := roster.(companylogin.UserGroups)
	if !ok {
		return p, nil, providerNotReady(p.Label)
	}
	return p, ug, nil
}

// groupSyncErrorOf is what a group records for a directory's answer err
// about its user group.
func groupSyncErrorOf(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, companylogin.ErrGroupsPlan):
		return groupSyncPlan
	case errors.Is(err, companylogin.ErrGroupsScope):
		return groupSyncScope
	case errors.Is(err, companylogin.ErrGroupGone):
		return groupSyncGone
	}
	return groupSyncUnavailable
}

// retryAfterOf is how long the directory's answer err asked to be left
// alone, 0 when it named no time.
func retryAfterOf(err error) time.Duration {
	var limited *companylogin.RateLimited
	if errors.As(err, &limited) {
		return limited.RetryAfter
	}
	return 0
}

// writeDirectoryUnavailable answers a request whose call to the directory of
// the login labelled label did not answer: 503 provider-unavailable, with
// Retry-After when the directory named a wait.
func writeDirectoryUnavailable(w http.ResponseWriter, label string, retryAfter time.Duration) {
	msg := "Couldn't reach " + label + " to read its user groups. Try again in a moment."
	if retryAfter > 0 {
		writeRetry(w, http.StatusServiceUnavailable, "provider-unavailable", msg, max(int((retryAfter+time.Second-1)/time.Second), 1))
		return
	}
	writeErrorCode(w, http.StatusServiceUnavailable, "provider-unavailable", msg)
}

// writeNoUserGroups answers a follow the directory refused for a reason
// that holds for every user group, unavailable being plan or scope: 409
// no-user-groups naming it.
func writeNoUserGroups(w http.ResponseWriter, label, unavailable string) {
	msg := label + " has no user groups on this plan."
	if unavailable == groupSyncScope {
		msg = label + "'s app may not read user groups. Install the app again to allow it."
	}
	writeJSON(w, http.StatusConflict, map[string]any{"error": msg, "code": "no-user-groups", "unavailable": unavailable})
}

// listUserGroups is GET /api/login-providers/{id}/usergroups: the user
// groups of the login's ticked workspaces, each once, sorted by handle →
// {"userGroups":[{"id","handle","name","members"}]}, where id is how a
// follow names it. A plan without user groups, or an app that may not read
// them, is 200 with no user groups and "unavailable": "plan" or "scope". A
// directory that does not answer within groupCallLimit is 503
// provider-unavailable (with Retry-After when it named a wait); a login
// that is off, unverified or has no user groups provider-not-ready.
func (h *handler) listUserGroups(w http.ResponseWriter, r *http.Request) {
	p, ug, err := h.userGroupsOf(r.Context(), r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.groupCallTimeout())
	defer cancel()
	list, err := ug.UserGroups(ctx, tenantIDs(p))
	switch why := groupSyncErrorOf(err); why {
	case "":
	case groupSyncPlan, groupSyncScope:
		writeJSON(w, http.StatusOK, map[string]any{"userGroups": []userGroupOut{}, "unavailable": why})
		return
	default:
		log.Printf("company login %s: listing user groups: %v", p.ID, err)
		writeDirectoryUnavailable(w, p.Label, retryAfterOf(err))
		return
	}
	out := make([]userGroupOut, 0, len(list))
	for _, g := range list {
		out = append(out, userGroupOut{ID: g.ExternalID(), Handle: g.Handle, Name: g.Name, Members: g.Members})
	}
	writeJSON(w, http.StatusOK, map[string]any{"userGroups": out})
}

// followsField is the "follows" of a group's PATCH: absent (set false),
// null (set, v nil: follow nothing) or {"provider","userGroup"}.
type followsField struct {
	set bool
	v   *followsRequest
}

type followsRequest struct {
	Provider  string `json:"provider"`
	UserGroup string `json:"userGroup"`
}

func (f *followsField) UnmarshalJSON(b []byte) error {
	f.set = true
	if string(b) == "null" {
		f.v = nil
		return nil
	}
	var v followsRequest
	if err := decodeRequest(b, &v); err != nil {
		return err
	}
	f.v = &v
	return nil
}

// valid reports whether a follow names a login and a user group within
// their bounds.
func (v followsRequest) valid() bool {
	return v.Provider != "" && v.UserGroup != "" && len(v.Provider) <= providerIDMax && len(v.UserGroup) <= userGroupIDMax
}

// followPlan is a follow a PATCH has checked against the directory before
// writing anything: the login, its user groups, the listing read and the
// user group to follow, and the external id to store.
type followPlan struct {
	p          metadb.LoginProvider
	ug         companylogin.UserGroups
	listing    []companylogin.UserGroup
	found      companylogin.UserGroup
	externalID string
}

// planFollow checks the follow v of the group g: the login is on and has
// user groups, the directory answers its listing within ctx and the listing
// holds the user group named (matched by the user group's own id, whichever
// workspace lists it). It writes the refusal and answers false otherwise.
// Following the user group g already follows keeps the stored external id.
func (h *handler) planFollow(ctx context.Context, w http.ResponseWriter, g metadb.Group, v followsRequest) (followPlan, bool) {
	p, ug, err := h.userGroupsOf(ctx, v.Provider)
	if err != nil {
		writeRefusal(w, err)
		return followPlan{}, false
	}
	listing, err := ug.UserGroups(ctx, tenantIDs(p))
	switch why := groupSyncErrorOf(err); why {
	case "":
	case groupSyncPlan, groupSyncScope:
		writeNoUserGroups(w, p.Label, why)
		return followPlan{}, false
	default:
		log.Printf("company login %s: listing user groups: %v", p.ID, err)
		writeDirectoryUnavailable(w, p.Label, retryAfterOf(err))
		return followPlan{}, false
	}
	found, ok := findUserGroup(listing, v.UserGroup)
	if !ok {
		writeErrorCode(w, http.StatusNotFound, "not-found", "There is no user group with that id in "+p.Label+".")
		return followPlan{}, false
	}
	ext := found.ExternalID()
	if g.ProviderID == p.ID && sameUserGroup(g.ExternalID, ext) {
		ext = g.ExternalID
	}
	return followPlan{p: p, ug: ug, listing: listing, found: found, externalID: ext}, true
}

// sameUserGroup reports whether two external ids name one user group: the
// same id after the workspace, since an organisation-wide user group is
// listed under whichever ticked workspace lists it first.
func sameUserGroup(a, b string) bool {
	_, ida, oka := companylogin.SplitUserGroupID(a)
	_, idb, okb := companylogin.SplitUserGroupID(b)
	return oka && okb && ida == idb
}

// findUserGroup is the user group of listing that externalID names, by the
// user group's own id.
func findUserGroup(listing []companylogin.UserGroup, externalID string) (companylogin.UserGroup, bool) {
	for _, u := range listing {
		if sameUserGroup(u.ExternalID(), externalID) {
			return u, true
		}
	}
	return companylogin.UserGroup{}, false
}

// groupClaim is the key a group's sync holds in the sync loop's claims, so
// one group is never synced twice at once.
func groupClaim(id string) string { return "group:" + id }

// followGroup makes g follow the planned user group and syncs it at once
// from the listing the plan read, its members replaced by the user group's.
func (h *handler) followGroup(ctx context.Context, g metadb.Group, plan followPlan, now time.Time) (groupSync, error) {
	if err := h.db.FollowUserGroup(g.ID, plan.p.ID, plan.externalID, plan.found.Label()); err != nil {
		return groupSync{}, err
	}
	g, err := h.db.Group(g.ID)
	if err != nil {
		return groupSync{}, err
	}
	return h.syncFollowed(ctx, plan.p, plan.ug, plan.listing, nil, g, now), nil
}

// syncGroupNow is POST /api/groups/{id}/sync: the group's members taken
// from its user group now → 200 {"added","removed","members"}, the people
// added and removed by username and how many it holds. An answer that
// holds for the user group (plan, scope, gone) keeps the members, is
// recorded on the group and answers 200 with nothing added or removed and
// "syncError"; a directory that does not answer is recorded as unavailable
// and answers 503 provider-unavailable (with Retry-After when it named a
// wait). A group following nothing is 409 conflict, a sync of it already
// running 409 conflict, a group the company's directory pushes 409
// not-allowed (managedRefusal), and a login that is off provider-not-ready.
func (h *handler) syncGroupNow(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validGroupID(id) {
		writeRefusal(w, errNoGroup)
		return
	}
	if !h.syncs.claim(groupClaim(id)) {
		writeRefusal(w, errGroupSyncing)
		return
	}
	defer h.syncs.release(groupClaim(id))
	// The group is read once the claim is held, so the link synced is the
	// one the group follows now.
	g, err := h.db.Group(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if g.ProviderID == "" {
		writeRefusal(w, errNotFollowingAny)
		return
	}
	if metadb.IsSCIMGroup(g) {
		writeRefusal(w, h.managedRefusal(g))
		return
	}
	p, ug, err := h.userGroupsOf(r.Context(), g.ProviderID)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.groupCallTimeout())
	defer cancel()
	listing, lerr := ug.UserGroups(ctx, tenantIDs(p))
	res := h.syncFollowed(ctx, p, ug, listing, lerr, g, time.Now())
	h.auditGroupSynced(r, g, res)
	switch {
	case res.err != nil:
		writeRefusal(w, res.err)
	case res.out.SyncError == groupSyncUnavailable:
		writeDirectoryUnavailable(w, p.Label, res.retryAfter)
	default:
		writeJSON(w, http.StatusOK, res.out)
	}
}

// syncFollowed brings the members of g, a group following a user group of
// the login p, in line with the directory at now. listing (or listErr) is
// the directory's current list of user groups. The stored follow is found
// in the listing by the user group's own id, its handle taken on when the
// listing names another (metadb.RelabelFollowedGroup; a failure to write it
// is recorded as unavailable and answered as the error), and its members
// asked of the workspace that lists it now. Only a user group in the listing and its
// people make a write: the members become the accounts bound to those
// people (people without one are left out). No people is believed only
// when the listing counts none either; no people for a user group the
// listing counts members in is unavailable. The sync then stamps
// synced_at. Any other answer keeps the members and records the error
// (groupSyncErrorOf) for g's link only, unless ctx was cancelled (the
// server stopping, or the caller gone), which records nothing.
func (h *handler) syncFollowed(ctx context.Context, p metadb.LoginProvider, ug companylogin.UserGroups,
	listing []companylogin.UserGroup, listErr error, g metadb.Group, now time.Time) groupSync {
	var people []string
	err := listErr
	if err == nil {
		found, ok := findUserGroup(listing, g.ExternalID)
		switch {
		case !ok:
			err = fmt.Errorf("the user group %s is not in the listing: %w", g.ExternalID, companylogin.ErrGroupGone)
		case found.Label() != g.ExternalLabel:
			if rerr := h.db.RelabelFollowedGroup(g.ID, p.ID, g.ExternalID, found.Label()); rerr != nil {
				log.Printf("company login %s: syncing group %s: recording the user group's handle: %v", p.ID, g.ID, rerr)
				if werr := h.db.RecordGroupSync(g.ID, p.ID, g.ExternalID, now, groupSyncUnavailable); werr != nil {
					log.Printf("company login %s: syncing group %s: recording the failed sync: %v", p.ID, g.ID, werr)
				}
				return groupSync{err: rerr}
			}
		}
		if ok {
			if people, err = ug.UserGroupMembers(ctx, found.Tenant, found.ID); err == nil && len(people) == 0 && found.Members > 0 {
				err = fmt.Errorf("the user group %s answered no people while the listing counts %d", g.ExternalID, found.Members)
			}
		}
	}
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return groupSync{err: ctx.Err()}
		}
		why := groupSyncErrorOf(err)
		if why == groupSyncUnavailable {
			log.Printf("company login %s: syncing group %s: %v", p.ID, g.ID, err)
		}
		if rerr := h.db.RecordGroupSync(g.ID, p.ID, g.ExternalID, now, why); rerr != nil {
			return groupSync{err: rerr}
		}
		var limited *companylogin.RateLimited
		return groupSync{out: groupSyncOut{Added: []string{}, Removed: []string{}, Members: g.Members, SyncError: why},
			limited: errors.As(err, &limited), retryAfter: retryAfterOf(err)}
	}
	return h.writeFollowed(p, g, people, now)
}

// writeFollowed makes the members of the followed group g the accounts
// bound at the login p to subjects, and stamps the sync. Who is bound is
// read just before the write; an account deleted between the two makes the
// write refuse the whole set, and the mapping is read and written once
// more. The answer names the accounts the write added and removed.
func (h *handler) writeFollowed(p metadb.LoginProvider, g metadb.Group, subjects []string, now time.Time) groupSync {
	var names, joined, left []string
	for attempt := 0; ; attempt++ {
		bound, err := h.db.IdentitiesOf(p.ID)
		if err != nil {
			return groupSync{err: err}
		}
		names = boundNames(bound, subjects)
		if h.groupSyncHook != nil {
			h.groupSyncHook("write")
		}
		joined, left, err = h.db.SyncGroupMembers(g.ID, p.ID, g.ExternalID, names, now)
		if errors.Is(err, metadb.ErrUserNotFound) && attempt == 0 {
			continue
		}
		if errors.Is(err, metadb.ErrUserNotFound) {
			return groupSync{err: fmt.Errorf("syncing group %s: an account went twice while it was written", g.ID)}
		}
		if err != nil {
			return groupSync{err: err}
		}
		break
	}
	if err := h.db.RecordGroupSync(g.ID, p.ID, g.ExternalID, now, ""); err != nil {
		return groupSync{err: err}
	}
	out := groupSyncOut{Added: append([]string{}, joined...), Removed: append([]string{}, left...), Members: len(names)}
	return groupSync{out: out}
}

// boundNames is the usernames bound to subjects among bound, each once and
// sorted; a subject bound to no account is left out.
func boundNames(bound []metadb.Identity, subjects []string) []string {
	by := make(map[string]string, len(bound))
	for _, id := range bound {
		by[id.Subject] = id.Username
	}
	var out []string
	seen := make(map[string]bool, len(subjects))
	for _, s := range subjects {
		if name, ok := by[s]; ok && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// syncLoginGroups is the daily sync's step for the groups following a user
// group of the login p (followedByHand): it reads the login's list of user
// groups once, paced as the sweep is, and syncs each group
// (syncListedGroup) that no other sync is syncing, until ctx ends.
func (h *handler) syncLoginGroups(ctx context.Context, p metadb.LoginProvider, now time.Time) {
	groups, err := h.followedByHand(p.ID)
	if err != nil {
		log.Printf("company login %s: the daily sync could not read its groups: %v", p.ID, err)
		return
	}
	if len(groups) == 0 {
		return
	}
	login, ug, err := h.userGroupsOf(ctx, p.ID)
	if err != nil {
		log.Printf("company login %s: the daily sync syncs no group: %v", p.ID, err)
		return
	}
	ctx = companylogin.Paced(ctx)
	listing, lerr := ug.UserGroups(ctx, tenantIDs(login))
	for _, snap := range groups {
		if ctx.Err() != nil {
			return
		}
		res, ok := h.syncListedGroup(ctx, login, ug, listing, lerr, snap, now)
		if !ok {
			continue
		}
		switch {
		case res.err != nil && !errors.Is(res.err, metadb.ErrNotFollowing):
			log.Printf("company login %s: the daily sync could not sync group %s: %v", p.ID, snap.ID, res.err)
		case res.out.SyncError != "":
			log.Printf("company login %s: group %s was not synced: %s", p.ID, snap.ID, res.out.SyncError)
		case len(res.out.Added) > 0 || len(res.out.Removed) > 0:
			log.Printf("company login %s: group %s gained %d and lost %d members", p.ID, snap.ID, len(res.out.Added), len(res.out.Removed))
		}
	}
}

// syncListedGroup syncs snap, a group read among the login's following
// groups, from the login's listing (or listErr) at now (syncFollowed): it
// claims the group, reads it again and syncs it only while it still
// follows the user group it followed when it was read. ok is false, and
// nothing is synced, for a group another sync holds or that follows
// something else by then. What a sync changed is recorded as the
// directory's (auditGroupSynced).
func (h *handler) syncListedGroup(ctx context.Context, login metadb.LoginProvider, ug companylogin.UserGroups,
	listing []companylogin.UserGroup, listErr error, snap metadb.Group, now time.Time) (res groupSync, ok bool) {
	if h.groupSyncHook != nil {
		h.groupSyncHook("claim")
	}
	if !h.syncs.claim(groupClaim(snap.ID)) {
		return groupSync{}, false
	}
	defer h.syncs.release(groupClaim(snap.ID))
	g, err := h.db.Group(snap.ID)
	if err != nil || g.ProviderID != login.ID || g.ExternalID != snap.ExternalID {
		return groupSync{}, false
	}
	res = h.syncFollowed(ctx, login, ug, listing, listErr, g, now)
	h.auditGroupSynced(nil, g, res)
	return res, true
}
