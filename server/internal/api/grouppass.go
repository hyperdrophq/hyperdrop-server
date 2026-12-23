package api

import (
	"context"
	"errors"
	"log"
	"slices"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// The group pass: every groupPassEvery the server brings the members of
// each group that follows a user group of a company login in line with the
// directory, through the sync Sync now runs (syncFollowed), so a person
// taken out of the user group loses the group's access within that time.
// For each login that is on and has a following group it reads the login's
// list of user groups once and the people of each followed user group once,
// paced as the daily sync's reads are, and nothing else. It holds the login
// in the daily sync's busy set while it reads, so a login's group pass and
// its daily run never overlap: a login a run holds is skipped, and a run
// due while the pass holds the login starts at the loop's next pass. A rate
// limit the paced call does not wait out ends that login's pass, and the
// next pass tries again. The groups are synced oldest sync first, so a pass
// its time limit ends reaches the rest next time.

const (
	// groupPassFirst is when the first pass runs after the server starts,
	// groupPassEvery how often it runs after that.
	groupPassFirst = 3 * time.Minute
	groupPassEvery = 15 * time.Minute
	// groupPassLimit bounds one pass over every login; it is below
	// groupPassEvery, so a pass always ends before the next one is due.
	groupPassLimit = 5 * time.Minute
)

// groupPassTimes answers when the first pass runs after the start and how
// often it runs after that: groupPassFirst and groupPassEvery, or
// Deployment.RosterRecheckEvery for both when it is set.
func (h *handler) groupPassTimes() (first, every time.Duration) {
	if d := h.dep.RosterRecheckEvery; d > 0 {
		return d, d
	}
	return groupPassFirst, groupPassEvery
}

// startGroupPasses starts the group pass's loop until stopGroupPasses.
// Starting it again while it runs does nothing.
func (h *handler) startGroupPasses() {
	first, every := h.groupPassTimes()
	h.groupPasses.start(first, every, func(ctx context.Context) { h.groupPass(ctx, time.Now()) })
}

// stopGroupPasses ends the loop and waits for a pass in flight, whose calls
// to a directory end with the loop's context. Calling it again, or on a
// loop never started, is fine.
func (h *handler) stopGroupPasses() { h.groupPasses.stop() }

// groupPass runs one pass at now over every company login, within
// groupPassLimit, each login at now moved on by the time the pass has
// taken. A pass already running makes this one do nothing; one login's
// failure never stops the others.
func (h *handler) groupPass(ctx context.Context, now time.Time) {
	if !h.groupPasses.running.TryLock() {
		return
	}
	defer h.groupPasses.running.Unlock()
	list, err := h.db.LoginProviders()
	if err != nil {
		log.Printf("company login: the group pass could not read the logins: %v", err)
		return
	}
	budget := h.groupPassBudget
	if budget <= 0 {
		budget = groupPassLimit
	}
	pctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	began := time.Now()
	for _, p := range list {
		if pctx.Err() != nil {
			return
		}
		h.groupPassLogin(pctx, p, now.Add(time.Since(began)))
	}
}

// groupPassLogin syncs, at now, each group following a user group of the
// login stored as p (followedByHand: never a group the company's directory
// pushes, whatever that directory's state), unless the login is off,
// unverified or held by its daily run.
func (h *handler) groupPassLogin(ctx context.Context, p metadb.LoginProvider, now time.Time) {
	defer func() {
		if v := recover(); v != nil {
			log.Printf("company login %s: the group pass stopped: %v", p.ID, v)
		}
	}()
	if !p.Enabled || !p.HasCredentials || p.VerifiedAt == nil {
		return
	}
	groups, err := h.followedByHand(p.ID)
	if err != nil {
		log.Printf("company login %s: the group pass could not read its groups: %v", p.ID, err)
		return
	}
	if len(groups) == 0 {
		return
	}
	if !h.syncs.claim(p.ID) {
		return
	}
	defer h.syncs.release(p.ID)
	login, ug, err := h.userGroupsOf(ctx, p.ID)
	if err != nil {
		var r *refusal
		if !errors.As(err, &r) && !errors.Is(err, metadb.ErrProviderNotReady) {
			log.Printf("company login %s: the group pass syncs no group: %v", p.ID, err)
		}
		return
	}
	slices.SortStableFunc(groups, func(a, b metadb.Group) int { return syncedOrder(a.SyncedAt, b.SyncedAt) })
	ctx = companylogin.Paced(ctx)
	listing, lerr := ug.UserGroups(ctx, tenantIDs(login))
	once := &onceMembers{ug: ug, read: map[string]membersRead{}}
	for _, snap := range groups {
		if ctx.Err() != nil {
			return
		}
		res, ok := h.syncListedGroup(ctx, login, once, listing, lerr, snap, now)
		if !ok {
			continue
		}
		switch {
		case res.err != nil && !errors.Is(res.err, metadb.ErrNotFollowing):
			log.Printf("company login %s: the group pass could not sync group %s: %v", p.ID, snap.ID, res.err)
		case res.out.SyncError != "" && res.out.SyncError != snap.SyncError:
			log.Printf("company login %s: group %s was not synced: %s", p.ID, snap.ID, res.out.SyncError)
		case len(res.out.Added) > 0 || len(res.out.Removed) > 0:
			log.Printf("company login %s: group %s gained %d and lost %d members", p.ID, snap.ID, len(res.out.Added), len(res.out.Removed))
		}
		if res.limited {
			return
		}
	}
}

// syncedOrder orders two groups' last syncs oldest first, a group never
// synced before every other.
func syncedOrder(a, b *time.Time) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	}
	return a.Compare(*b)
}

// onceMembers is a login's user groups with each user group's people read
// at most once: a second group following the same user group takes the
// first read's answer.
type onceMembers struct {
	ug   companylogin.UserGroups
	read map[string]membersRead
}

// membersRead is one read of a user group's people.
type membersRead struct {
	people []string
	err    error
}

func (o *onceMembers) UserGroups(ctx context.Context, tenants []string) ([]companylogin.UserGroup, error) {
	return o.ug.UserGroups(ctx, tenants)
}

func (o *onceMembers) UserGroupMembers(ctx context.Context, tenant, id string) ([]string, error) {
	key := tenant + "/" + id
	if r, ok := o.read[key]; ok {
		return r.people, r.err
	}
	people, err := o.ug.UserGroupMembers(ctx, tenant, id)
	o.read[key] = membersRead{people: people, err: err}
	return people, err
}
