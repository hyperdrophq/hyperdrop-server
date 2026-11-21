package api

import (
	"context"
	"errors"
	"hash/fnv"
	"log"
	"sync"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// The daily sync: once a day, in a quiet slot, the server reads each company
// login's whole directory (login.Directory's Sweep) and records every bound
// person's membership from it, which signs out each person the directory no
// longer calls a member, signed in or not, and marks each hand-picked person
// who left. Only a complete listing judges anyone: a run that could not read
// every page of every ticked workspace writes nothing and is retried an hour
// later. A complete listing in which a ticked workspace, or the whole
// listing, holds no member writes nothing either. The mass-leaver guard
// protects sign-ins and is judged among the people who are signed in: a
// listing that calls more than half of the signed-in people last known as
// members gone (when those are at least guardLeast) leaves the signed-in
// people it calls gone untouched and records only the answers that end
// nothing. The 4-hourly recheck (rostercheck.go) keeps judging
// people one by one whatever the sync answers.

const (
	// syncFirst is when the loop's first pass runs after the server starts,
	// syncEvery how often it runs after that.
	syncFirst = 2 * time.Minute
	syncEvery = 5 * time.Minute
	// syncSlotHour and syncSlotMinutes place a server's daily slot: syncSlotHour
	// local time plus a minute below syncSlotMinutes picked by the server's id,
	// so the servers of one company do not all read at once.
	syncSlotHour    = 2
	syncSlotMinutes = 180
	// syncRetry is how long after an incomplete run started the next one is
	// due, until the next day's slot.
	syncRetry = time.Hour
	// syncRunLimit bounds one run; the sweep's waits end with it. It is below
	// syncRetry, so a run always ends before the next one could be due.
	syncRunLimit = 50 * time.Minute
	// syncHistoryShown is how many runs the admin's view of a login lists.
	syncHistoryShown = 30
	// guardLeast is the fewest people last known as members whose loss in
	// one run the mass-leaver guard weighs (tooManyLeavers).
	guardLeast = 10
)

// What a run stores as its error: why it read less than the whole
// directory, why the guard stopped it, or that it failed on the server.
const (
	syncErrUnreachable    = "provider-unreachable"
	syncErrRateLimited    = "rate-limited"
	syncErrTimedOut       = "timed-out"
	syncErrStopped        = "stopped"
	syncErrTooManyLeavers = "too-many-leavers"
	syncErrNoMembers      = "no-members-listed"
	syncErrFailed         = "failed"
	// syncErrWrongWorkspace: the login's credentials are installed
	// somewhere other than the workspace it admits, so the run read nothing.
	syncErrWrongWorkspace = "wrong-workspace"
)

// syncLoop is the running loop and the logins a run holds: stop cancels the
// loop and waits for its pass.
type syncLoop struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
	// running is held for the length of a pass, so two never overlap.
	running sync.Mutex

	busyMu sync.Mutex
	// busy holds each login a run is reading, so one login never runs twice
	// at once, whoever asks.
	busy map[string]bool
}

// claim marks the login id as running and reports whether it was free.
func (l *syncLoop) claim(id string) bool {
	l.busyMu.Lock()
	defer l.busyMu.Unlock()
	if l.busy[id] {
		return false
	}
	if l.busy == nil {
		l.busy = map[string]bool{}
	}
	l.busy[id] = true
	return true
}

// release frees the login id for the next run.
func (l *syncLoop) release(id string) {
	l.busyMu.Lock()
	defer l.busyMu.Unlock()
	delete(l.busy, id)
}

// syncTimes answers when the loop's first pass runs after the start and how
// often it runs after that: syncFirst and syncEvery, or
// Deployment.RosterRecheckEvery for both when it is set.
func (h *handler) syncTimes() (first, every time.Duration) {
	if d := h.dep.RosterRecheckEvery; d > 0 {
		return d, d
	}
	return syncFirst, syncEvery
}

// startSyncs starts the loop: a pass syncFirst after the start, then one
// every syncEvery (syncTimes), until stopSyncs. Starting it again while it
// runs does nothing.
func (h *handler) startSyncs() {
	l := &h.syncs
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	l.cancel, l.done = cancel, done
	first, every := h.syncTimes()
	go func() {
		defer close(done)
		timer := time.NewTimer(first)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				h.syncDuePass(ctx, time.Now())
				timer.Reset(every)
			}
		}
	}()
}

// stopSyncs ends the loop and waits for a pass in flight, whose run ends
// with the loop's context and is recorded as stopped. Calling it again, or
// on a loop never started, is fine.
func (h *handler) stopSyncs() {
	l := &h.syncs
	l.mu.Lock()
	cancel, done := l.cancel, l.done
	l.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
}

// syncSlot is the server serverID's daily slot on day's date, in day's
// location: syncSlotHour plus fnv32a(serverID) % syncSlotMinutes minutes,
// 02:00 to 04:59 on the wall clock (a minute a change to summer time skips
// moves an hour on).
func syncSlot(serverID string, day time.Time) time.Time {
	f := fnv.New32a()
	f.Write([]byte(serverID))
	y, m, d := day.Date()
	return time.Date(y, m, d, syncSlotHour, int(f.Sum32()%syncSlotMinutes), 0, 0, day.Location())
}

// syncSlotAt is the latest slot at or before now: today's once it has come,
// else yesterday's, so an incomplete run is retried up to the next day's
// slot. With Deployment.RosterRecheckEvery set it is that long before now,
// so a test server syncs once in each such interval.
func (h *handler) syncSlotAt(now time.Time) time.Time {
	if d := h.dep.RosterRecheckEvery; d > 0 {
		return now.Add(-d)
	}
	id := ""
	if h.fs != nil {
		id = h.fs.ServerID()
	}
	slot := syncSlot(id, now)
	if now.Before(slot) {
		slot = syncSlot(id, now.AddDate(0, 0, -1))
	}
	return slot
}

// syncDue reports whether a login whose newest run is last (ok false for
// none) is due a run at now, slot being the latest slot: never before the
// slot; with no run since the slot; or when the newest run since the slot
// is incomplete (or never finished) and started at least syncRetry ago. A
// complete run, the guard's refusals included, is the day's.
func syncDue(last metadb.SyncRun, ok bool, slot, now time.Time) bool {
	switch {
	case now.Before(slot):
		return false
	case !ok || last.StartedAt.Before(slot):
		return true
	case last.Complete:
		return false
	}
	return now.Sub(last.StartedAt) >= syncRetry
}

// syncDuePass runs, one after another, the sync of every company login that
// is on, verified, reads a whole directory and is due (syncDue), each at now
// moved on by the time the pass has taken. A pass already running makes
// this one do nothing; one login's failure never stops the others.
func (h *handler) syncDuePass(ctx context.Context, now time.Time) {
	if !h.syncs.running.TryLock() {
		return
	}
	defer h.syncs.running.Unlock()
	list, err := h.db.LoginProviders()
	if err != nil {
		log.Printf("company login: the daily sync could not read the logins: %v", err)
		return
	}
	began := time.Now()
	for _, p := range list {
		if ctx.Err() != nil {
			return
		}
		h.syncIfDue(ctx, p, now.Add(time.Since(began)))
	}
}

// syncIfDue runs the login p's sync at now when it is due.
func (h *handler) syncIfDue(ctx context.Context, p metadb.LoginProvider, now time.Time) {
	defer func() {
		if v := recover(); v != nil {
			log.Printf("company login %s: the daily sync stopped: %v", p.ID, v)
		}
	}()
	if !p.Enabled || !p.HasCredentials || p.VerifiedAt == nil {
		return
	}
	last, err := h.db.SyncRuns(p.ID, 1)
	if err != nil {
		log.Printf("company login %s: the daily sync could not read its runs: %v", p.ID, err)
		return
	}
	var newest metadb.SyncRun
	if len(last) > 0 {
		newest = last[0]
	}
	if syncDue(newest, len(last) > 0, h.syncSlotAt(now), now) {
		h.syncProvider(ctx, p.ID, now)
	}
}

// syncProvider runs the sync of the company login providerID at now
// (syncDirectory) and answers the run it recorded. A login that is off,
// unverified, unknown or whose directory cannot be read whole records no
// run and answers the zero SyncRun.
func (h *handler) syncProvider(ctx context.Context, providerID string, now time.Time) metadb.SyncRun {
	_, roster, p, err := h.logins.provider(providerID)
	if err != nil {
		if !errors.Is(err, metadb.ErrProviderNotReady) && !errors.Is(err, metadb.ErrNoSuchProvider) {
			log.Printf("company login %s: the daily sync could not build the login: %v", providerID, err)
		}
		return metadb.SyncRun{}
	}
	dir, ok := roster.(companylogin.Directory)
	if !ok {
		return metadb.SyncRun{}
	}
	return h.syncDirectory(ctx, p, dir, now)
}

// syncDirectory is one run of the login p's sync over dir, started at now:
// it records the run, reads the whole directory within the run's budget
// (syncRunLimit), acts on the listing (applySweep) and records how the run
// ended, which it answers. While a run of p is in flight another answers
// the zero SyncRun at once. A panic ends the run, recorded as failed.
func (h *handler) syncDirectory(ctx context.Context, p metadb.LoginProvider, dir companylogin.Directory, now time.Time) (run metadb.SyncRun) {
	if !h.syncs.claim(p.ID) {
		return metadb.SyncRun{}
	}
	defer h.syncs.release(p.ID)
	run, err := h.db.StartSync(p.ID, now)
	if err != nil {
		if !errors.Is(err, metadb.ErrNoSuchProvider) {
			log.Printf("company login %s: the daily sync could not start: %v", p.ID, err)
		}
		return metadb.SyncRun{}
	}
	began := time.Now()
	defer func() {
		if v := recover(); v != nil {
			log.Printf("company login %s: the daily sync failed: %v", p.ID, v)
			run.Complete, run.Error = false, syncErrFailed
		}
		finished := now.Add(time.Since(began))
		run.FinishedAt = &finished
		if err := h.db.FinishSync(run); err != nil && !errors.Is(err, metadb.ErrNotFound) {
			log.Printf("company login %s: recording the daily sync: %v", p.ID, err)
		}
		logSync(p.ID, run)
	}()
	budget := h.syncBudget
	if budget <= 0 {
		budget = syncRunLimit
	}
	rctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	sweep := dir.Sweep(rctx)
	h.applySweep(rctx, &run, p, sweep, now)
	return run
}

// logSync logs how a run of the login id ended.
func logSync(id string, run metadb.SyncRun) {
	switch {
	case run.Error != "":
		log.Printf("company login %s: the daily sync ended %s (complete %v, %d members read, %d signed out)",
			id, run.Error, run.Complete, run.Members, run.SignedOut)
	case run.SignedOut > 0 || run.PicksLeft > 0:
		log.Printf("company login %s: the daily sync read %d members, signed out %d who left, %d picked people gone",
			id, run.Members, run.SignedOut, run.PicksLeft)
	}
}

// applySweep acts on what the sweep r of the login p read, into run, at
// now. An incomplete listing writes nothing: run takes the members its
// workspaces' pages read and why it stopped (syncErrorOf). A complete one:
//   - in which a ticked workspace, or the listing as a whole, holds no
//     member (noMembers) writes nothing and run takes no-members-listed;
//   - is judged person by person (judgeSweep) against who holds a sign-in
//     an answer would end (metadb.SignedInSubjects, the storage rule's own
//     predicate);
//   - when the mass-leaver guard trips (tooManyLeavers over the signed-in
//     people last known as members and those of them it calls gone), records
//     every answer but those of the signed-in people it calls gone, which
//     stay untouched, marks no pick, syncs no group and run takes
//     too-many-leavers: an answer about someone holding nothing to end
//     changes no access;
//   - otherwise records every answer (RecordChecks: a leaver's sign-ins
//     end and are counted), marks the picks who left and clears those who
//     came back, then syncs the login's groups.
//
// The answers are stamped now, when the listing was read; RecordChecks
// leaves alone a person whose answer recorded since is newer.
//
// A storage failure ends the run as failed.
func (h *handler) applySweep(ctx context.Context, run *metadb.SyncRun, p metadb.LoginProvider, r companylogin.SweepResult, now time.Time) {
	if !r.Complete() {
		for _, t := range r.Tenants {
			run.Members += t.Members
		}
		run.Error = syncErrorOf(r.Incomplete, ctx.Err())
		log.Printf("company login %s: the daily sync could not read the whole directory: %v", p.ID, r.Incomplete)
		return
	}
	run.Complete = true
	run.Members = listedMembers(r.People)
	if where, ok := noMembers(r, run.Members); ok {
		log.Printf("company login %s: %s lists no member; nobody was signed out", p.ID, where)
		run.Error = syncErrNoMembers
		return
	}
	fail := func(what string, err error) {
		log.Printf("company login %s: the daily sync could not %s: %v", p.ID, what, err)
		run.Complete, run.Error = false, syncErrFailed
	}
	bound, err := h.db.IdentitiesOf(p.ID)
	if err != nil {
		fail("read who is bound", err)
		return
	}
	held, err := h.db.SignedInSubjects(p.ID)
	if err != nil {
		fail("read who is signed in", err)
		return
	}
	picks, err := h.db.Picks(p.ID)
	if err != nil {
		fail("read the picks", err)
		return
	}
	v := judgeSweep(r.People, bound, held, picks)
	tripped := tooManyLeavers(v.current, v.ending)
	checks := v.checks
	if tripped {
		checks = v.spared
	}
	n, err := h.db.RecordChecks(p.ID, checks, now)
	run.SignedOut = n
	if err != nil {
		fail("record the answers", err)
		return
	}
	if tripped {
		log.Printf("company login %s: the directory's listing would sign out %d of the %d signed-in people last known as members; "+
			"they were left signed in", p.ID, v.ending, v.current)
		run.Error = syncErrTooManyLeavers
		return
	}
	if err := h.db.MarkPicks(p.ID, v.left, v.back, now); err != nil {
		fail("mark the picks", err)
		return
	}
	run.PicksLeft = len(v.left)
	h.syncProviderGroups(ctx, p, now)
}

// noMembers reports where a complete listing r holds no member, members
// being the people it lists as members (listedMembers): the first ticked
// workspace whose count of members is 0, else the whole listing when
// members is 0.
func noMembers(r companylogin.SweepResult, members int) (where string, ok bool) {
	for _, t := range r.Tenants {
		if t.Members == 0 {
			return "workspace " + t.Tenant, true
		}
	}
	if members == 0 {
		return "the directory", true
	}
	return "", false
}

// syncProviderGroups is the step of a complete run, after every answer is
// recorded, that brings the groups following one of the login p's user
// groups in line with its directory (syncLoginGroups, groupfollow.go).
func (h *handler) syncProviderGroups(ctx context.Context, p metadb.LoginProvider, now time.Time) {
	h.syncLoginGroups(ctx, p, now)
}

// syncErrorOf is what a run stores for a sweep that stopped with err, the
// run's own context having ended with ctxErr (nil while it runs): the run's
// budget spent is timed-out, the server stopping is stopped, a rate limit
// the sweep would not wait out is rate-limited, credentials installed
// outside the login's workspace are wrong-workspace, and anything else, a single
// call's own time limit included, is provider-unreachable.
func syncErrorOf(err, ctxErr error) string {
	var limited *companylogin.RateLimited
	switch {
	case errors.Is(ctxErr, context.DeadlineExceeded):
		return syncErrTimedOut
	case ctxErr != nil:
		return syncErrStopped
	case errors.As(err, &limited):
		return syncErrRateLimited
	case errors.Is(err, companylogin.ErrForeignCredentials):
		return syncErrWrongWorkspace
	}
	return syncErrUnreachable
}

// listedMembers counts the people a complete listing calls members.
func listedMembers(people []companylogin.Seen) int {
	n := 0
	for _, s := range people {
		if s.Status == companylogin.StatusMember {
			n++
		}
	}
	return n
}

// sweepVerdict is what a complete listing says about a login's people: an
// answer for every bound person it can judge (checks), the same without the
// signed-in people it calls non-members (spared), the guard's population
// (current: the signed-in people last known as members) and how many of
// them it calls non-members (ending: whose sign-ins it would end), and the
// picks who left and who are members.
type sweepVerdict struct {
	checks, spared  []metadb.CheckResult
	current, ending int
	left, back      []string
}

// judgeSweep judges the bound people and the picks of a login by the
// complete listing people, held naming the bound subjects who hold a
// sign-in an answer would end: a person listed has the status they were
// read with, a person not listed is not in any ticked workspace, and a
// person listed in a shape the rule cannot judge (unknown) is left alone.
func judgeSweep(people []companylogin.Seen, bound []metadb.Identity, held map[string]bool, picks []metadb.Pick) sweepVerdict {
	seen := make(map[string]companylogin.Status, len(people))
	for _, s := range people {
		seen[s.Subject] = s.Status
	}
	statusOf := func(subject string) companylogin.Status {
		if st, ok := seen[subject]; ok {
			return st
		}
		return companylogin.StatusNotInTenant
	}
	var v sweepVerdict
	for _, id := range bound {
		st := statusOf(id.Subject)
		if st == companylogin.StatusUnknown {
			continue
		}
		c := metadb.CheckResult{Subject: id.Subject, Status: string(st)}
		v.checks = append(v.checks, c)
		gone := st != companylogin.StatusMember
		if held[id.Subject] && lastKnownMember(id) {
			v.current++
			if gone {
				v.ending++
			}
		}
		if gone && held[id.Subject] {
			continue
		}
		v.spared = append(v.spared, c)
	}
	for _, pk := range picks {
		switch statusOf(pk.Subject) {
		case companylogin.StatusMember:
			v.back = append(v.back, pk.Subject)
		case companylogin.StatusUnknown:
		default:
			v.left = append(v.left, pk.Subject)
		}
	}
	return v
}

// lastKnownMember reports whether a bound person's last recorded answer
// leaves them a member: a member, or never asked. Someone recorded as gone
// stays bound and is no longer part of the guard's population.
func lastKnownMember(id metadb.Identity) bool {
	switch companylogin.Status(id.LastCheck) {
	case companylogin.StatusGuest, companylogin.StatusDeactivated, companylogin.StatusNotInTenant:
		return false
	}
	return true
}

// tooManyLeavers is the mass-leaver guard, judged among the signed-in
// people last known as members (current): a run that would end the
// sign-ins of more than half of them (ending), when they are at least
// guardLeast, is not believed. With fewer than guardLeast of them only the
// no-member guard (noMembers) applies.
func tooManyLeavers(current, ending int) bool {
	return current >= guardLeast && 2*ending > current
}
