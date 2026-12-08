package api

import (
	"context"
	"errors"
	"log"
	"slices"
	"sync"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// The membership recheck: every few minutes the server asks each company
// login's directory about the people signed in through it whose last answer
// is older than recheckAge (an administrator only while the login signed
// them in somewhere: metadb.DueForCheck), and signs out each one the
// directory no longer calls a member (every device token and web session,
// and of an administrator only those the login signed in; the account, its
// shares and its links stay). A directory that does not answer, or
// answers what cannot be read, says nothing about anyone: nobody is signed
// out, nothing is recorded as a check, and the login records when its
// directory stopped answering (unknown_since), which the first answer
// clears; a day of that is told to the admins (pushlogin.go). A person the
// directory does not find at all is signed out only once the same pass has
// proved the directory's credentials see the workspace (some answer found a
// person) and are installed in it (companylogin.Homed), since a credential
// of another tenant finds nobody, or only the people a shared channel shows
// it.

const (
	// recheckAge is how old a person's last answer may be before they are
	// asked about again.
	recheckAge = 4 * time.Hour
	// recheckEvery is how often the loop runs a pass; recheckFirst is when
	// it runs the first one after the server starts.
	recheckEvery = 5 * time.Minute
	recheckFirst = 30 * time.Second
	// recheckBatch is the most people one pass asks one login's directory
	// about: 100 every recheckEvery reaches 4,800 people in recheckAge,
	// within Slack's rate for users.info. A login with more due is logged.
	recheckBatch = 100
	// recheckPassLimit bounds one login's pass; each call to the directory is
	// held to its own few seconds by the provider package.
	recheckPassLimit = 2 * time.Minute
	// recheckSilentRun is how many directory calls in a row may go
	// unanswered before a login's pass stops: the directory is down, and the
	// next pass tries again.
	recheckSilentRun = 3
	// recheckProbes is how many other bound people a pass asks about, at
	// most, to prove the directory's credentials see the workspace when the
	// people due were all not found, or with nobody due to clear the mark of
	// a silent directory (probeRoster).
	recheckProbes = 3
	// recheckGap is the wait between two calls to a directory in one pass:
	// recheckBatch calls fit recheckPassLimit without a burst.
	recheckGap = 600 * time.Millisecond
)

// errFoundNobody is why a pass whose answers were all people the directory
// does not find, with nothing proving its credentials, signs nobody out.
var errFoundNobody = errors.New("the directory finds none of the people asked about, " +
	"so its credentials may belong to another workspace; nobody was signed out")

// recheckTimes answers when the loop's first pass runs after the start,
// how often it runs after that, and how old a person's last answer may be:
// the constants above, or Deployment.RosterRecheckEvery for all three when
// it is set.
func (h *handler) recheckTimes() (first, every, age time.Duration) {
	if d := h.dep.RosterRecheckEvery; d > 0 {
		return d, d, d
	}
	return recheckFirst, recheckEvery, recheckAge
}

// passLoop is a background loop of passes, the recheck's and the daily
// sync's: stop cancels it and waits for its pass.
type passLoop struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
	// running is held for the length of a pass, so two never overlap.
	running sync.Mutex
}

// start runs pass first after the start, then every every, until stop.
// Starting it again while it runs does nothing.
func (l *passLoop) start(first, every time.Duration, pass func(context.Context)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	l.cancel, l.done = cancel, done
	go func() {
		defer close(done)
		timer := time.NewTimer(first)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				pass(ctx)
				timer.Reset(every)
			}
		}
	}()
}

// stop ends the loop and waits for a pass in flight, which ends with the
// loop's context. Calling it again, or on a loop never started, is fine.
func (l *passLoop) stop() {
	l.mu.Lock()
	cancel, done := l.cancel, l.done
	l.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
}

// startRechecks starts the recheck loop: a pass recheckFirst after the
// start, then one every recheckEvery (recheckTimes), until stopRechecks.
// Starting it again while it runs does nothing.
func (h *handler) startRechecks() {
	first, every, _ := h.recheckTimes()
	h.rechecks.start(first, every, func(ctx context.Context) {
		if checked, revoked := h.recheckDue(ctx, time.Now()); revoked > 0 {
			log.Printf("company login: rechecked %d people, signed out %d who left", checked, revoked)
		}
	})
}

// stopRechecks ends the recheck loop and waits for a pass in flight, whose
// calls to a directory end with the loop's context.
func (h *handler) stopRechecks() { h.rechecks.stop() }

// recheckDue runs one pass at now over every company login and answers how
// many people it recorded an answer about and how many of them it signed
// out. A login that is off or holds no verified credentials is skipped, and
// the moment its directory stopped answering is cleared, since nothing asks
// it. One login's failure, or a panic in its pass, never stops the others.
// A pass already running makes this one do nothing.
func (h *handler) recheckDue(ctx context.Context, now time.Time) (checked, revoked int) {
	if !h.rechecks.running.TryLock() {
		return 0, 0
	}
	defer h.rechecks.running.Unlock()
	list, err := h.db.LoginProviders()
	if err != nil {
		log.Printf("company login: the recheck could not read the logins: %v", err)
		return 0, 0
	}
	for _, p := range list {
		if ctx.Err() != nil {
			break
		}
		c, r := h.recheckLogin(ctx, p, now)
		checked, revoked = checked+c, revoked+r
	}
	return checked, revoked
}

// recheckAnswer is the directory's answer about one person: the account
// they are bound to (username) and whether their last recorded answer left
// them a member (wasMember, lastKnownMember) come with it.
type recheckAnswer struct {
	subject   string
	status    companylogin.Status
	notFound  bool
	username  string
	wasMember bool
}

// rosterAsker asks one login's directory about people within a pass, gap
// apart, and ends its wait with ctx.
type rosterAsker struct {
	ctx    context.Context
	roster companylogin.Roster
	gap    time.Duration
	asked  int
}

// ask answers what the directory says about subject, whether that is a
// person it does not find at all (login.ErrNotFound), and the error that
// kept it from answering. Anything but a status is companylogin.StatusUnknown.
func (a *rosterAsker) ask(subject string) (status companylogin.Status, notFound bool, err error) {
	if a.asked > 0 && a.gap > 0 {
		t := time.NewTimer(a.gap)
		select {
		case <-a.ctx.Done():
			t.Stop()
			return companylogin.StatusUnknown, false, a.ctx.Err()
		case <-t.C:
		}
	}
	a.asked++
	status, err = a.roster.Check(a.ctx, companylogin.Identity{Subject: subject})
	if status == "" {
		status = companylogin.StatusUnknown
	}
	return status, status == companylogin.StatusDeactivated && errors.Is(err, companylogin.ErrNotFound), err
}

// found reports whether the directory found the person an answer is about:
// the answer is any status except unknown, and it is not a not-found.
func found(status companylogin.Status, notFound bool) bool {
	return status != companylogin.StatusUnknown && !notFound
}

// recheckLogin is recheckDue's pass over the login stored as stored. A pass
// whose people due all came back not found, or that found nobody it asked
// about, proves the credentials with probeRoster; without that proof it
// signs nobody out, records nothing as a check and marks the directory
// silent. A pass with nobody due and the directory marked silent asks about
// up to recheckProbes bound people until one is found, so the mark does not
// outlive the outage. A login that is on with no active directory
// (directoryOf) is not built, and one built with no directory to ask
// (askDirectory) or whose directory pushes its changes to the server
// (companylogin.Pushed) is not asked: nobody is signed out and nothing is
// recorded, the moment its directory stopped answering included.
func (h *handler) recheckLogin(ctx context.Context, stored metadb.LoginProvider, now time.Time) (checked, revoked int) {
	defer func() {
		if v := recover(); v != nil {
			log.Printf("company login %s: the recheck stopped: %v", stored.ID, v)
		}
	}()
	if needOn.ready(stored) && h.directoryOf(stored).State != dirStateActive {
		return 0, 0
	}
	_, roster, p, err := h.logins.provider(ctx, stored.ID)
	if errors.Is(err, metadb.ErrProviderNotReady) {
		if stored.UnknownSince != nil {
			h.setUnknownSince(stored.ID, nil)
		}
		return 0, 0
	}
	if err != nil {
		log.Printf("company login %s: the recheck could not build the login: %v", stored.ID, err)
		return 0, 0
	}
	if _, pushed := roster.(companylogin.Pushed); pushed || !h.askDirectory(roster) {
		return 0, 0
	}
	_, _, age := h.recheckTimes()
	due, err := h.db.DueForCheck(p.ID, now.Add(-age), recheckBatch+1)
	if err != nil {
		log.Printf("company login %s: the recheck could not read who is due: %v", p.ID, err)
		return 0, 0
	}
	if len(due) > recheckBatch {
		log.Printf("company login %s: more than %d people are due a recheck; the next passes ask about the rest", p.ID, recheckBatch)
		due = due[:recheckBatch]
	}
	if len(due) == 0 && p.UnknownSince == nil {
		return 0, 0
	}
	budget := h.recheckBudget
	if budget <= 0 {
		budget = recheckPassLimit
	}
	pctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	asker := &rosterAsker{ctx: pctx, roster: roster, gap: h.recheckGap}
	if len(due) == 0 {
		// Nobody is due, and the directory is marked silent: the first
		// bound person it finds tells that it answers now.
		proved, none := h.probeRoster(asker, p, nil, recheckProbes, now)
		if (proved || none) && ctx.Err() == nil {
			h.setUnknownSince(p.ID, nil)
		}
		return 0, 0
	}
	var answers []recheckAnswer
	var silence error
	silent, proved := 0, false
	skip := make([]string, 0, len(due))
	for _, id := range due {
		skip = append(skip, id.Subject)
	}
	for _, id := range due {
		if pctx.Err() != nil || silent >= recheckSilentRun {
			break
		}
		status, notFound, err := asker.ask(id.Subject)
		if status == companylogin.StatusUnknown {
			silent++
			silence = err
			continue
		}
		silent = 0
		answers = append(answers, recheckAnswer{subject: id.Subject, status: status, notFound: notFound,
			username: id.Username, wasMember: lastKnownMember(id)})
		proved = proved || found(status, notFound)
	}
	if len(answers) > 0 && !proved {
		proved, _ = h.probeRoster(asker, p, skip, recheckProbes, now)
	}
	unproved := errFoundNobody
	if proved && slices.ContainsFunc(answers, func(a recheckAnswer) bool { return a.notFound }) {
		// A person not found is signed out only by credentials installed
		// in the login's own workspace.
		if homed, ok := roster.(companylogin.Homed); ok {
			switch err := homed.Home(pctx); {
			case errors.Is(err, companylogin.ErrForeignCredentials):
				proved, unproved = false, err
			case err != nil:
				// The directory did not say where its credentials are
				// installed: the people it found are recorded, and the
				// ones it did not find are asked about again.
				answers = slices.DeleteFunc(answers, func(a recheckAnswer) bool { return a.notFound })
				if len(answers) == 0 {
					proved, unproved = false, err
				}
			}
		}
	}
	if ctx.Err() != nil {
		// The server is stopping: a pass cut short records none of its
		// answers (a member a probe found may already be recorded), and the
		// next process asks again.
		return 0, 0
	}
	switch {
	case len(answers) == 0:
		h.markUnknown(p, now, silence)
		return 0, 0
	case !proved:
		h.markUnknown(p, now, unproved)
		return 0, 0
	}
	checked, revoked = h.recordAnswers(p, answers, now)
	if p.UnknownSince != nil {
		h.setUnknownSince(p.ID, nil)
		log.Printf("company login %s: the directory answers again", p.ID)
	}
	return checked, revoked
}

// probeRoster asks the login p's directory about up to limit bound people
// outside skip, the ones last answered a member first and most recently
// checked first (metadb.ProbeCandidates), until one is found, and answers
// whether one was (proved: the directory's credentials see the workspace)
// and whether there was nobody to ask. A member found is recorded as
// checked at now; an answer of unknown, or a person not found, proves
// nothing.
func (h *handler) probeRoster(asker *rosterAsker, p metadb.LoginProvider, skip []string, limit int,
	now time.Time) (proved, none bool) {
	people, err := h.db.ProbeCandidates(p.ID, skip, limit)
	if err != nil {
		log.Printf("company login %s: the recheck could not read whom to ask: %v", p.ID, err)
		return false, false
	}
	for _, id := range people {
		if asker.ctx.Err() != nil {
			break
		}
		status, notFound, _ := asker.ask(id.Subject)
		if !found(status, notFound) {
			continue
		}
		if status == companylogin.StatusMember {
			if err := h.db.RecordCheck(p.ID, id.Subject, string(status), false, now); err != nil &&
				!errors.Is(err, metadb.ErrNoSuchIdentity) {
				log.Printf("company login %s: recording a recheck: %v", p.ID, err)
			}
		}
		return true, false
	}
	return false, len(people) == 0
}

// recordAnswers records each answer at now and signs out each person it
// does not call a member, answering how many answers it recorded and how
// many people it signed out: a leaver whose sign-ins were already gone (an
// administrator's password sessions stay) is recorded and not counted.
func (h *handler) recordAnswers(p metadb.LoginProvider, answers []recheckAnswer, now time.Time) (checked, revoked int) {
	for _, a := range answers {
		leaver := a.status != companylogin.StatusMember
		ended, err := h.db.RecordCheckEnded(p.ID, a.subject, string(a.status), leaver, now)
		if errors.Is(err, metadb.ErrNoSuchIdentity) {
			continue
		}
		if err != nil {
			log.Printf("company login %s: recording a recheck: %v", p.ID, err)
			continue
		}
		checked++
		if ended {
			revoked++
		}
		h.auditMembership(a.username, leaver, ended || a.wasMember, a.wasMember, "recheck")
	}
	return checked, revoked
}

// markUnknown records now as when the login p's directory stopped
// answering, logging why, unless it already records an earlier moment: an
// outage is logged once, when it starts.
func (h *handler) markUnknown(p metadb.LoginProvider, now time.Time, why error) {
	if p.UnknownSince == nil {
		log.Printf("company login %s: the recheck has no answer from the directory: %v", p.ID, why)
		h.setUnknownSince(p.ID, &now)
	}
}

func (h *handler) setUnknownSince(id string, t *time.Time) {
	if err := h.db.SetProviderUnknownSince(id, t); err != nil && !errors.Is(err, metadb.ErrNoSuchProvider) {
		log.Printf("company login %s: recording whether its directory answers: %v", id, err)
	}
}
