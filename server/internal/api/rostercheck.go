package api

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// The membership recheck: every few minutes the server asks each company
// login's directory about the people signed in through it whose last answer
// is older than recheckAge, and signs out (every device token and web
// session; the account, its shares and its links stay) each one the
// directory no longer calls a member. A directory that does not answer, or
// answers what cannot be read, says nothing about anyone: nobody is signed
// out, nothing is recorded as a check, and the login records when its
// directory stopped answering (unknown_since), which the first answer
// clears; a day of that is told to the admins (pushlogin.go).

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
	// recheckNotFoundFloor is how many people a pass must have asked about
	// before the directory finding none of them reads as a credential of
	// another tenant rather than as everyone gone (wrongCredential).
	recheckNotFoundFloor = 3
)

// errFoundNobody is why a pass that wrongCredential judges answers nothing.
var errFoundNobody = errors.New("the directory finds none of the people asked about, " +
	"so its credentials may belong to another workspace; nobody was signed out")

// recheckLoop is the running loop: stop cancels it and waits for its pass.
type recheckLoop struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
	// running is held for the length of a pass, so two never overlap.
	running sync.Mutex
}

// startRechecks starts the loop: a pass recheckFirst after the start, then
// one every recheckEvery, until stopRechecks. Starting it again while it
// runs does nothing.
func (h *handler) startRechecks() {
	l := &h.rechecks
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
		timer := time.NewTimer(recheckFirst)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				if checked, revoked := h.recheckDue(ctx, time.Now()); revoked > 0 {
					log.Printf("company login: rechecked %d people, signed out %d who left", checked, revoked)
				}
				timer.Reset(recheckEvery)
			}
		}
	}()
}

// stopRechecks ends the loop and waits for a pass in flight, whose calls to
// a directory end with the loop's context. Calling it again, or on a loop
// never started, is fine.
func (h *handler) stopRechecks() {
	l := &h.rechecks
	l.mu.Lock()
	cancel, done := l.cancel, l.done
	l.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
}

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

// recheckAnswer is the directory's answer about one person.
type recheckAnswer struct {
	subject  string
	status   companylogin.Status
	notFound bool
}

// recheckLogin is recheckDue's pass over the login stored as stored.
func (h *handler) recheckLogin(ctx context.Context, stored metadb.LoginProvider, now time.Time) (checked, revoked int) {
	defer func() {
		if v := recover(); v != nil {
			log.Printf("company login %s: the recheck stopped: %v", stored.ID, v)
			checked, revoked = 0, 0
		}
	}()
	_, roster, p, err := h.logins.provider(stored.ID)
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
	due, err := h.db.DueForCheck(p.ID, now.Add(-recheckAge), recheckBatch+1)
	if err != nil {
		log.Printf("company login %s: the recheck could not read who is due: %v", p.ID, err)
		return 0, 0
	}
	if len(due) > recheckBatch {
		log.Printf("company login %s: more than %d people are due a recheck; the next passes ask about the rest", p.ID, recheckBatch)
		due = due[:recheckBatch]
	}
	if len(due) == 0 {
		return 0, 0
	}
	budget := h.recheckBudget
	if budget <= 0 {
		budget = recheckPassLimit
	}
	pctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var answers []recheckAnswer
	var silence error
	silent, asked := 0, 0
	for _, id := range due {
		if pctx.Err() != nil || silent >= recheckSilentRun {
			break
		}
		asked++
		status, err := roster.Check(pctx, companylogin.Identity{Subject: id.Subject})
		if status == companylogin.StatusUnknown || status == "" {
			silent++
			silence = err
			continue
		}
		silent = 0
		answers = append(answers, recheckAnswer{id.Subject, status, errors.Is(err, companylogin.ErrNotFound)})
	}
	if ctx.Err() != nil {
		// The server is stopping: a pass cut short records nothing, since
		// the answers it has may be too few to judge together, and the
		// next process asks again.
		return 0, 0
	}
	if wrongCredential(answers, asked, len(due)) {
		h.markUnknown(p, now, errFoundNobody)
		return 0, 0
	}
	checked, revoked = h.recordAnswers(p, answers, now)
	switch {
	case len(answers) > 0 && p.UnknownSince != nil:
		h.setUnknownSince(p.ID, nil)
		log.Printf("company login %s: the directory answers again", p.ID)
	case len(answers) == 0:
		h.markUnknown(p, now, silence)
	}
	return checked, revoked
}

// wrongCredential reports whether the answers a pass got, after asking
// about asked of the due people it read, read as a directory credential of
// another tenant: every answer is a person the directory does not find at
// all, and the pass asked about at least recheckNotFoundFloor people or
// stopped before asking about every one due. Only a pass that asked about
// every one of fewer people than that signs out the people it does not find.
func wrongCredential(answers []recheckAnswer, asked, due int) bool {
	if len(answers) == 0 || (asked < recheckNotFoundFloor && asked == due) {
		return false
	}
	for _, a := range answers {
		if !a.notFound {
			return false
		}
	}
	return true
}

// recordAnswers records each answer at now and signs out each person it
// does not call a member, answering how many it recorded and signed out.
func (h *handler) recordAnswers(p metadb.LoginProvider, answers []recheckAnswer, now time.Time) (checked, revoked int) {
	for _, a := range answers {
		leaver := a.status != companylogin.StatusMember
		err := h.db.RecordCheck(p.ID, a.subject, string(a.status), leaver, now)
		if errors.Is(err, metadb.ErrNoSuchIdentity) {
			continue
		}
		if err != nil {
			log.Printf("company login %s: recording a recheck: %v", p.ID, err)
			continue
		}
		checked++
		if leaver {
			revoked++
		}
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
