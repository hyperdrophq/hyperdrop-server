package api

import (
	"context"
	"errors"
	"log"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// One consumer per server. The channel is just a wakeup: the indexed
// identity rows survive restarts, and the idle timer picks up retries.
type slackEventLoop struct {
	passLoop
	wake chan struct{}
	// Only the consumer reads or sets this. Slack rate limits users.info
	// for the installation, so a new event must not skip Retry-After.
	pauseUntil time.Time
}

func (h *handler) startSlackEvents() {
	l := &h.slackEvents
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
		for ctx.Err() == nil {
			if h.processSlackCheck(ctx) {
				// Never let wakeups bypass spacing between users.info calls.
				select {
				case <-ctx.Done():
					return
				case <-time.After(max(recheckGap, time.Until(l.pauseUntil))):
				}
				continue
			}
			select {
			case <-ctx.Done():
				return
			case <-l.wake:
			case <-time.After(time.Minute):
			}
		}
	}()
}

// processSlackCheck answers whether the worker should look for more work.
// A directory error cannot evict anyone. Retry without blocking other IDs.
func (h *handler) processSlackCheck(ctx context.Context) (more bool) {
	defer func() {
		if recover() != nil {
			log.Print("company login: Slack event check interrupted")
			more = false
		}
	}()
	c, ok, err := h.db.NextSlackCheck(time.Now())
	if err != nil {
		log.Print("company login: cannot read pending Slack checks")
		return false
	}
	if !ok {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	err = h.checkSlackMember(ctx, c)
	if err == nil {
		return true
	}
	var retry *time.Time
	if !errors.Is(err, metadb.ErrProviderNotReady) && !errors.Is(err, metadb.ErrNoSuchProvider) {
		at := time.Now().Add(time.Minute)
		var limited *companylogin.RateLimited
		if errors.As(err, &limited) {
			at = time.Now().Add(limited.RetryAfter)
			h.slackEvents.pauseUntil = at
		}
		retry = &at
		log.Print("company login: Slack membership check failed, will retry")
	}
	if err := h.db.DeferSlackCheck(c, retry); err != nil {
		log.Print("company login: cannot reschedule a Slack check")
		return false
	}
	return true
}

func (h *handler) checkSlackMember(ctx context.Context, c metadb.SlackCheck) error {
	_, roster, p, err := h.logins.provider(ctx, c.Provider)
	if err != nil {
		return err
	}
	if !p.HasSlackSigningSecret || p.VerifiedAt == nil || roster == nil {
		return metadb.ErrProviderNotReady
	}
	started := time.Now()
	asker := rosterAsker{ctx: ctx, roster: roster, gap: h.recheckGap}
	status, missing, err := asker.ask(c.Subject)
	if missing {
		// As in the periodic pass, a missing user alone cannot distinguish a
		// departure from the wrong installation. Require both proofs.
		proved, _ := h.probeRoster(&asker, p, []string{c.Subject}, recheckProbes, started)
		home, ok := roster.(companylogin.Homed)
		if !proved || !ok {
			return errFoundNobody
		}
		err = home.Home(ctx)
	}
	if err != nil {
		return err
	}
	if status == companylogin.StatusUnknown || ctx.Err() != nil {
		return companylogin.ErrUnreachable
	}
	left := status != companylogin.StatusMember
	before, ended, err := h.db.FinishSlackCheck(c, *p.VerifiedAt, started, string(status), left)
	if err == nil && before.Username != "" {
		wasMember := lastKnownMember(before)
		h.auditMembership(before.Username, left, ended || wasMember, wasMember, "slack-event")
	}
	return err
}
