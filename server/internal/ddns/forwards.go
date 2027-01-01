package ddns

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"hyperdrop/server/internal/forward"
)

// held reports whether st is a connected free name: claimed, approved and
// published, with its machine token on file.
func held(st State) bool { return st.Name != "" && st.Token != "" && !st.Pending }

// freeEntry is the old-address entry of the free name st holds: its label,
// its token and what its last heartbeat did, so the name keeps its records
// current from the forwards file.
func freeEntry(st State, since int64) forward.Entry {
	return forward.Entry{
		Domain: FQDN(st.Name), Kind: forward.KindFree, Since: since, State: forward.StateForwarding,
		Name: st.Name, Token: st.Token,
		LastUpdate: st.LastUpdate, LastIP: st.LastIP, LastProbe: st.LastProbe,
	}
}

// Leaving is the domain manager's Leaving hook: it lists from as the newest
// old address before the domain file names to. A free name this server holds
// is listed with its token, taken from the slot or from the entry that
// parked it; any other domain is listed as an own domain, with the custom
// DDNS recipe the slot runs for it, or the one its entry still holds after a
// move back the slot has not taken yet. It runs under the manager's lock and
// takes none of the updater's.
func (u *Updater) Leaving(from, _ string) error {
	if u.Forwards == nil {
		return nil
	}
	now := u.Now().Unix()
	e, listed := u.Forwards.Get(from)
	switch st := u.store.Snapshot(); {
	case listed && e.Free():
		e.Since, e.State, e.Detail = now, forward.StateForwarding, ""
	case held(st) && FQDN(st.Name) == from:
		e = freeEntry(st, now)
	case listed && e.Recipes() && slotRecipe(st, from) == nil:
		e.Since, e.State, e.Detail = now, forward.StateForwarding, ""
	default:
		e = ownEntry(st, from, now)
	}
	return u.Forwards.Put(e)
}

// Left is the domain manager's Moved hook: current is the domain just
// persisted, so its own entry stops being an old address and every old
// address but the newest stops forwarding. It runs under the manager's lock
// and takes none of the updater's.
func (u *Updater) Left(current string) { u.settleList(current) }

// settleList makes the forwards file agree with current being the domain:
//
//   - current's own entry is unlisted, unless it parks a free name whose
//     token the slot does not hold yet, or keeps a DDNS recipe an empty slot
//     has not taken back yet;
//   - one old address stays, the newest. An older own domain leaves
//     certificate management through ForwardEnded; an older free name also
//     joins the releasing queue, which the update loop works off.
//
// Running it again changes nothing, which is what makes it the recovery for
// a stop between the forwards write and the domain write.
func (u *Updater) settleList(current string) {
	if u.Forwards == nil {
		return
	}
	if e, ok := u.Forwards.Get(current); ok && current != "" {
		st := u.store.Snapshot()
		if !keepsRecipe(e, st) && (!e.Free() || (st.Name == e.Name && st.Token != "" && (!st.Pending || st.Token == e.Token))) {
			if _, _, err := u.Forwards.Remove(current); err != nil {
				log.Printf("forward: unlisting the current domain %s: %v", current, err)
			}
		}
	}
	ended, err := u.Forwards.Trim(current)
	if err != nil {
		log.Printf("forward: keeping one old address: %v", err)
		return
	}
	for _, e := range ended {
		log.Printf("forward: %s stopped forwarding: the server left a newer address", e.Domain)
		if u.ForwardEnded != nil {
			u.ForwardEnded(e.Domain)
		}
	}
}

// Settle makes the free-name slot and the forwards file agree with the
// current domain. Boot calls it once the stores and the domain are loaded;
// every operation that changes either calls it under the tick lock.
func (u *Updater) Settle() {
	u.tickMu.Lock()
	defer u.tickMu.Unlock()
	u.settleLocked()
}

// settleLocked is Settle with tickMu held. Each rule is the completion of a
// step some operation began, so it is also the recovery for a stop between
// that operation's writes:
//
//   - a connected free name that is not the domain is an old address: it is
//     listed with its token and the slot is emptied, with nothing released;
//   - an empty slot beside the parked current free name takes the name back:
//     the replacement it was set aside for was given up. A slot that asks
//     for the same name anew with another token keeps its claim, and the
//     list keeps the parked token: only the names service knows which of the
//     two works (askParkedLocked);
//   - a DDNS recipe moves between the slot and the list
//     (settleRecipesLocked);
//   - the list is settled for the current domain (settleList).
//
// A server with no domain settles nothing.
func (u *Updater) settleLocked() {
	if u.Forwards == nil || u.Domain == nil {
		return
	}
	current := u.Domain()
	if current == "" {
		return
	}
	st := u.store.Snapshot()
	if held(st) && !st.Cancelled && FQDN(st.Name) != current {
		e, listed := u.Forwards.Get(FQDN(st.Name))
		if !listed || !e.Free() || e.Token != st.Token {
			if err := u.Forwards.Put(freeEntry(st, u.Now().Unix())); err != nil {
				log.Printf("forward: listing %s as the old address: %v", FQDN(st.Name), err)
				return
			}
		}
		if err := u.store.Disconnect(); err != nil {
			log.Printf("forward: emptying the free-name slot of %s: %v", FQDN(st.Name), err)
			return
		}
		u.failStreak = 0
		u.backoffUntil = time.Time{}
		log.Printf("forward: %s stays connected as the old address of %s", FQDN(st.Name), current)
	}
	if st = u.store.Snapshot(); st.Name == "" {
		if e, ok := u.Forwards.Get(current); ok && e.Free() {
			if err := u.store.Restore(e.Name, e.Token, e.LastUpdate, e.LastIP, e.LastProbe); err != nil {
				log.Printf("forward: returning %s to the free-name slot: %v", current, err)
				return
			}
			if !u.parkedServes(e) {
				if err := u.store.change(func(s *State) { s.Refused = true }); err != nil {
					log.Printf("forward: recording that %s was refused: %v", current, err)
				}
			}
		}
	}
	u.settleRecipesLocked(current)
	u.settleList(current)
}

// askParkedLocked settles which token the current free name works with when
// the forwards file parks one and st claims the name anew with another. A
// granted claim revokes the parked token before its answer arrives, and that
// answer can be lost, so neither file can tell. The names service is asked
// with the parked token, and when it works the name returns to the slot with
// it: returned is true and the claim is given up.
//
// Anything else leaves both tokens on file and the claim going on. A refusal
// is recorded on the entry, so NameStatus stops counting on the name, but it
// deletes nothing: the entry goes once the claim is confirmed (settleList).
// Every failure backs off through the entry's retry time.
func (u *Updater) askParkedLocked(ctx context.Context, st State) (returned bool, err error) {
	if u.Forwards == nil || u.Domain == nil || st.Approved || FQDN(st.Name) != u.Domain() {
		return false, nil
	}
	e, ok := u.Forwards.Get(FQDN(st.Name))
	now := u.Now()
	if !ok || !e.Free() || e.Token == st.Token || (e.LastError != "" && e.RetryAt > now.Unix()) {
		return false, nil
	}
	res, err := u.names.Update(ctx, e.Token)
	if err == nil {
		err = checkUpdateIP(res.IP)
	}
	if err != nil {
		reason := err.Error()
		if refusal(e.LastError) {
			// Only a successful update ends a refusal.
			reason = e.LastError
		}
		if refusal(reason) {
			u.parkedRefused.Store(e.Token)
		}
		if _, cerr := u.Forwards.Change(e.Domain, func(e *forward.Entry) {
			e.Failures++
			e.LastError, e.RetryAt = reason, now.Add(backoffFor(e.Failures)).Unix()
		}); cerr != nil {
			log.Printf("forward: recording the failed update of %s: %v", e.Domain, cerr)
		}
		return false, nil
	}
	if err := u.store.Restore(e.Name, e.Token, now.Unix(), res.IP, e.LastProbe); err != nil {
		return false, err
	}
	u.parkedRefused.Store("")
	u.noteClaim("")
	u.lastClaimError = ""
	u.failStreak = 0
	u.backoffUntil = time.Time{}
	log.Printf("forward: %s still works with the connection it had; the new claim is given up", e.Domain)
	u.settleList(e.Domain)
	return true, nil
}

// parkedServes reports whether e, the parked entry of the current free name,
// may be counted on: the names service has not refused its token, on file or
// since this start.
func (u *Updater) parkedServes(e forward.Entry) bool {
	refused, _ := u.parkedRefused.Load().(string)
	return e.Free() && !refusal(e.LastError) && refused != e.Token
}

// forwardsHold reports whether the forwards file lists st's name with st's
// token: the connection is then the old address's, and emptying the slot
// must not release it.
func (u *Updater) forwardsHold(st State) bool {
	if u.Forwards == nil || st.Name == "" {
		return false
	}
	e, ok := u.Forwards.Get(FQDN(st.Name))
	return ok && e.Free() && e.Token == st.Token
}

// setAsideLocked empties the slot of the name st holds so another name can
// be claimed. The name the server serves is parked in the forwards file
// with its token, where its heartbeat continues; a candidate still waiting,
// a name the registry refused and a name that is not the domain are
// released as a disconnect is.
func (u *Updater) setAsideLocked(ctx context.Context, st State) error {
	serves := u.Forwards != nil && u.Domain != nil && held(st) && !st.tokenRefused() && FQDN(st.Name) == u.Domain()
	if !serves {
		return u.releaseLocked(ctx)
	}
	if err := u.Forwards.Put(freeEntry(st, u.Now().Unix())); err != nil {
		return err
	}
	if err := u.store.Clear(); err != nil {
		return err
	}
	u.failStreak = 0
	u.backoffUntil = time.Time{}
	return nil
}

// claimLocked connects name: with the token the forwards file kept when
// name is this server's old address, and through a fresh claim and its
// account approval otherwise. A kept token the registry no longer knows
// (the owner connected the name elsewhere, or released it) ends that old
// address and falls back to the fresh claim.
func (u *Updater) claimLocked(ctx context.Context, name, serverID string) error {
	if u.Forwards == nil {
		return u.beginClaimLocked(ctx, name, serverID)
	}
	e, ok := u.Forwards.Get(FQDN(name))
	if !ok || !e.Free() || e.Name != name {
		return u.beginClaimLocked(ctx, name, serverID)
	}
	if u.Domain != nil && u.Domain() == e.Domain {
		// The parked current name: it returns to the slot as it is.
		u.settleLocked()
		if st := u.store.Snapshot(); held(st) && st.Name == name {
			return u.managedPostLocked(ctx)
		}
		return u.beginClaimLocked(ctx, name, serverID)
	}
	if err := u.store.Resume(e.Name, e.Token, e.LastIP, e.LastProbe); err != nil {
		return err
	}
	u.failStreak = 0
	u.backoffUntil = time.Time{}
	err := u.finishClaimLocked(ctx, u.store.Snapshot())
	if errors.Is(err, ErrUnknownToken) || errors.Is(err, ErrReleased) {
		u.endForwardLocked(e.Domain, "the names service no longer knows this server's connection to it")
		return u.beginClaimLocked(ctx, name, serverID)
	}
	return err
}

// endForwardLocked unlists domain for good and takes its certificate out of
// management. Nothing is released: the caller either did, or the registry
// already forgot the connection.
func (u *Updater) endForwardLocked(domain, why string) {
	if _, ok, err := u.Forwards.Remove(domain); err != nil {
		log.Printf("forward: unlisting %s: %v", domain, err)
		return
	} else if !ok {
		return
	}
	log.Printf("forward: %s stopped forwarding: %s", domain, why)
	if u.ForwardEnded != nil {
		u.ForwardEnded(domain)
	}
}

// forwardsWatched reports whether the forwards file gives the update loop
// work: an old free name or an old own domain's recipe to keep current, or
// a disconnect still owed.
func (u *Updater) forwardsWatched() bool {
	if u.Forwards == nil {
		return false
	}
	if len(u.Forwards.Releasing()) != 0 {
		return true
	}
	for _, e := range u.Forwards.Entries() {
		if e.Free() || e.Recipes() {
			return true
		}
	}
	return false
}

// forwardPostLocked is the tick of the old address, run after the current
// address's with tickMu held. It works off the disconnects owed for free
// names that stopped forwarding, then keeps each listed free name's records
// current: a post when the observed address moved or the heartbeat is due,
// compared against that entry's own last probe and last update. An old own
// domain that kept its DDNS recipe runs it (oldRecipePostLocked).
//
// An old name's failures are its own. They back off through the entry's
// retry time, never through the slot's failure streak, and nothing here
// touches the connectivity status, which describes the current address.
//
// A token the names service no longer knows ends the old address for good:
// the owner connected the name to another server or released it, the
// registry holds another token or none, and no later post could change
// that. The entry is unlisted, its certificate leaves management, and
// nothing retries.
func (u *Updater) forwardPostLocked(ctx context.Context) {
	if u.Forwards == nil {
		return
	}
	for _, r := range u.Forwards.Releasing() {
		err := u.names.Release(ctx, r.Token)
		if err != nil && !errors.Is(err, ErrReleased) && !errors.Is(err, ErrUnknownToken) {
			continue
		}
		if err := u.Forwards.Released(r); err != nil {
			log.Printf("forward: recording the disconnect of %s: %v", FQDN(r.Name), err)
			continue
		}
		log.Printf("forward: disconnected %s from this server; it stays in its owner's account", FQDN(r.Name))
	}
	slot := u.store.Snapshot()
	current := ""
	if u.Domain != nil {
		current = u.Domain()
	}
	var addr string
	var known, observed bool
	observe := func() (string, bool) {
		if !observed {
			addr, known = u.addr(ctx)
			observed = true
		}
		return addr, known
	}
	for _, e := range u.Forwards.Entries() {
		if e.Recipes() && e.Domain != current {
			u.oldRecipePostLocked(ctx, e, observe)
			continue
		}
		// A name the slot also holds is mid-return; the slot's tick posts
		// for it with the same token.
		if !e.Free() || e.Name == slot.Name {
			continue
		}
		nowTime := u.Now()
		now := nowTime.Unix()
		if e.LastError != "" && e.RetryAt > now {
			continue
		}
		observe()
		moved := known && addr != e.LastProbe
		due := now-e.LastUpdate >= int64(Heartbeat/time.Second)
		if !moved && !due {
			continue
		}
		res, err := u.names.Update(ctx, e.Token)
		if err == nil {
			err = checkUpdateIP(res.IP)
		}
		switch {
		case errors.Is(err, ErrUnknownToken) || errors.Is(err, ErrReleased):
			u.endForwardLocked(e.Domain, "its owner connected it to another server or released it")
		case err != nil:
			failures := e.Failures + 1
			retry := nowTime.Add(backoffFor(failures)).Unix()
			var serviceErr *ServiceError
			if errors.As(err, &serviceErr) && serviceErr.RetryAfter > retry {
				retry = serviceErr.RetryAfter
			}
			reason := err.Error()
			if _, cerr := u.Forwards.Change(e.Domain, func(e *forward.Entry) {
				e.State, e.Detail, e.CheckedAt = forward.StateFailing, reason, now
				e.LastError, e.RetryAt, e.Failures = reason, retry, failures
			}); cerr != nil {
				log.Printf("forward: recording the failed update of %s: %v", e.Domain, cerr)
			}
			if failures == 1 {
				log.Printf("forward: updating the old address %s failed: %v", e.Domain, err)
			}
		default:
			probe := e.LastProbe
			if known {
				probe = addr
			}
			if _, cerr := u.Forwards.Change(e.Domain, func(e *forward.Entry) {
				e.State, e.Detail, e.CheckedAt = forward.StateForwarding, "", now
				e.LastUpdate, e.LastIP, e.LastProbe = now, res.IP, probe
				e.LastError, e.RetryAt, e.Failures = "", 0, 0
			}); cerr != nil {
				log.Printf("forward: recording the update of %s: %v", e.Domain, cerr)
			}
		}
	}
}

// ErrNotForwarding is EndForward's answer for a domain that is not this
// server's old address.
var ErrNotForwarding = errors.New("this server does not forward that address")

// ErrNamesUnreachable is EndForward's answer when the names service could
// not be asked to disconnect an old free name: the name still forwards. It
// wraps the service's or the transport's own error.
var ErrNamesUnreachable = errors.New("the names service could not disconnect the free name")

// EndForward stops forwarding from domain on an administrator's word. An
// old own domain is unlisted and its certificate leaves management. An old
// free name is first disconnected at the names service, which withdraws its
// records and leaves the name in its owner's account; a service that cannot
// be reached answers ErrNamesUnreachable and leaves the entry as it is, to
// be ended again, and a service that already forgot the connection counts as
// disconnected. Any other error is the forwards file not taking the write:
// the entry stays listed, and for a free name the next heartbeat finds its
// token forgotten and unlists it.
func (u *Updater) EndForward(ctx context.Context, domain string) error {
	u.tickMu.Lock()
	defer u.tickMu.Unlock()
	if u.Forwards == nil || u.Domain == nil {
		return ErrNotForwarding
	}
	e, ok := u.Forwards.Get(domain)
	if !ok || !u.Forwards.Forwards(e.Domain, u.Domain()) {
		return ErrNotForwarding
	}
	if e.Free() {
		if err := u.names.Release(ctx, e.Token); err != nil && !errors.Is(err, ErrReleased) && !errors.Is(err, ErrUnknownToken) {
			return fmt.Errorf("%w: %w", ErrNamesUnreachable, err)
		}
	}
	if _, _, err := u.Forwards.Remove(e.Domain); err != nil {
		return fmt.Errorf("unlisting the old address %s: %w", e.Domain, err)
	}
	log.Printf("forward: %s stopped forwarding: an administrator ended it", e.Domain)
	if u.ForwardEnded != nil {
		u.ForwardEnded(e.Domain)
	}
	return nil
}
