package ddns

import (
	"context"
	"errors"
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
// parked it; any other domain is listed as an own domain. It runs under the
// manager's lock and takes none of the updater's.
func (u *Updater) Leaving(from, _ string) error {
	if u.Forwards == nil {
		return nil
	}
	now := u.Now().Unix()
	e, parked := u.Forwards.Get(from)
	switch st := u.store.Snapshot(); {
	case parked && e.Free():
		e.Since, e.State, e.Detail = now, forward.StateForwarding, ""
	case held(st) && FQDN(st.Name) == from:
		e = freeEntry(st, now)
	default:
		e = forward.Entry{Domain: from, Kind: forward.KindOwn, Since: now}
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
//     token the slot does not hold yet;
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
		if !e.Free() || (st.Name == e.Name && st.Token != "") {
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
//     the replacement it was set aside for was given up;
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
		}
	}
	u.settleList(current)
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
