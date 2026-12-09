package ddns

import (
	"log"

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
