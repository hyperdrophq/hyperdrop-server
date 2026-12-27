package ddns

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"hyperdrop/server/internal/forward"
)

// The old own domain's recipe.
//
// An own domain the server leaves while a custom DDNS recipe keeps its
// records on this server's address takes the recipe with it into the
// forwards file, so the old domain keeps following the address for as long
// as it forwards. It publishes the address the current domain points at,
// which the current address's own update has already judged, and it stops
// with the old address: Stop Forwarding and a newer move drop the entry and
// the recipe in it. A move back to the old domain returns the recipe to the
// slot.

// slotRecipe is the custom recipe the slot runs for domain, or nil: an
// external recipe sends nothing and has nothing to carry.
func slotRecipe(st State, domain string) *HTTPConfig {
	if c := st.Custom; c != nil && c.Mode == "custom" && c.Domain == domain && len(c.Requests) != 0 {
		return c
	}
	return nil
}

// ownEntry is the old-address entry of the own domain from, carrying the
// slot's recipe for it, when there is one, with the address it last
// published and when.
func ownEntry(st State, from string, since int64) forward.Entry {
	e := forward.Entry{Domain: from, Kind: forward.KindOwn, Since: since, State: forward.StateForwarding}
	c := slotRecipe(st, from)
	if c == nil {
		return e
	}
	b, err := json.Marshal(c)
	if err != nil {
		log.Printf("forward: keeping the DDNS recipe of %s: %v", from, err)
		return e
	}
	e.Recipe = b
	e.LastProbe = st.LastProbe
	if st.Pending {
		e.LastProbe = st.CustomLastProbe
	}
	e.LastUpdate = st.Connectivity.LastSuccess
	return e
}

// entryRecipe decodes an entry's recipe, nil when it holds none or one that
// does not decode.
func entryRecipe(e forward.Entry) *HTTPConfig {
	if !e.Recipes() {
		return nil
	}
	var c HTTPConfig
	if err := json.Unmarshal(e.Recipe, &c); err != nil {
		log.Printf("forward: the DDNS recipe kept for %s does not decode: %v", e.Domain, err)
		return nil
	}
	return &c
}

// settleRecipesLocked completes the two steps of a recipe's move between the
// slot and the forwards file, with tickMu held:
//
//   - a slot recipe for a domain that is not current, which the forwards
//     entry for that domain already holds, leaves the slot;
//   - a recipe the current domain's own entry holds returns to the slot,
//     with the address it last published, unless the slot holds a free name
//     or a recipe of the current domain's own; settleList then unlists the
//     entry. A slot recipe for another domain no entry holds is one the
//     server refuses to run, and it is replaced.
func (u *Updater) settleRecipesLocked(current string) {
	st := u.store.Snapshot()
	if c := st.Custom; c != nil && c.Domain != current {
		if e, ok := u.Forwards.Get(c.Domain); ok && e.Recipes() {
			if err := u.store.change(func(s *State) {
				s.Custom, s.VerifiedIP, s.AddressRefusedAt, s.CustomLastProbe = nil, "", 0, ""
				s.Connectivity.Mode, s.Connectivity.Domain = "", ""
				s.Connectivity.Provider, s.Connectivity.ProviderZone, s.Connectivity.RecipeVersion = "", "", 0
				s.Connectivity.NextAttempt, s.Connectivity.IncidentAt, s.Connectivity.Alert = 0, 0, false
				s.Connectivity.LastError, s.Connectivity.Failures = "", 0
			}); err != nil {
				log.Printf("forward: moving the DDNS recipe of %s out of the slot: %v", c.Domain, err)
				return
			}
			log.Printf("forward: the DDNS recipe of %s keeps running for the old address", c.Domain)
		}
	}
	st = u.store.Snapshot()
	if st.Name != "" || (st.Custom != nil && st.Custom.Domain == current) {
		return
	}
	e, ok := u.Forwards.Get(current)
	if !ok {
		return
	}
	c := entryRecipe(e)
	if c == nil {
		return
	}
	if err := u.store.change(func(s *State) {
		s.Custom = c
		s.LastProbe = e.LastProbe
		s.VerifiedIP, s.AddressRefusedAt = "", 0
		s.Connectivity.Mode, s.Connectivity.Domain = c.Mode, c.Domain
		s.Connectivity.Provider, s.Connectivity.ProviderZone, s.Connectivity.RecipeVersion = c.Provider, c.ProviderZone, c.RecipeVersion
		s.Connectivity.LastSuccess = e.LastUpdate
		addEvent(&s.Connectivity, u.Now().Unix(), "configured", "DNS management configured: "+c.Mode)
	}); err != nil {
		log.Printf("forward: returning the DDNS recipe of %s to the slot: %v", current, err)
		return
	}
	u.failStreak = 0
	u.backoffUntil = time.Time{}
	log.Printf("forward: %s is the domain again and runs its DDNS recipe", current)
}

// keepsRecipe reports whether the current domain's entry e must stay listed
// until settleRecipesLocked returns its recipe to the slot: it holds one, and
// the slot holds no recipe of e's domain and no free name that stays. A
// connected free name that is not the domain is one the move is leaving,
// which settleLocked lists and empties from the slot before the recipe
// returns.
func keepsRecipe(e forward.Entry, st State) bool {
	if !e.Recipes() || (st.Custom != nil && st.Custom.Domain == e.Domain) {
		return false
	}
	return st.Name == "" || (held(st) && FQDN(st.Name) != e.Domain)
}

// publishedAddress is the address the current domain's records hold, as
// this server's own update last set it: the free name's, which the names
// service reports, or the current recipe's. With neither it is the observed
// address, refused where another server answers for the current hostnames
// with its own certificate.
func (u *Updater) publishedAddress(ctx context.Context, observed func() (string, bool)) (string, bool) {
	st := u.store.Snapshot()
	if held(st) {
		return st.LastIP, st.LastIP != ""
	}
	if u.Domain != nil {
		if c := slotRecipe(st, u.Domain()); c != nil {
			ip := st.LastProbe
			if st.Pending {
				ip = st.CustomLastProbe
			}
			return ip, ip != "" && st.Connectivity.LastSuccess != 0
		}
	}
	ip, known := observed()
	if !known || u.addressAnswersElsewhere(ctx, ip) {
		return "", false
	}
	return ip, true
}

// oldRecipePostLocked runs an old own domain's recipe, with tickMu held:
// when the address the current domain points at differs from the one the
// recipe last published, and every Heartbeat to reconcile records edited
// elsewhere. Its failures are its own: they back off through the entry and
// never touch the slot's status or alerts.
func (u *Updater) oldRecipePostLocked(ctx context.Context, e forward.Entry, observed func() (string, bool)) {
	now := u.Now()
	if e.LastError != "" && e.RetryAt > now.Unix() {
		return
	}
	c := entryRecipe(e)
	if c == nil {
		return
	}
	if c.CredentialExpiresAt > 0 && now.Unix() >= c.CredentialExpiresAt {
		u.oldRecipeFailed(e, "DDNS credentials have expired", now.Add(time.Hour).Unix())
		return
	}
	ip, known := u.publishedAddress(ctx, observed)
	if !known {
		return
	}
	moved := ip != e.LastProbe
	if !moved && now.Unix()-e.LastUpdate < int64(Heartbeat/time.Second) {
		return
	}
	f, err := u.runRecipeSteps(ctx, c, ip, e.LastProbe, e.Failures, now.Unix(), false)
	if err == nil && f != nil {
		u.oldRecipeFailed(e, f.reason, f.wait)
		return
	}
	if err != nil {
		u.oldRecipeFailed(e, err.Error(), now.Add(backoffFor(e.Failures+1)).Unix())
		return
	}
	if _, cerr := u.Forwards.Change(e.Domain, func(e *forward.Entry) {
		e.LastUpdate, e.LastProbe = now.Unix(), ip
		e.LastError, e.RetryAt, e.Failures = "", 0, 0
	}); cerr != nil {
		log.Printf("forward: recording the DDNS update of %s: %v", e.Domain, cerr)
		return
	}
	if moved {
		log.Printf("forward: the old address %s now points at %s", e.Domain, ip)
		if u.ForwardPublished != nil {
			u.ForwardPublished(e.Domain)
		}
	}
}

func (u *Updater) oldRecipeFailed(e forward.Entry, reason string, retry int64) {
	failures := e.Failures + 1
	if _, err := u.Forwards.Change(e.Domain, func(e *forward.Entry) {
		e.LastError, e.RetryAt, e.Failures = reason, retry, failures
	}); err != nil {
		log.Printf("forward: recording the failed DDNS update of %s: %v", e.Domain, err)
	}
	if failures == 1 {
		log.Printf("forward: updating the DNS records of the old address %s failed: %s", e.Domain, reason)
	}
}
