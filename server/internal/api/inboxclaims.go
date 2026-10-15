package api

import (
	"sort"
	"sync"

	"hyperdrop/core/uniquename"
)

// inboxClaims is the set of inbox uploads in flight, per share: the names
// claimed and how much each declared. A claim renames a colliding basename
// (a blind share: a second sender must never overwrite the first) and keeps
// two same-name uploads off one staging part. Request state, not row
// state: a pending row is written only once the name is settled.
type inboxClaims struct {
	mu      sync.Mutex
	byShare map[string]map[string]inboxClaim
}

// inboxClaim is one in-flight anonymous upload: the size its sender
// declared and the visitor token grouping it with that sender's other
// files. By is empty when the sender carries no cookie.
type inboxClaim struct {
	Total int64
	By    string
}

func newInboxClaims() *inboxClaims { return &inboxClaims{byShare: map[string]map[string]inboxClaim{}} }

// claim picks the name this upload lands under: name when nothing holds it,
// else "name 2.ext", "name 3.ext" and so on (core/uniquename, the one
// collision scheme every client numbers with too), against the paths the
// share already holds (taken) and the claims in flight. The release removes
// the claim.
func (c *inboxClaims) claim(shareID, name string, taken map[string]bool, total int64, by string) (chosen string, release func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	live := c.byShare[shareID]
	if live == nil {
		live = map[string]inboxClaim{}
		c.byShare[shareID] = live
	}
	chosen = uniquename.First(name, func(c string) bool { return taken[c] || hasClaim(live, c) })
	live[chosen] = inboxClaim{Total: total, By: by}
	return chosen, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.byShare[shareID], chosen)
		if len(c.byShare[shareID]) == 0 {
			delete(c.byShare, shareID)
		}
	}
}

func hasClaim(live map[string]inboxClaim, name string) bool { _, ok := live[name]; return ok }

// incoming lists the claims in flight for a share, in name order.
func (c *inboxClaims) incoming(shareID string) []incomingOut {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]incomingOut, 0, len(c.byShare[shareID]))
	for name, cl := range c.byShare[shareID] {
		out = append(out, incomingOut{Name: name, Total: cl.Total, By: cl.By})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
