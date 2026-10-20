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

// inboxNameWalk bounds how many numbered candidates a claim tries: a link
// flooded with one name refuses the next such file rather than walk every
// earlier one.
const inboxNameWalk = 1000

// claim picks the name this upload lands under: name when nothing holds it,
// else "name 2.ext", "name 3.ext" and so on (core/uniquename, the one
// collision scheme every client numbers with too), against the claims in
// flight and held, which answers whether the share holds a row at a path.
// held is asked under the claims' lock, so the decision cannot cross an
// upload committing that name: a claim is taken before its upload declares
// a row and released only after the row is committed or withdrawn, so a
// name is always visible as a claim, a row, or neither because it is free.
// It answers false when the first inboxNameWalk candidates are all taken.
// The release removes the claim.
func (c *inboxClaims) claim(shareID, name string, held func(path string) bool, total int64, by string) (chosen string, release func(), ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	live := c.byShare[shareID]
	for n := 1; n <= inboxNameWalk && chosen == ""; n++ {
		candidate := name
		if n > 1 {
			candidate = uniquename.Numbered(name, n)
		}
		if _, claimed := live[candidate]; !claimed && !held(candidate) {
			chosen = candidate
		}
	}
	if chosen == "" {
		return "", nil, false
	}
	if live == nil {
		live = map[string]inboxClaim{}
		c.byShare[shareID] = live
	}
	live[chosen] = inboxClaim{Total: total, By: by}
	return chosen, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.byShare[shareID], chosen)
		if len(c.byShare[shareID]) == 0 {
			delete(c.byShare, shareID)
		}
	}, true
}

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
