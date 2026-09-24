package api

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"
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
// else name-2, name-3 and so on, against the paths the share already holds
// (taken) and the claims in flight. The release removes the claim.
func (c *inboxClaims) claim(shareID, name string, taken map[string]bool, total int64, by string) (chosen string, release func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	live := c.byShare[shareID]
	if live == nil {
		live = map[string]inboxClaim{}
		c.byShare[shareID] = live
	}
	chosen = name
	for n := 2; taken[chosen] || hasClaim(live, chosen); n++ {
		chosen = numbered(name, n)
	}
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

// numbered inserts "-n" before the extension: photo.jpg becomes
// photo-2.jpg; a name with no extension gets the suffix at the end.
func numbered(name string, n int) string {
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	return fmt.Sprintf("%s-%d%s", stem, n, ext)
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
