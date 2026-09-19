package api

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"
)

// catchClaims is the set of catch uploads in flight, per drop: the names
// claimed and how much each declared. A claim renames a colliding basename
// (a blind drop: a second sender must never overwrite the first) and keeps
// two same-name uploads off one staging part. Request state, not row
// state: a pending row is written only once the name is settled.
type catchClaims struct {
	mu     sync.Mutex
	byDrop map[string]map[string]catchClaim
}

// catchClaim is one in-flight anonymous upload: the size its sender
// declared and the visitor token grouping it with that sender's other
// files. By is empty when the sender carries no cookie.
type catchClaim struct {
	Total int64
	By    string
}

func newCatchClaims() *catchClaims { return &catchClaims{byDrop: map[string]map[string]catchClaim{}} }

// claim picks the name this upload lands under: name when nothing holds it,
// else name-2, name-3 and so on, against the paths the drop already holds
// (taken) and the claims in flight. The release removes the claim.
func (c *catchClaims) claim(dropID, name string, taken map[string]bool, total int64, by string) (chosen string, release func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	live := c.byDrop[dropID]
	if live == nil {
		live = map[string]catchClaim{}
		c.byDrop[dropID] = live
	}
	chosen = name
	for n := 2; taken[chosen] || hasClaim(live, chosen); n++ {
		chosen = numbered(name, n)
	}
	live[chosen] = catchClaim{Total: total, By: by}
	return chosen, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.byDrop[dropID], chosen)
		if len(c.byDrop[dropID]) == 0 {
			delete(c.byDrop, dropID)
		}
	}
}

func hasClaim(live map[string]catchClaim, name string) bool { _, ok := live[name]; return ok }

// numbered inserts "-n" before the extension: photo.jpg becomes
// photo-2.jpg; a name with no extension gets the suffix at the end.
func numbered(name string, n int) string {
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	return fmt.Sprintf("%s-%d%s", stem, n, ext)
}

// incoming lists the claims in flight for a drop, in name order.
func (c *catchClaims) incoming(dropID string) []incomingOut {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]incomingOut, 0, len(c.byDrop[dropID]))
	for name, cl := range c.byDrop[dropID] {
		out = append(out, incomingOut{Name: name, Total: cl.Total, By: cl.By})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
