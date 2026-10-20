package api

import (
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"hyperdrop/core/uniquename"
	"hyperdrop/server/internal/shareid"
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
// collision scheme every client numbers with too, its stem shortened where
// the number would push a name past shareid.MaxNameBytes), against the
// claims in flight and held, which answers which of the candidates the
// share holds a row at. held is asked under the claims' lock, so the
// decision cannot cross an upload committing that name: a claim is taken
// before its upload declares a row and released only after the row is
// committed or withdrawn, so a name is always visible as a claim, a row, or
// neither because it is free. held is asked twice at most, for name alone
// and then for every numbered candidate at once, so a name sent a thousand
// times costs one read rather than a thousand under the lock. It answers
// false when the first inboxNameWalk candidates are all taken. The release
// removes the claim.
func (c *inboxClaims) claim(shareID, name string, held func(candidates []string) map[string]bool, total int64, by string) (chosen string, release func(), ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	live := c.byShare[shareID]
	free := func(candidate string) bool {
		_, claimed := live[candidate]
		return !claimed
	}
	if free(name) && !held([]string{name})[name] {
		chosen = name
	} else {
		var candidates []string
		for n := 2; n <= inboxNameWalk; n++ {
			if candidate := numberedName(name, n); candidate != "" && free(candidate) {
				candidates = append(candidates, candidate)
			}
		}
		if len(candidates) > 0 {
			taken := held(candidates)
			for _, candidate := range candidates {
				if !taken[candidate] {
					chosen = candidate
					break
				}
			}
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

// numberedName is uniquename.Numbered(name, n) for one path segment, its stem
// cut back on a character boundary when the number would push the name past
// shareid.MaxNameBytes, the extension kept. It answers "" when no stem fits
// beside the number and the extension.
func numberedName(name string, n int) string {
	c := uniquename.Numbered(name, n)
	if shareid.ValidRelPath(c) {
		return c
	}
	if len(c) <= shareid.MaxNameBytes {
		return ""
	}
	stem, ext := name, ""
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		stem, ext = name[:i], name[i:]
	}
	keep := len(stem) - (len(c) - shareid.MaxNameBytes)
	for keep > 0 && !utf8.RuneStart(stem[keep]) {
		keep--
	}
	if keep <= 0 {
		return ""
	}
	c = uniquename.Numbered(stem[:keep]+ext, n)
	if !shareid.ValidRelPath(c) {
		return ""
	}
	return c
}

// commonPrefix is the longest prefix every one of names begins with, cut
// back to a character boundary.
func commonPrefix(names []string) string {
	if len(names) == 0 {
		return ""
	}
	p := names[0]
	for _, n := range names[1:] {
		i := 0
		for i < len(p) && i < len(n) && p[i] == n[i] {
			i++
		}
		p = p[:i]
	}
	for len(p) > 0 && !utf8.ValidString(p) {
		p = p[:len(p)-1]
	}
	return p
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
