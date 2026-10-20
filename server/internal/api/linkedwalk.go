package api

import (
	"maps"
	"strconv"
	"strings"
	"sync"
	"time"

	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
)

// A public read of a linked share composes it: a walk of up to
// linked.MaxWalk files under its sources, the filter read, and the share's
// slug map. Every /view, /download, /site and /zip request and every tick of
// the status poll asks for it, so a visitor paging through a linked gallery,
// a video seeking by Range, or anyone looping on the status route would
// otherwise pay a whole walk per request. linkedWalks keeps each share's
// composed walk for linkedWalkTTL and lets concurrent readers of one share
// share one walk in flight.
//
// The cache never serves an edit late. Its key is the share row's
// modifiedAt, which every write to the share's sources, filters and revoke
// state moves in the same transaction (finishShareWrite, UpdateUserAccess),
// plus each source's path, fixed flag, hidden count and revoke time, all
// read from the row the request itself just read, plus whether each source
// opens right now (sourcesOpen, one open per source rather than a walk), so
// a folder unmounted or brought back answers on the next read. What it may
// serve late is the folder's CONTENT: a file added on disk shows up within
// the TTL, and a file removed from disk answers 404 when its bytes are
// opened, since every open goes through linked.OpenEntry and never through
// the cache.
//
// Owner reads (the share view, an edit's answer) compose fresh, so the owner
// always sees the folder as it is.
const (
	linkedWalkTTL = 2 * time.Second
	// linkedWalkMax bounds the shares cached at once; a full cache drops its
	// expired entries, then an arbitrary one.
	linkedWalkMax = 256
)

type linkedWalks struct {
	mu      sync.Mutex
	byShare map[string]*linkedWalk
	// ttl overrides linkedWalkTTL in tests; 0 keeps it.
	ttl time.Duration
}

// linkedWalk is one share's composed walk. done closes once listing and
// readable are set; neither changes after. known is the slug map the walk's
// readers have filled so far, replaced whole on every addition and never
// written in place, so a reader may keep the map it was handed.
type linkedWalk struct {
	key      string
	at       time.Time
	done     chan struct{}
	listing  linked.Listing
	readable bool

	mu    sync.Mutex
	known map[string]string
}

// walkKey is the identity of a share's linked composition as one row read
// states it.
func walkKey(d metadb.Share) string {
	var b strings.Builder
	if d.ModifiedAt != nil {
		b.WriteString(strconv.FormatInt(d.ModifiedAt.UnixNano(), 10))
	}
	for _, s := range d.Sources {
		b.WriteString("\x00")
		b.WriteString(s.Path)
		b.WriteString("\x00")
		b.WriteString(strconv.FormatBool(s.Fixed))
		b.WriteString(strconv.Itoa(s.Hidden))
		if s.RevokedAt != nil {
			b.WriteString("r" + strconv.FormatInt(s.RevokedAt.UnixNano(), 10))
		}
	}
	return b.String()
}

// sourcesOpen answers, one byte per source, whether it is revoked ("r"),
// opens ("1") or does not ("0") right now: the part of a linked share's
// state a walk would learn first and a cache must not hold past a change.
func (h *handler) sourcesOpen(d metadb.Share) string {
	b := make([]byte, 0, len(d.Sources)+1)
	b = append(b, 0)
	for _, s := range d.Sources {
		switch {
		case s.Revoked():
			b = append(b, 'r')
		default:
			root, _, err := h.roots.Open(s.Path)
			if err != nil {
				b = append(b, '0')
				continue
			}
			root.Close()
			b = append(b, '1')
		}
	}
	return string(b)
}

// get answers the share's composed walk for key, composing it with compose
// when no live entry holds that key. A reader that arrives while another
// composes the same key waits for that walk rather than starting its own.
func (c *linkedWalks) get(id, key string, compose func() (linked.Listing, bool)) *linkedWalk {
	ttl := c.ttl
	if ttl <= 0 {
		ttl = linkedWalkTTL
	}
	now := time.Now()
	c.mu.Lock()
	if w, ok := c.byShare[id]; ok && w.key == key && now.Sub(w.at) < ttl {
		c.mu.Unlock()
		<-w.done
		return w
	}
	if c.byShare == nil {
		c.byShare = map[string]*linkedWalk{}
	}
	if len(c.byShare) >= linkedWalkMax {
		for k, w := range c.byShare {
			if now.Sub(w.at) >= ttl {
				delete(c.byShare, k)
			}
		}
		for k := range c.byShare {
			if len(c.byShare) < linkedWalkMax {
				break
			}
			delete(c.byShare, k)
		}
	}
	w := &linkedWalk{key: key, at: now, done: make(chan struct{})}
	c.byShare[id] = w
	c.mu.Unlock()
	w.listing, w.readable = compose()
	close(w.done)
	return w
}

// slugs answers a slug for every rel, asking fill only for the rels this
// walk has not yet been handed one for. keep says fill's answers are lasting
// (stored in linked_slugs) and may be kept for the next reader; a read-only
// server's fill mints slugs good for one response, which are never kept.
func (w *linkedWalk) slugs(rels []string, keep bool, fill func([]string) (map[string]string, error)) (map[string]string, error) {
	w.mu.Lock()
	known := w.known
	w.mu.Unlock()
	var missing []string
	for _, rel := range rels {
		if _, ok := known[rel]; !ok {
			missing = append(missing, rel)
		}
	}
	if len(missing) == 0 {
		return known, nil
	}
	got, err := fill(missing)
	if err != nil {
		return nil, err
	}
	merged := maps.Clone(known)
	if merged == nil {
		merged = make(map[string]string, len(got))
	}
	maps.Copy(merged, got)
	if keep {
		w.mu.Lock()
		if len(w.known) > len(known) {
			// Another reader kept slugs meanwhile: keep theirs too.
			maps.Copy(merged, w.known)
		}
		w.known = merged
		w.mu.Unlock()
	}
	return merged, nil
}
