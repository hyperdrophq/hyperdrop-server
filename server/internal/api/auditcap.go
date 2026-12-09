package api

import (
	"container/list"
	"context"
	"net/http"
	"sync"
	"time"

	"hyperdrop/server/internal/auditlog"
)

// The cap on a visitor's reads: each address (an IPv6 address by its /64,
// addrKey) writes at most auditVisitCap of them in a rolling hour; its
// further reads are counted, and the count is written as one visits-counted
// entry per address at each summary pass (auditVisitSummaryEvery), when the
// address leaves the table, before the log turns off and at the drain. Only
// a visitor's read of a share (cappedVisit) is capped: an account's reads,
// a password typed right or wrong, an inbox upload and every entry that is
// not a read are written as they come. The table is in memory only, so a
// restart starts every address at zero.
const (
	auditVisitCap = 600
	// auditVisitCapWindow is the rolling span auditVisitCap counts over,
	// to the minute.
	auditVisitCapWindow = 60 // minutes
	// auditVisitCapAddresses is the most addresses the table holds; past
	// it the least recently seen is dropped, its count written, and it
	// starts again at zero.
	auditVisitCapAddresses = 16_384
	// auditVisitSummaryEvery is how often the summary pass writes the
	// counts.
	auditVisitSummaryEvery = time.Minute
)

// cappedVisit reports whether action by who is a read the cap counts: a
// visitor's open of a share page, view, download, zip or Live Share relay.
func cappedVisit(action string, who reader) bool {
	if who.Kind != auditlog.KindVisitor {
		return false
	}
	switch action {
	case auditlog.ActShareOpened, auditlog.ActFileViewed, auditlog.ActFileDownloaded,
		auditlog.ActZipDownloaded, auditlog.ActLiveRelayed:
		return true
	}
	return false
}

// capVisit reports whether the visit r makes, action on v by who, writes
// its own entry: it does unless it is a capped read past its address's cap,
// which is counted instead. An address the table drops to make room has its
// count written here, before the visit's own entry.
func (h *handler) capVisit(r *http.Request, action string, v shareView, who reader, now time.Time) bool {
	if !cappedVisit(action, who) {
		return true
	}
	ip := clientIP(r)
	agent := r.Header.Get("X-HyperDrop-Client")
	if agent == "" {
		agent = r.UserAgent()
	}
	write, dropped := h.auditVisitCap.admit(addrKey(ip), now, visitSeen{
		address: ip, agent: auditlog.CleanAgent(agent), via: who.Via, action: action,
		shareID: v.ID, shareName: v.Name,
	}, h.auditLog.On)
	if dropped != nil {
		h.appendAudit(h.visitSummaryEntry(dropped))
	}
	return write
}

// writeVisitSummaries writes every address's count and clears it: the
// summary pass.
func (h *handler) writeVisitSummaries() {
	for _, s := range h.auditVisitCap.take(h.auditLog.Now(), false) {
		h.appendAudit(h.visitSummaryEntry(s))
	}
}

// drainVisitCap writes every count still held; from then on a capped read
// writes its own entry, since no summary pass is left to count it.
func (h *handler) drainVisitCap() {
	for _, s := range h.auditVisitCap.take(h.auditLog.Now(), true) {
		h.appendAudit(h.visitSummaryEntry(s))
	}
}

// startVisitSummaries runs the summary pass every auditVisitSummaryEvery
// until stopVisitSummaries.
func (h *handler) startVisitSummaries() {
	h.visitSummaries.start(auditVisitSummaryEvery, auditVisitSummaryEvery, func(context.Context) {
		h.writeVisitSummaries()
	})
}

// stopVisitSummaries ends the summary pass, after one in flight.
func (h *handler) stopVisitSummaries() { h.visitSummaries.stop() }

// visitSummaryEntry is the visits-counted entry of s: a visitor's, from the
// address of the first visit counted, with its browser string, the via the
// visits shared (none when they differ) and the share when they all read
// one.
func (h *handler) visitSummaryEntry(s *visitSummary) auditlog.Entry {
	w := auditWhat{Detail: auditlog.VisitsCounted{
		Visits: s.visits, From: s.from, To: s.to, Address: s.key,
		Actions: s.actions, Shares: s.shares, Unlisted: s.unlisted,
	}}
	e := h.auditEntryBy(auditlog.KindVisitor, auditlog.ActVisitsCounted, w)
	e.Address, e.Agent = s.address, s.agent
	if !s.mixedVia {
		e.Via = s.via
	}
	if len(s.shares) == 1 && s.unlisted == 0 {
		e.ShareID, e.ShareName = s.shares[0], s.shareName
	}
	return e
}

// visitSeen is what the cap keeps of one visit.
type visitSeen struct {
	address, agent, via, action, shareID, shareName string
}

// visitSummary is one address's reads counted since its last summary.
type visitSummary struct {
	key            string // addrKey of the address
	address, agent string // the first counted visit's
	via            string
	mixedVia       bool
	visits         int
	from, to       time.Time
	actions        map[string]int
	shares         []string // at most auditlog.VisitsCountedSharesMax, first read first
	shareName      string   // the first share's name
	unlisted       int
}

// add counts v, a read at now.
func (s *visitSummary) add(v visitSeen, now time.Time) {
	if s.visits == 0 {
		s.address, s.agent, s.via, s.from = v.address, v.agent, v.via, now
		s.actions = map[string]int{}
	} else if v.via != s.via {
		s.mixedVia = true
	}
	s.visits++
	s.to = now
	s.actions[v.action]++
	if v.shareID == "" {
		return
	}
	for _, id := range s.shares {
		if id == v.shareID {
			return
		}
	}
	if len(s.shares) < auditlog.VisitsCountedSharesMax {
		if len(s.shares) == 0 {
			s.shareName = v.shareName
		}
		s.shares = append(s.shares, v.shareID)
		return
	}
	s.unlisted++
}

// capAddress is one address's entries written in each minute of the last
// auditVisitCapWindow, and its reads counted since its last summary.
type capAddress struct {
	key     string
	minute  int64                       // the newest minute buckets holds, in minutes since 1970
	buckets [auditVisitCapWindow]uint16 // by minute modulo auditVisitCapWindow
	written int                         // the sum of buckets
	counted *visitSummary               // nil: nothing counted
}

// advance moves a to minute, forgetting the minutes that leave the window.
// A minute at or before a's newest is counted in its newest.
func (a *capAddress) advance(minute int64) {
	if minute <= a.minute {
		return
	}
	if minute-a.minute >= auditVisitCapWindow {
		a.buckets, a.written = [auditVisitCapWindow]uint16{}, 0
	} else {
		for m := a.minute + 1; m <= minute; m++ {
			i := m % auditVisitCapWindow
			a.written -= int(a.buckets[i])
			a.buckets[i] = 0
		}
	}
	a.minute = minute
}

// visitCap is the table of addresses the cap counts, at most
// auditVisitCapAddresses of them, least recently seen first. Its zero value
// is empty and ready.
type visitCap struct {
	mu      sync.Mutex
	addrs   map[string]*list.Element // of *capAddress
	order   list.List                // least recently seen first
	drained bool
}

// admit reports whether a visit from the address key at now writes its own
// entry, and counts it when it does not; dropped is the count of an address
// dropped to make room, for the caller to write. It admits nothing, and
// counts nothing, unless on answers true, asked under the lock. After
// take(true) it admits every visit and counts none.
func (c *visitCap) admit(key string, now time.Time, v visitSeen, on func() bool) (write bool, dropped *visitSummary) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !on() {
		return false, nil
	}
	if c.drained {
		return true, nil
	}
	if c.addrs == nil {
		c.addrs = map[string]*list.Element{}
	}
	minute := now.Unix() / 60
	el, ok := c.addrs[key]
	if ok {
		c.order.MoveToBack(el)
	} else {
		if len(c.addrs) >= auditVisitCapAddresses {
			front := c.order.Front()
			old := front.Value.(*capAddress)
			c.order.Remove(front)
			delete(c.addrs, old.key)
			dropped = old.counted
		}
		el = c.order.PushBack(&capAddress{key: key, minute: minute})
		c.addrs[key] = el
	}
	a := el.Value.(*capAddress)
	a.advance(minute)
	if a.written < auditVisitCap {
		a.buckets[a.minute%auditVisitCapWindow]++
		a.written++
		return true, dropped
	}
	if a.counted == nil {
		a.counted = &visitSummary{key: key}
	}
	a.counted.add(v, now)
	return false, dropped
}

// take answers every count held and clears them; an address with nothing
// written in its window at now leaves the table. With drain, the table is
// emptied and admits every visit from then on.
func (c *visitCap) take(now time.Time, drain bool) []*visitSummary {
	c.mu.Lock()
	defer c.mu.Unlock()
	minute := now.Unix() / 60
	var out []*visitSummary
	for el := c.order.Front(); el != nil; {
		next := el.Next()
		a := el.Value.(*capAddress)
		if a.counted != nil {
			out = append(out, a.counted)
			a.counted = nil
		}
		if minute-a.minute >= auditVisitCapWindow {
			c.order.Remove(el)
			delete(c.addrs, a.key)
		}
		el = next
	}
	if drain {
		c.drained = true
		c.addrs = nil
		c.order.Init()
	}
	return out
}

// clear forgets every address: the log has turned off.
func (c *visitCap) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.addrs = nil
	c.order.Init()
}

// len is how many addresses the table holds.
func (c *visitCap) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.addrs)
}
