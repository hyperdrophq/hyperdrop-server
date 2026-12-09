package api

import (
	"container/list"
	"context"
	"net/http"
	"sort"
	"sync"
	"time"

	"hyperdrop/server/internal/auditlog"
)

// The cap on a visitor's reads (cappedVisit), in three tiers per rolling
// hour, counted to the minute:
//
//   - each address (an IPv6 address by its /64, addrKey) writes its first
//     auditVisitCap reads as entries;
//   - past them, the first read of each share by that address in the hour
//     is still written, up to auditVisitSharesCap more entries; a repeat of
//     a share it already wrote an entry for is counted against that share;
//   - each IPv6 /48 (netAddrKey) writes at most auditVisitNetCap entries
//     over all its addresses, whatever the tables above have forgotten; an
//     IPv4 address has no wider tier.
//
// A read none of them writes is counted, and the counts are written as
// visits-counted entries, one per address and one per /48 that holds any,
// at each summary pass (auditVisitSummaryEvery), when the address or /48
// leaves its table, before the log turns off and at the drain. An
// account's reads, a password typed right or wrong, an inbox upload and
// every entry that is not a read are written as they come. The tables are
// in memory only, so a restart starts every count at zero.
const (
	auditVisitCap = 600
	// auditVisitSharesCap is the most entries past auditVisitCap one
	// address writes in the hour, one per share it had not read.
	auditVisitSharesCap = 2_000
	// auditVisitNetCap is the most entries one IPv6 /48 writes in the
	// hour.
	auditVisitNetCap = 6_000
	// auditVisitCapWindow is the rolling span the caps count over, in
	// minutes.
	auditVisitCapWindow = 60
	// auditVisitCapAddresses is the most addresses the table holds; past
	// it the least recently seen is dropped, its count written, and it
	// starts again at zero (its /48 still counts it).
	auditVisitCapAddresses = 16_384
	// auditVisitCapNets is the most /48s the table holds, dropped the same
	// way.
	auditVisitCapNets = 4_096
	// auditVisitCapPairs is the most (address, share) pairs remembered as
	// written this hour. A pair with a count waiting for the summary is
	// never dropped; past the bound with every pair waiting, a read of a
	// new share is written, or past auditVisitSharesCap counted, without
	// being remembered.
	auditVisitCapPairs = 65_536
	// auditVisitNetShares is the most shares a /48's summary names; its
	// other reads are counted as unlisted.
	auditVisitNetShares = 20
	// auditVisitSummaryEvery is how often the summary pass writes the
	// counts.
	auditVisitSummaryEvery = time.Minute
)

// cappedActions are the reads the cap counts, in the order a pair's counts
// are kept.
var cappedActions = [...]string{
	auditlog.ActShareOpened, auditlog.ActFileViewed, auditlog.ActFileDownloaded,
	auditlog.ActZipDownloaded, auditlog.ActLiveRelayed,
}

// cappedVisit answers the index in cappedActions of action by who when it
// is a read the cap counts, a visitor's open of a share page, view,
// download, zip or Live Share relay, and -1 otherwise.
func cappedVisit(action string, who reader) int {
	if who.Kind != auditlog.KindVisitor {
		return -1
	}
	for i, a := range cappedActions {
		if a == action {
			return i
		}
	}
	return -1
}

// capVisit reports whether the visit r makes, action on v by who, writes
// its own entry: it does unless the cap counts it instead. A count the
// tables drop to make room is written here, before the visit's own entry.
func (h *handler) capVisit(r *http.Request, action string, v shareView, who reader, now time.Time) bool {
	act := cappedVisit(action, who)
	if act < 0 {
		return true
	}
	ip := clientIP(r)
	agent := r.Header.Get("X-HyperDrop-Client")
	if agent == "" {
		agent = r.UserAgent()
	}
	addr, net := addrKey(ip), netAddrKey(ip)
	if net == addr {
		net = ""
	}
	write, dropped := h.auditVisitCap.admit(addr, net, now, visitSeen{
		address: ip, agent: auditlog.CleanAgent(agent), via: who.Via, action: act,
		shareID: v.ID, shareName: v.Name,
	}, h.auditLog.On)
	for _, s := range dropped {
		h.appendAudit(h.visitSummaryEntry(s))
	}
	return write
}

// writeVisitSummaries writes every count and clears it: the summary pass.
func (h *handler) writeVisitSummaries() {
	for _, s := range h.auditVisitCap.take(h.auditLog.Now(), false) {
		h.appendAudit(h.visitSummaryEntry(s))
	}
}

// drainVisitCap writes every count still held; from then on, until the
// tables are cleared, a capped read writes its own entry, since no summary
// pass is left to count it. The drain and turning the log off both call it,
// so no read is counted after its last summary.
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
// one it names.
func (h *handler) visitSummaryEntry(s *visitSummary) auditlog.Entry {
	d := auditlog.VisitsCounted{
		Visits: s.visits, From: s.from, To: s.to, Address: s.key,
		Actions: map[string]int{}, Shares: s.shares, Unlisted: s.unlisted, UnlistedShares: s.unlistedShares,
	}
	for i, n := range s.actions {
		if n > 0 {
			d.Actions[cappedActions[i]] = n
		}
	}
	e := h.auditEntryBy(auditlog.KindVisitor, auditlog.ActVisitsCounted, auditWhat{Detail: d})
	e.Address, e.Agent = s.address, s.agent
	if !s.mixedVia {
		e.Via = s.via
	}
	if len(s.shares) == 1 && s.unlisted == 0 {
		for id := range s.shares {
			e.ShareID, e.ShareName = id, s.shareName
		}
	}
	return e
}

// visitSeen is what the cap keeps of one visit; action indexes
// cappedActions.
type visitSeen struct {
	address, agent, via, shareID, shareName string
	action                                  int
}

// visitSummary is the reads one address, or one /48, had counted since its
// last summary.
type visitSummary struct {
	key            string // addrKey of the address, or the /48
	address, agent string // the first counted visit's
	via            string
	mixedVia       bool
	visits         int
	from, to       time.Time
	actions        [len(cappedActions)]int
	shares         map[string]int // reads per share named
	shareName      string         // the first named share's name
	unlisted       int            // reads of shares not named
	unlistedShares int            // how many shares those were, as far as the pairs know
}

// add counts v, a read at now, in the totals.
func (s *visitSummary) add(v visitSeen, now time.Time) {
	if s.visits == 0 {
		s.address, s.agent, s.via, s.from = v.address, v.agent, v.via, now
	} else if v.via != s.via {
		s.mixedVia = true
	}
	s.visits++
	s.to = now
	s.actions[v.action]++
}

// name counts n reads of the share id, named name.
func (s *visitSummary) name(id, name string, n int) {
	if s.shares == nil {
		s.shares, s.shareName = map[string]int{}, name
	}
	s.shares[id] += n
}

// hourRing is how many entries were written in each minute of the last
// auditVisitCapWindow.
type hourRing struct {
	minute  int64                       // the newest minute it holds, in minutes since 1970
	buckets [auditVisitCapWindow]uint16 // by minute modulo auditVisitCapWindow
	sum     int
}

// advance moves r to minute, forgetting the minutes that leave the window.
// A minute at or before r's newest is counted in its newest.
func (r *hourRing) advance(minute int64) {
	if minute <= r.minute {
		return
	}
	if minute-r.minute >= auditVisitCapWindow {
		r.buckets, r.sum = [auditVisitCapWindow]uint16{}, 0
	} else {
		for m := r.minute + 1; m <= minute; m++ {
			i := m % auditVisitCapWindow
			r.sum -= int(r.buckets[i])
			r.buckets[i] = 0
		}
	}
	r.minute = minute
}

// add counts one entry in r's newest minute.
func (r *hourRing) add() {
	r.buckets[r.minute%auditVisitCapWindow]++
	r.sum++
}

// capAddress is one address's entries written this hour, first
// (auditVisitCap) and one per new share past them (auditVisitSharesCap),
// its counts since its last summary and the pairs holding its per-share
// counts.
type capAddress struct {
	key           string
	first, shares hourRing
	counted       *visitSummary // nil: nothing counted
	pending       []*capPair
}

// capNet is one /48's entries written this hour and its counts.
type capNet struct {
	key     string
	written hourRing
	counted *visitSummary
}

type pairKey struct{ addr, share string }

// capPair is a share one address read this hour: written (an entry named
// it) or unlisted (read past auditVisitSharesCap, never named), until the
// hour from its first read passes. pending counts its repeats by action
// since the last summary; a pair with any is off the idle list.
type capPair struct {
	key      pairKey
	name     string
	until    time.Time
	unlisted bool
	pending  [len(cappedActions)]uint32
	waiting  bool
	idle     *list.Element
}

// visitCap holds the cap's three tables: addresses, /48s and pairs, each
// bounded, least recently seen first. Its zero value is empty and ready.
type visitCap struct {
	mu      sync.Mutex
	addrs   map[string]*list.Element // of *capAddress
	order   list.List
	nets    map[string]*list.Element // of *capNet
	netList list.List
	pairs   map[pairKey]*capPair
	idle    list.List // of *capPair, the pairs with nothing pending, least recently read first
	drained bool
}

// admit reports whether a visit v from the address addr (and the /48 net,
// "" for none) at now writes its own entry, and counts it when it does
// not; dropped are the counts of an address or /48 dropped to make room,
// for the caller to write. It admits nothing, and counts nothing, unless on
// answers true, asked under the lock. After take with drain it admits every
// visit and counts none until clear.
func (c *visitCap) admit(addr, net string, now time.Time, v visitSeen, on func() bool) (write bool, dropped []*visitSummary) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !on() {
		return false, nil
	}
	if c.drained {
		return true, nil
	}
	minute := now.Unix() / 60
	a, s := c.address(addr, minute)
	if s != nil {
		dropped = append(dropped, s)
	}
	var n *capNet
	if net != "" {
		n, s = c.network(net, minute)
		if s != nil {
			dropped = append(dropped, s)
		}
		n.written.advance(minute)
	}
	a.first.advance(minute)
	a.shares.advance(minute)
	p := c.pairs[pairKey{addr, v.shareID}]
	if p != nil && !now.Before(p.until) {
		if !p.waiting {
			c.forget(p)
		}
		p = nil
	}

	firstTier := a.first.sum < auditVisitCap
	switch {
	case firstTier:
	case p != nil && !p.unlisted:
		c.summaryOf(a).add(v, now)
		c.wait(a, p)
		p.pending[v.action]++
		return false, dropped
	case p != nil:
		s := c.summaryOf(a)
		s.add(v, now)
		s.unlisted++
		return false, dropped
	case a.shares.sum >= auditVisitSharesCap:
		s := c.summaryOf(a)
		s.add(v, now)
		s.unlisted++
		if c.remember(addr, v, now, true) != nil {
			s.unlistedShares++
		}
		return false, dropped
	}
	if n != nil && n.written.sum >= auditVisitNetCap {
		if n.counted == nil {
			n.counted = &visitSummary{key: net}
		}
		s := n.counted
		s.add(v, now)
		if _, named := s.shares[v.shareID]; named || len(s.shares) < auditVisitNetShares {
			s.name(v.shareID, v.shareName, 1)
		} else {
			s.unlisted++
		}
		return false, dropped
	}
	if firstTier {
		a.first.add()
	} else {
		a.shares.add()
	}
	if n != nil {
		n.written.add()
	}
	if p := c.pairs[pairKey{addr, v.shareID}]; p != nil {
		p.unlisted, p.until = false, now.Add(auditVisitCapWindow*time.Minute)
	} else {
		c.remember(addr, v, now, false)
	}
	return true, dropped
}

// summaryOf is a's summary, made when it has none.
func (c *visitCap) summaryOf(a *capAddress) *visitSummary {
	if a.counted == nil {
		a.counted = &visitSummary{key: a.key}
	}
	return a.counted
}

// address is the address key at minute, made, and the least recently seen
// dropped to make room, when it is new; s is the dropped address's count.
func (c *visitCap) address(key string, minute int64) (a *capAddress, s *visitSummary) {
	if c.addrs == nil {
		c.addrs = map[string]*list.Element{}
	}
	if el, ok := c.addrs[key]; ok {
		c.order.MoveToBack(el)
		return el.Value.(*capAddress), nil
	}
	if len(c.addrs) >= auditVisitCapAddresses {
		front := c.order.Front()
		old := front.Value.(*capAddress)
		c.order.Remove(front)
		delete(c.addrs, old.key)
		s = c.settle(old)
	}
	a = &capAddress{key: key, first: hourRing{minute: minute}, shares: hourRing{minute: minute}}
	c.addrs[key] = c.order.PushBack(a)
	return a, s
}

// network is address's counterpart for a /48.
func (c *visitCap) network(key string, minute int64) (n *capNet, s *visitSummary) {
	if c.nets == nil {
		c.nets = map[string]*list.Element{}
	}
	if el, ok := c.nets[key]; ok {
		c.netList.MoveToBack(el)
		return el.Value.(*capNet), nil
	}
	if len(c.nets) >= auditVisitCapNets {
		front := c.netList.Front()
		old := front.Value.(*capNet)
		c.netList.Remove(front)
		delete(c.nets, old.key)
		s = old.counted
	}
	n = &capNet{key: key, written: hourRing{minute: minute}}
	c.nets[key] = c.netList.PushBack(n)
	return n, s
}

// remember records the pair of addr and v's share as written, or unlisted,
// for the hour from now, dropping the least recently read idle pair when
// the table is full; it answers nil when every pair is waiting for a
// summary.
func (c *visitCap) remember(addr string, v visitSeen, now time.Time, unlisted bool) *capPair {
	if c.pairs == nil {
		c.pairs = map[pairKey]*capPair{}
	}
	if len(c.pairs) >= auditVisitCapPairs {
		front := c.idle.Front()
		if front == nil {
			return nil
		}
		c.forget(front.Value.(*capPair))
	}
	p := &capPair{key: pairKey{addr, v.shareID}, name: v.shareName, until: now.Add(auditVisitCapWindow * time.Minute), unlisted: unlisted}
	p.idle = c.idle.PushBack(p)
	c.pairs[p.key] = p
	return p
}

// forget drops p, which has nothing pending.
func (c *visitCap) forget(p *capPair) {
	if p.idle != nil {
		c.idle.Remove(p.idle)
		p.idle = nil
	}
	delete(c.pairs, p.key)
}

// wait takes p off the idle list and onto a's pending ones.
func (c *visitCap) wait(a *capAddress, p *capPair) {
	if p.waiting {
		return
	}
	p.waiting = true
	if p.idle != nil {
		c.idle.Remove(p.idle)
		p.idle = nil
	}
	a.pending = append(a.pending, p)
}

// settle answers a's summary with its pairs' counts named in it, and
// clears both; the pairs go back on the idle list.
func (c *visitCap) settle(a *capAddress) *visitSummary {
	s := a.counted
	a.counted = nil
	for _, p := range a.pending {
		total := 0
		for i, k := range p.pending {
			total += int(k)
			p.pending[i] = 0
		}
		p.waiting = false
		if s != nil && total > 0 {
			s.name(p.key.share, p.name, total)
		}
		if c.pairs[p.key] == p {
			p.idle = c.idle.PushBack(p)
		}
	}
	a.pending = nil
	return s
}

// take answers every count held and clears them; an address or /48 with
// nothing written in its window at now, and a pair whose hour has passed,
// leaves its table. With drain, the
// tables are emptied and admit every visit until clear.
func (c *visitCap) take(now time.Time, drain bool) []*visitSummary {
	c.mu.Lock()
	defer c.mu.Unlock()
	minute := now.Unix() / 60
	var out []*visitSummary
	for el := c.order.Front(); el != nil; {
		next := el.Next()
		a := el.Value.(*capAddress)
		if s := c.settle(a); s != nil {
			out = append(out, s)
		}
		a.first.advance(minute)
		a.shares.advance(minute)
		if a.first.sum == 0 && a.shares.sum == 0 {
			c.order.Remove(el)
			delete(c.addrs, a.key)
		}
		el = next
	}
	for el := c.netList.Front(); el != nil; {
		next := el.Next()
		n := el.Value.(*capNet)
		if n.counted != nil {
			out = append(out, n.counted)
			n.counted = nil
		}
		n.written.advance(minute)
		if n.written.sum == 0 {
			c.netList.Remove(el)
			delete(c.nets, n.key)
		}
		el = next
	}
	for el := c.idle.Front(); el != nil; {
		next := el.Next()
		if p := el.Value.(*capPair); !now.Before(p.until) {
			c.forget(p)
		}
		el = next
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].from.Before(out[j].from) })
	if drain {
		c.drained = true
		c.reset()
	}
	return out
}

// clear forgets everything and admits by the caps again: the log has
// turned off.
func (c *visitCap) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drained = false
	c.reset()
}

func (c *visitCap) reset() {
	c.addrs, c.nets, c.pairs = nil, nil, nil
	c.order.Init()
	c.netList.Init()
	c.idle.Init()
}

// len is how many addresses the table holds.
func (c *visitCap) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.addrs)
}

// sizes is how many /48s and pairs the tables hold.
func (c *visitCap) sizes() (nets, pairs int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.nets), len(c.pairs)
}
