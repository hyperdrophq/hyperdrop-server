package api

import (
	"container/list"
	"context"
	"log"
	"net/http"
	"sort"
	"sync"
	"time"

	"hyperdrop/server/internal/auditlog"
)

// The cap on a visitor's reads (cappedVisit), per rolling hour counted to
// the minute, applied to two holders of each read: its address (an IPv6
// address by its /64, addrKey) and, for IPv6, its /48 (netAddrKey); an IPv4
// address has no wider holder. A holder writes its first reads as entries,
// auditVisitCap for an address and auditVisitNetCap for a /48 over all its
// addresses; past them, its first read of each share in the hour is still
// written, up to auditVisitSharesCap more entries, and a repeat of a share
// it already wrote an entry for is counted against that share. A read is
// written only when both its holders write it; the address decides first,
// and a read the address counts never reaches its /48.
//
// A read neither writes is counted, and the counts are written as
// visits-counted entries, one per address and one per /48 that holds any,
// at each summary pass (auditVisitSummaryEvery), when the address or /48
// leaves its table, before the log turns off and at the drain. An
// account's reads, a password typed right or wrong, an inbox upload and
// every entry that is not a read are written as they come. The tables are
// in memory only, so a restart starts every count at zero.
const (
	auditVisitCap = 600
	// auditVisitSharesCap is the most entries past its first ones a holder
	// writes in the hour, one per share it had not read.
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
	// auditVisitCapPairs is the most (holder, share) pairs remembered as
	// written this hour. A pair with a count waiting for the summary is
	// never dropped; past the bound with every pair waiting, a read of a
	// new share is written, or past auditVisitSharesCap counted, without
	// being remembered.
	auditVisitCapPairs = 65_536
	// auditVisitSummaryBatch and auditVisitSummaryBatchBytes bound the
	// summaries handed to the log between two of its writes: a quarter of
	// its access queue, so a pass over full tables never fills it.
	auditVisitSummaryBatch      = auditlog.AccessQueue / 4
	auditVisitSummaryBatchBytes = auditlog.AccessQueueBytes / 4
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

// auditVisitDrainLimit is how long the drain, and turning the log off, wait
// in all for the log to write the counts' batches: past it the rest are
// handed over without waiting, and what the access queue cannot hold is
// written as an audit-gap. A variable so a test can shorten it.
var auditVisitDrainLimit = 5 * time.Second

// writeVisitSummaries writes every count and clears it, waiting for each
// batch however long the log takes.
func (h *handler) writeVisitSummaries() {
	h.appendSummaries(context.Background(), h.auditVisitCap.take(h.auditLog.Now(), false), time.Time{})
}

// summaryPass is one summary pass of the loop: writeVisitSummaries, which
// stops waiting when ctx ends (the drain has begun) and hands the rest over
// at once.
func (h *handler) summaryPass(ctx context.Context) {
	h.appendSummaries(ctx, h.auditVisitCap.take(h.auditLog.Now(), false), time.Time{})
}

// appendSummaries hands the log the entries of list in batches of at most
// auditVisitSummaryBatch entries and auditVisitSummaryBatchBytes, waiting
// for the log to write each batch before the next, so the summaries never
// fill its access queue whatever the tables held. Once ctx ends or deadline
// (zero: none) passes it waits no more and hands the rest over at once, as
// any entry is handed: one the queue cannot hold is counted in the next
// audit-gap.
func (h *handler) appendSummaries(ctx context.Context, list []*visitSummary, deadline time.Time) {
	n, bytes, wait := 0, 0, true
	for _, s := range list {
		e := h.visitSummaryEntry(s)
		cost := auditlog.EntryCost(&e)
		if n > 0 && (n >= auditVisitSummaryBatch || bytes+cost > auditVisitSummaryBatchBytes) {
			if wait && !h.flushWithin(ctx, deadline) {
				wait = false
				log.Printf("audit log: the counts of visits past the cap were handed over without waiting for the file")
			}
			n, bytes = 0, 0
		}
		h.appendAudit(e)
		n, bytes = n+1, bytes+cost
	}
}

// flushWithin waits for the log to write what it holds, and reports
// whether it did before ctx ended or deadline (zero: none) passed. A write
// still running then goes on alone.
func (h *handler) flushWithin(ctx context.Context, deadline time.Time) bool {
	done := make(chan struct{})
	go func() {
		h.auditLog.FlushNow()
		close(done)
	}()
	var limit <-chan time.Time
	if !deadline.IsZero() {
		t := time.NewTimer(time.Until(deadline))
		defer t.Stop()
		limit = t.C
	}
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	case <-limit:
		return false
	}
}

// drainVisitCap writes every count still held, waiting at most
// auditVisitDrainLimit for the log; from then on, until the tables are
// cleared, a capped read writes its own entry, since no summary pass is
// left to count it. The drain and turning the log off both call it, so no
// read is counted after its last summary.
func (h *handler) drainVisitCap() {
	h.appendSummaries(context.Background(), h.auditVisitCap.take(h.auditLog.Now(), true), time.Now().Add(auditVisitDrainLimit))
}

// startVisitSummaries runs the summary pass every auditVisitSummaryEvery
// until stopVisitSummaries.
func (h *handler) startVisitSummaries() {
	h.visitSummaries.start(auditVisitSummaryEvery, auditVisitSummaryEvery, h.summaryPass)
}

// stopVisitSummaries ends the summary pass; a pass in flight stops waiting
// on the log at once and hands its counts over.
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

// visitSummary is the reads one holder had counted since its last summary.
type visitSummary struct {
	key            string // the holder: addrKey of the address, or the /48
	address, agent string // the first counted visit's
	via            string
	mixedVia       bool
	visits         int
	from, to       time.Time
	actions        [len(cappedActions)]int
	shares         map[string]int // reads per share named
	shareName      string         // the first counted visit's share's name
	unlisted       int            // reads of shares not named
	unlistedShares int            // how many shares those were, as far as the pairs know
}

// add counts v, a read at now, in the totals.
func (s *visitSummary) add(v visitSeen, now time.Time) {
	if s.visits == 0 {
		s.address, s.agent, s.via, s.from, s.shareName = v.address, v.agent, v.via, now, v.shareName
	} else if v.via != s.via {
		s.mixedVia = true
	}
	s.visits++
	s.to = now
	s.actions[v.action]++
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

// capHolder is one address's or one /48's entries written this hour,
// first (its first ones) and one per new share past them
// (auditVisitSharesCap), its counts since its last summary and the pairs
// holding its per-share counts.
type capHolder struct {
	key           string
	first, shares hourRing
	counted       *visitSummary // nil: nothing counted
	pending       []*capPair
}

// summary is h's summary, made when it has none.
func (h *capHolder) summary() *visitSummary {
	if h.counted == nil {
		h.counted = &visitSummary{key: h.key}
	}
	return h.counted
}

// holderTable is the addresses or the /48s, at most max of them, least
// recently seen first.
type holderTable struct {
	max   int
	byKey map[string]*list.Element // of *capHolder
	order list.List
}

type pairKey struct{ holder, share string }

// capPair is a share one holder read this hour: written (an entry named
// it) or unlisted (read past auditVisitSharesCap, never named), until the
// hour from its last entry passes. pending counts its repeats since the
// last summary; a pair with any is off the idle list.
type capPair struct {
	key      pairKey
	until    time.Time
	unlisted bool
	pending  uint32
	waiting  bool
	idle     *list.Element
}

// visitCap holds the cap's tables: addresses, /48s and pairs, each bounded.
// Its zero value is empty and ready.
type visitCap struct {
	mu      sync.Mutex
	addrs   holderTable
	nets    holderTable
	pairs   map[pairKey]*capPair
	idle    list.List // of *capPair, the pairs with nothing pending, least recently settled first
	drained bool
}

// tier is where a holder puts a read: written as one of its first, written
// as a new share past them, or counted.
type tier int

const (
	tierFirst tier = iota
	tierShare
	tierCounted
)

// admit reports whether a visit v from the address addr (and the /48 net,
// "" for none) at now writes its own entry, and counts it when it does
// not; dropped are the counts of a holder dropped to make room, for the
// caller to write. It admits nothing, and counts nothing, unless on answers
// true, asked under the lock. After take with drain it admits every visit
// and counts none until clear.
func (c *visitCap) admit(addr, net string, now time.Time, v visitSeen, on func() bool) (write bool, dropped []*visitSummary) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !on() {
		return false, nil
	}
	if c.drained {
		return true, nil
	}
	c.addrs.max, c.nets.max = auditVisitCapAddresses, auditVisitCapNets
	minute := now.Unix() / 60
	a, s := c.holder(&c.addrs, addr, minute)
	if s != nil {
		dropped = append(dropped, s)
	}
	at := c.place(a, auditVisitCap, v, now)
	if at == tierCounted {
		return false, dropped
	}
	var n *capHolder
	nt := tierFirst
	if net != "" {
		n, s = c.holder(&c.nets, net, minute)
		if s != nil {
			dropped = append(dropped, s)
		}
		if nt = c.place(n, auditVisitNetCap, v, now); nt == tierCounted {
			return false, dropped
		}
	}
	c.wrote(a, at, v.shareID, now)
	if n != nil {
		c.wrote(n, nt, v.shareID, now)
	}
	return true, dropped
}

// place is the tier h, whose first ones are first, puts v in at now; a
// read it counts is counted here.
func (c *visitCap) place(h *capHolder, first int, v visitSeen, now time.Time) tier {
	minute := now.Unix() / 60
	h.first.advance(minute)
	h.shares.advance(minute)
	if h.first.sum < first {
		return tierFirst
	}
	p := c.pair(h.key, v.shareID, now)
	switch {
	case p != nil && !p.unlisted:
		h.summary().add(v, now)
		c.wait(h, p)
		p.pending++
		return tierCounted
	case p != nil:
		s := h.summary()
		s.add(v, now)
		s.unlisted++
		return tierCounted
	case h.shares.sum >= auditVisitSharesCap:
		s := h.summary()
		s.add(v, now)
		s.unlisted++
		if c.remember(h.key, v.shareID, now, true) != nil {
			s.unlistedShares++
		}
		return tierCounted
	}
	return tierShare
}

// wrote counts an entry h wrote in tier t, naming share, and remembers the
// pair for the hour from now.
func (c *visitCap) wrote(h *capHolder, t tier, share string, now time.Time) {
	if t == tierFirst {
		h.first.add()
	} else {
		h.shares.add()
	}
	if p := c.pairs[pairKey{h.key, share}]; p != nil {
		p.unlisted, p.until = false, now.Add(auditVisitCapWindow*time.Minute)
		return
	}
	c.remember(h.key, share, now, false)
}

// pair is the live pair of holder and share at now, or nil; a pair whose
// hour has passed is forgotten unless a count waits on it.
func (c *visitCap) pair(holder, share string, now time.Time) *capPair {
	p := c.pairs[pairKey{holder, share}]
	if p == nil || now.Before(p.until) {
		return p
	}
	if !p.waiting {
		c.forget(p)
	}
	return nil
}

// holder is the holder key of t at minute, made, and the least recently
// seen dropped to make room, when it is new; s is the dropped one's count.
func (c *visitCap) holder(t *holderTable, key string, minute int64) (h *capHolder, s *visitSummary) {
	if t.byKey == nil {
		t.byKey = map[string]*list.Element{}
	}
	if el, ok := t.byKey[key]; ok {
		t.order.MoveToBack(el)
		return el.Value.(*capHolder), nil
	}
	if len(t.byKey) >= t.max {
		front := t.order.Front()
		old := front.Value.(*capHolder)
		t.order.Remove(front)
		delete(t.byKey, old.key)
		s = c.settle(old)
	}
	h = &capHolder{key: key, first: hourRing{minute: minute}, shares: hourRing{minute: minute}}
	t.byKey[key] = t.order.PushBack(h)
	return h, s
}

// remember records the pair of holder and share as written, or unlisted,
// for the hour from now, dropping the least recently settled idle pair
// when the table is full; it answers nil when every pair is waiting for a
// summary.
func (c *visitCap) remember(holder, share string, now time.Time, unlisted bool) *capPair {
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
	p := &capPair{key: pairKey{holder, share}, until: now.Add(auditVisitCapWindow * time.Minute), unlisted: unlisted}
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

// wait takes p off the idle list and onto h's pending ones.
func (c *visitCap) wait(h *capHolder, p *capPair) {
	if p.waiting {
		return
	}
	p.waiting = true
	if p.idle != nil {
		c.idle.Remove(p.idle)
		p.idle = nil
	}
	h.pending = append(h.pending, p)
}

// settle answers h's summary with its pairs' counts named in it, and
// clears both; the pairs go back on the idle list.
func (c *visitCap) settle(h *capHolder) *visitSummary {
	s := h.counted
	h.counted = nil
	for _, p := range h.pending {
		if s != nil && p.pending > 0 {
			if s.shares == nil {
				s.shares = map[string]int{}
			}
			s.shares[p.key.share] += int(p.pending)
		}
		p.pending, p.waiting = 0, false
		if c.pairs[p.key] == p {
			p.idle = c.idle.PushBack(p)
		}
	}
	h.pending = nil
	return s
}

// takeFrom settles every holder of t into out, and drops one with nothing
// written in its window at minute.
func (c *visitCap) takeFrom(t *holderTable, minute int64, out []*visitSummary) []*visitSummary {
	for el := t.order.Front(); el != nil; {
		next := el.Next()
		h := el.Value.(*capHolder)
		if s := c.settle(h); s != nil {
			out = append(out, s)
		}
		h.first.advance(minute)
		h.shares.advance(minute)
		if h.first.sum == 0 && h.shares.sum == 0 {
			t.order.Remove(el)
			delete(t.byKey, h.key)
		}
		el = next
	}
	return out
}

// take answers every count held and clears them; a holder with nothing
// written in its window at now, and a pair whose hour has passed, leaves
// its table. With drain, the tables are emptied and admit every visit
// until clear.
func (c *visitCap) take(now time.Time, drain bool) []*visitSummary {
	c.mu.Lock()
	defer c.mu.Unlock()
	minute := now.Unix() / 60
	out := c.takeFrom(&c.addrs, minute, nil)
	out = c.takeFrom(&c.nets, minute, out)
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
	c.addrs.byKey, c.nets.byKey, c.pairs = nil, nil, nil
	c.addrs.order.Init()
	c.nets.order.Init()
	c.idle.Init()
}

// len is how many addresses the table holds.
func (c *visitCap) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.addrs.byKey)
}

// sizes is how many /48s and pairs the tables hold.
func (c *visitCap) sizes() (nets, pairs int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.nets.byKey), len(c.pairs)
}
