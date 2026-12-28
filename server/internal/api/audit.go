package api

import (
	"cmp"
	"container/list"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/http"
	"sync"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// auditVisitorLen is how much of a public request's visitor token an entry
// keeps: the first 16 hex characters, enough to tell one visitor's requests
// from another's within the log and nothing a cookie or a hash could be
// recovered from.
const auditVisitorLen = 16

// auditWhat is what an entry is about, beyond who made the request: Actor
// names the account when it is not the request's signed-in one ("" for the
// request's, if any), and Via how that account was known ("" for how the
// request's came); Share and File are copied by name, Target is the other
// account, group, device or login, and Result is "" for ok or a refusal's
// code.
type auditWhat struct {
	Actor  string
	Via    string
	Share  *shareView
	File   *fileView
	Target string
	Result string
	Detail auditlog.Detail
}

// audit records action, made by the request r, in the audit log. With the log
// off it returns at once, before it reads anything from the request, and
// builds no entry. It never waits on the file.
func (h *handler) audit(r *http.Request, action string, w auditWhat) {
	if !h.auditLog.On() {
		return
	}
	h.appendAudit(h.auditEntry(r, action, w))
}

// appendAudit hands e to the log.
func (h *handler) appendAudit(e auditlog.Entry) {
	if h.auditAppended != nil {
		h.auditAppended(e)
	}
	h.auditLog.Append(e)
}

// auditBy records action made by no request: the server itself
// (auditlog.KindSystem), the company login's directory (KindDirectory) or a
// command on the box (KindOperator). With the log off it returns at once.
func (h *handler) auditBy(kind, action string, w auditWhat) {
	if !h.auditLog.On() {
		return
	}
	h.appendAudit(h.auditEntryBy(kind, action, w))
}

// auditAgent is the agent an entry records for r: an app's
// X-HyperDrop-Client, or the User-Agent, cleaned and cut.
func auditAgent(r *http.Request) string {
	return auditlog.CleanAgent(cmp.Or(r.Header.Get("X-HyperDrop-Client"), r.UserAgent()))
}

// auditEntry is the entry r's action makes: the actor (w.Actor, or the
// request's signed-in account, or a visitor when there is neither), the
// address as clientIP reads it, the agent (an app's X-HyperDrop-Client, or
// the User-Agent) cleaned and cut, how the actor came (w.Via, or for the
// signed-in caller its device token or the web session), and for a public
// request the visitor's token cut to auditVisitorLen hex characters. It
// copies nothing else from the request: no header but those two, no cookie,
// no query and no body.
func (h *handler) auditEntry(r *http.Request, action string, w auditWhat) auditlog.Entry {
	e := h.auditEntryBy(auditlog.KindUser, action, w)
	e.Via = ""
	e.Address = clientIP(r)
	e.Agent = auditAgent(r)
	account := reqUser(r).Username
	if account != "" {
		e.Via = h.signedInVia(r)
	}
	if w.Via != "" {
		e.Via = w.Via
	}
	if e.Actor == "" {
		e.Actor = account
	}
	if e.Actor == "" {
		e.ActorKind = auditlog.KindVisitor
		tok := h.visitorToken(r)
		e.Visitor = hex.EncodeToString(tok[:])[:auditVisitorLen]
	}
	return e
}

// signedInVia is how the request's signed-in account came: its web session,
// an AI app's connection (a tool of the MCP endpoint calling the route in
// process) or a device token.
func (h *handler) signedInVia(r *http.Request) string {
	switch h.callerToken(r).Kind {
	case metadb.TokenKindWeb:
		return auditlog.ViaWebSession
	case metadb.TokenKindAgent:
		return auditlog.ViaAIApp
	}
	return auditlog.ViaToken
}

// auditEntryBy is the entry an action made by kind, with no request, makes.
// A command on the box comes by the command line.
func (h *handler) auditEntryBy(kind, action string, w auditWhat) auditlog.Entry {
	if h.auditBuilt != nil {
		h.auditBuilt()
	}
	e := auditlog.Entry{ActorKind: kind, Actor: w.Actor, Action: action, Result: w.Result, Target: w.Target, Detail: w.Detail}
	if e.Result == "" {
		e.Result = "ok"
	}
	if kind == auditlog.KindOperator {
		e.Via = auditlog.ViaCLI
	}
	if w.Share != nil {
		e.ShareID, e.ShareName = w.Share.ID, w.Share.Name
	}
	if w.File != nil {
		e.FilePath, e.FileSlug = w.File.Path, w.File.Slug
	}
	return e
}

// auditTransferWindow is how long one reader's transfer of one file (or one
// share page, or one zip) by one action stands for every later one: a
// repeat within it writes no entry.
const auditTransferWindow = 60 * time.Second

// auditTransferKeys is the most transfers auditTransfers remembers; past it
// the oldest is forgotten, and its next transfer writes again.
const auditTransferKeys = 65_536

// reader is who reads a share, for its access entries: an account (Kind
// auditlog.KindUser, by Name) or a visitor (KindVisitor), and how it was
// known (Via, an auditlog.Via constant). Owner is the share's owner reading
// their own share, which no entry records. The zero reader is one asked for
// while the log was off, and writes nothing either.
type reader struct {
	Kind, Name, Via string
	Owner           bool
}

// readerOf is who the request r reads v as, by the credential that admits
// it, in this order: the account an /api route signed in (its device token
// or web session), the client credential serveFile has already resolved
// (v.client: a bearer token or a download ticket), a bearer token whose
// account views v, the grant cookie the gate verified (v.grant, named for
// its session's account), the named site grant serveFile proved (v.namedBy),
// and otherwise a visitor by the link. Any of them naming v's owner is the
// owner. A share whose links are off opens to no link, so a request that
// reaches the end on one is the zero reader, which writes nothing. With the
// log off it answers the zero reader at once and reads nothing.
//
// It never resolves a client credential serveFile has not, and never reads
// a grant cookie's session again: a ticket is single use, so asking it here
// would spend one the route never needed and change when a ticket is used
// up. A ticket serveFile did not spend (a share whose links are on and that
// has no password reads without it) is not named, and its reader is the
// visitor by the link, which is what admitted it.
func (h *handler) readerOf(r *http.Request, v shareView) reader {
	if !h.auditLog.On() {
		return reader{}
	}
	if u := reqUser(r); u.Username != "" {
		return namedReader(v, u.Username, h.signedInVia(r))
	}
	if c, ok := v.client.resolved(); ok && c.reads {
		return namedReader(v, c.user, c.via)
	}
	if name, reads, _ := h.bearerReads(r, v); reads {
		return namedReader(v, name, auditlog.ViaToken)
	}
	if v.grant.ok() && v.grant.name != "" {
		return namedReader(v, v.grant.name, auditlog.ViaGrant)
	}
	if v.namedAsset && v.namedBy != "" {
		return namedReader(v, v.namedBy, auditlog.ViaGrant)
	}
	if v.LinksOff() {
		return reader{}
	}
	return reader{Kind: auditlog.KindVisitor, Via: auditlog.ViaLink}
}

// namedReader is the account name reading v by via, or v's owner.
func namedReader(v shareView, name, via string) reader {
	if name == v.Owner {
		return reader{Owner: true}
	}
	return reader{Kind: auditlog.KindUser, Name: name, Via: via}
}

// auditTransfer records the transfer of f of v (nil f: the share's page or
// a zip of it) to who by action, for an answer that sends its bytes:
// transferWriter calls it once the answer says so, and a route whose answer
// is always whole may call it itself. It writes only the first transfer by
// the same reader of the same share, file and action within
// auditTransferWindow (auditTransfers); the reader is the account by name,
// or a visitor by its visitor cookie, or by its address (an IPv6 address by
// its /64) when it has none. A visitor's read past the hourly caps is
// counted rather than written (capVisit). The owner, and the zero
// reader, write nothing.
// With the log off it returns at once and touches nothing. It never waits
// on the file.
func (h *handler) auditTransfer(r *http.Request, action string, v shareView, f *fileView, who reader, d auditlog.Detail) {
	if !h.auditLog.On() || who.Owner || who.Kind == "" {
		return
	}
	now := h.auditLog.Now()
	if !h.auditTransfers.admit(h.transferKey(r, action, v, f, who, now), now, auditTransferWindow, h.auditLog.On) {
		return
	}
	if !h.capVisit(r, action, v, who, now) {
		return
	}
	h.appendAudit(h.transferEntry(r, action, v, f, who, d))
}

// transferWriter is w for an answer that serves f of v (nil f: the share's
// page or a zip of it) to who by action: it calls auditTransfer when the
// answer's status is decided, if the answer sends the body's bytes (a 200,
// or a 206 of any range: a reader who skips the first byte takes the file
// all the same, and the transfer table folds a player's many ranges into
// one entry). It answers w itself, and so records nothing, when the log is
// off, for the owner or the zero reader, and for a HEAD, which sends no
// body.
func (h *handler) transferWriter(w http.ResponseWriter, r *http.Request, action string, v shareView, f *fileView, who reader, d auditlog.Detail) http.ResponseWriter {
	if !h.auditLog.On() || who.Owner || who.Kind == "" || r.Method == http.MethodHead {
		return w
	}
	return &transferAnswer{ResponseWriter: w, record: func(status int) {
		if status == http.StatusOK || status == http.StatusPartialContent {
			h.auditTransfer(r, action, v, f, who, d)
		}
	}}
}

// transferAnswer is transferWriter's wrapper: record runs once, with the
// answer's final status, at its WriteHeader or at its first body byte. A
// ResponseWriter is written from one goroutine, and so is this.
type transferAnswer struct {
	http.ResponseWriter
	record  func(status int)
	decided bool
}

func (t *transferAnswer) decide(status int) {
	if t.decided || status < 200 {
		return
	}
	t.decided = true
	t.record(status)
}

func (t *transferAnswer) WriteHeader(status int) {
	t.decide(status)
	t.ResponseWriter.WriteHeader(status)
}

func (t *transferAnswer) Write(b []byte) (int, error) {
	t.decide(http.StatusOK)
	return t.ResponseWriter.Write(b)
}

// ReadFrom hands the body to the real writer's own ReadFrom, which is what
// lets http.ServeContent send a file with sendfile.
func (t *transferAnswer) ReadFrom(src io.Reader) (int64, error) {
	t.decide(http.StatusOK)
	return readFrom(t.ResponseWriter, src)
}

func (t *transferAnswer) Flush() {
	if f, ok := t.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (t *transferAnswer) Unwrap() http.ResponseWriter { return t.ResponseWriter }

// transferEntry is the entry auditTransfer writes: the request's fields as
// auditEntry fills them, with who as the actor.
func (h *handler) transferEntry(r *http.Request, action string, v shareView, f *fileView, who reader, d auditlog.Detail) auditlog.Entry {
	w := auditWhat{Via: who.Via, File: f, Detail: d}
	if who.Kind == auditlog.KindUser {
		w.Actor = who.Name
	}
	if v.ID != "" {
		w.Share = &v
	}
	return h.auditEntry(r, action, w)
}

// transferKey is the key a transfer at now is remembered by: an HMAC under
// the volume's secret over the reader, the share, the file and the action,
// so the table holds no name, address or cookie in the clear. A visitor is
// its cookie while its address is told apart by at most
// auditVisitorsPerAddress cookies at the share (auditVisitors), and past
// them, or with no cookie, its address as the lockouts key it (addrKey: an
// IPv6 address by its /64), so one host rotating through its /64 is one
// reader.
func (h *handler) transferKey(r *http.Request, action string, v shareView, f *fileView, who reader, now time.Time) [32]byte {
	mac := hmac.New(sha256.New, h.fs.Secret())
	part := func(s string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		mac.Write(n[:])
		mac.Write([]byte(s))
	}
	part("audit-transfer")
	switch {
	case who.Kind == auditlog.KindUser:
		part("user")
		part(who.Name)
	default:
		tok, ok := h.cookieToken(r)
		switch {
		case ok && h.auditVisitors.admit(h.onceKey(r, "visitors", v.ID), tok, now, auditTransferWindow, h.auditLog.On):
			part("visitor")
			part(string(tok[:]))
		case ok:
			part("visitors-past-the-cap")
			part(addrKey(clientIP(r)))
		default:
			part("address")
			part(addrKey(clientIP(r)))
		}
	}
	part(v.ID)
	if f != nil {
		part(f.Slug)
		part(f.Path)
	} else {
		part("")
		part("")
	}
	part(action)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// transferTable remembers the keys written within each one's window, at
// most auditTransferKeys of them, oldest write first. Its zero value is
// empty and ready.
type transferTable struct {
	mu    sync.Mutex
	keys  map[[32]byte]*list.Element // of *transferSeen
	order list.List                  // oldest write first
}

type transferSeen struct {
	key       [32]byte
	at, until time.Time
}

// admit reports whether an entry under key at now is written, and remembers
// it for window when it is: not when the same key was written at or before
// now and its window has not passed. A full table forgets its oldest key,
// and a write forgets the oldest keys whose window has passed. It admits
// nothing, and remembers nothing, unless on answers true, asked under the
// table's lock, so a write racing the log's turning off leaves no key
// behind clear.
func (t *transferTable) admit(key [32]byte, now time.Time, window time.Duration, on func() bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !on() {
		return false
	}
	if t.keys == nil {
		t.keys = map[[32]byte]*list.Element{}
	}
	if el, ok := t.keys[key]; ok {
		s := el.Value.(*transferSeen)
		if !now.Before(s.at) && now.Before(s.until) {
			return false
		}
		s.at, s.until = now, now.Add(window)
		t.order.MoveToBack(el)
		return true
	}
	for el := t.order.Front(); el != nil; el = t.order.Front() {
		s := el.Value.(*transferSeen)
		if now.Before(s.until) && len(t.keys) < auditTransferKeys {
			break
		}
		t.order.Remove(el)
		delete(t.keys, s.key)
	}
	t.keys[key] = t.order.PushBack(&transferSeen{key: key, at: now, until: now.Add(window)})
	return true
}

// auditVisitorsPerAddress is the most visitor cookies one address (an IPv6
// address by its /64) is told apart by at one share within
// auditTransferWindow; its further cookies are one reader. A visitor cookie
// is any value in the minted shape, so without it one address sending a
// fresh cookie with every request would write an entry per request.
const auditVisitorsPerAddress = 16

// auditVisitorGroups is the most addresses-at-a-share visitorCap counts. A
// group is forgotten once its window passes; while every group is live, a
// new address tells no cookie apart, so cycling through more addresses than
// it holds cannot make it forget one that has spent its cookies.
const auditVisitorGroups = 16_384

// visitorCap counts the visitor cookies each address has been told apart by
// at each share (a group, keyed by onceKey). Its zero value is empty and
// ready.
type visitorCap struct {
	mu     sync.Mutex
	groups map[[32]byte]*list.Element // of *visitorGroup
	order  list.List                  // least recently seen, so first to expire, first
}

type visitorGroup struct {
	key    [32]byte
	tokens []visitorSeen
	until  time.Time
}

type visitorSeen struct {
	token [16]byte
	until time.Time
}

// admit reports whether token is told apart at group at now: it is when the
// group has seen it within window, or has seen fewer than
// auditVisitorsPerAddress other tokens within theirs. A token admitted is
// remembered for window from now. A group not yet counted is refused, and
// not remembered, while auditVisitorGroups live groups fill the count. It
// admits nothing, and remembers nothing, unless on answers true, asked
// under the lock.
func (c *visitorCap) admit(group, token [32]byte, now time.Time, window time.Duration, on func() bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !on() {
		return false
	}
	if c.groups == nil {
		c.groups = map[[32]byte]*list.Element{}
	}
	el, ok := c.groups[group]
	if ok {
		c.order.MoveToBack(el)
	} else {
		for front := c.order.Front(); front != nil; front = c.order.Front() {
			g := front.Value.(*visitorGroup)
			if now.Before(g.until) {
				break
			}
			c.order.Remove(front)
			delete(c.groups, g.key)
		}
		if len(c.groups) >= auditVisitorGroups {
			return false
		}
		el = c.order.PushBack(&visitorGroup{key: group})
		c.groups[group] = el
	}
	g := el.Value.(*visitorGroup)
	var short [16]byte
	copy(short[:], token[:])
	until := now.Add(window)
	g.until = until
	admitted := false
	live := g.tokens[:0]
	for _, s := range g.tokens {
		if s.token == short {
			s.until, admitted = until, true
		}
		if now.Before(s.until) {
			live = append(live, s)
		}
	}
	g.tokens = live
	if !admitted && len(g.tokens) < auditVisitorsPerAddress {
		g.tokens = append(g.tokens, visitorSeen{token: short, until: until})
		admitted = true
	}
	return admitted
}

// clear forgets every group: the log has turned off.
func (c *visitorCap) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.groups = nil
	c.order.Init()
}

// len is how many groups the count holds.
func (c *visitorCap) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.groups)
}

// clear forgets every key: the log has turned off.
func (t *transferTable) clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.keys = nil
	t.order.Init()
}

// len is how many keys the table holds.
func (t *transferTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.keys)
}
