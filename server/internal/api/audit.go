package api

import (
	"container/list"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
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
	h.auditLog.Append(h.auditEntry(r, action, w))
}

// auditBy records action made by no request: the server itself
// (auditlog.KindSystem), the company login's directory (KindDirectory) or a
// command on the box (KindOperator). With the log off it returns at once.
func (h *handler) auditBy(kind, action string, w auditWhat) {
	if !h.auditLog.On() {
		return
	}
	h.auditLog.Append(h.auditEntryBy(kind, action, w))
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
	agent := r.Header.Get("X-HyperDrop-Client")
	if agent == "" {
		agent = r.UserAgent()
	}
	e.Agent = auditlog.CleanAgent(agent)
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

// signedInVia is how the request's signed-in account came: its web session
// or a device token.
func (h *handler) signedInVia(r *http.Request) string {
	if h.callerToken(r).Kind == metadb.TokenKindWeb {
		return auditlog.ViaWebSession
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
// or web session), the client credential serveFile resolved for the route
// (v.client: a bearer token or a download ticket), a bearer token whose
// account views v, the grant cookie the gate verified (v.grant, named for
// its session's account when the gate proved it), and otherwise a visitor
// by the link. Any of them naming v's owner is the owner. With the log off
// it answers the zero reader at once and reads nothing.
//
// It never spends a ticket of its own or reads a grant cookie's session
// again: a ticket is single use, so its account comes from the spend
// serveFile made, and a grant cookie's account from the gate that admitted
// the request.
func (h *handler) readerOf(r *http.Request, v shareView) reader {
	if !h.auditLog.On() {
		return reader{}
	}
	if u := reqUser(r); u.Username != "" {
		return namedReader(v, u.Username, h.signedInVia(r))
	}
	if v.client != nil {
		if c := v.client(); c.reads {
			return namedReader(v, c.user, c.via)
		}
	}
	if name, reads, _ := h.bearerReads(r, v); reads {
		return namedReader(v, name, auditlog.ViaToken)
	}
	if v.grant.ok() && v.grant.name != "" {
		return namedReader(v, v.grant.name, auditlog.ViaGrant)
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
// a zip of it) to who by action, once per transfer: only an answer that
// starts at the first byte (firstByteOf, against f's length when there is
// an f), and only the first by the same reader of the same share, file and
// action within auditTransferWindow (auditTransfers). The reader is the
// account by name, or a visitor by its visitor cookie, or by its address
// when it has none. The owner, and the zero reader, write nothing. With the
// log off it returns at once and touches nothing. It never waits on the
// file.
func (h *handler) auditTransfer(r *http.Request, action string, v shareView, f *fileView, who reader, d auditlog.Detail) {
	if !h.auditLog.On() || who.Owner || who.Kind == "" {
		return
	}
	size := int64(-1)
	if f != nil {
		size = f.Size
	}
	if !firstByteOf(r, size) {
		return
	}
	if !h.auditTransfers.admit(h.transferKey(r, action, v, f, who), h.auditLog.Now(), h.auditLog.On) {
		return
	}
	h.auditLog.Append(h.transferEntry(r, action, v, f, who, d))
}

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

// transferKey is the key a transfer is remembered by: an HMAC under the
// volume's secret over the reader, the share, the file and the action, so
// the table holds no name, address or cookie in the clear.
func (h *handler) transferKey(r *http.Request, action string, v shareView, f *fileView, who reader) [32]byte {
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
		if tok, ok := h.cookieToken(r); ok {
			part("visitor")
			part(string(tok[:]))
		} else {
			part("address")
			part(clientIP(r))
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

// transferTable remembers the transfers written within auditTransferWindow,
// at most auditTransferKeys of them, oldest write first. Its zero value is
// empty and ready.
type transferTable struct {
	mu    sync.Mutex
	keys  map[[32]byte]*list.Element // of *transferSeen
	order list.List                  // oldest write first
}

type transferSeen struct {
	key [32]byte
	at  time.Time
}

// admit reports whether a transfer under key at now is written, and
// remembers it when it is: not when the same key was written less than
// auditTransferWindow before now. A full table forgets its oldest key. It
// admits nothing, and remembers nothing, unless on answers true, asked under
// the table's lock, so a transfer racing the log's turning off leaves no key
// behind clear.
func (t *transferTable) admit(key [32]byte, now time.Time, on func() bool) bool {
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
		if since := now.Sub(s.at); since >= 0 && since < auditTransferWindow {
			return false
		}
		s.at = now
		t.order.MoveToBack(el)
		return true
	}
	for el := t.order.Front(); el != nil; el = t.order.Front() {
		s := el.Value.(*transferSeen)
		if now.Sub(s.at) < auditTransferWindow && len(t.keys) < auditTransferKeys {
			break
		}
		t.order.Remove(el)
		delete(t.keys, s.key)
	}
	t.keys[key] = t.order.PushBack(&transferSeen{key: key, at: now})
	return true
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

// maxContentRanges is the most ranges http.ServeContent takes in one Range
// header; it ignores a header with more and answers the whole body.
const maxContentRanges = 200

// firstByte reports whether the answer to r starts at the body's first byte
// when its length is unknown (firstByteOf with no length): no Range, or a
// Range one of whose ranges starts at byte 0.
func firstByte(r *http.Request) bool { return firstByteOf(r, -1) }

// firstByteOf reports whether http.ServeContent's answer to r, for a body
// size bytes long (negative: unknown), starts at the body's first byte: there
// is no Range header, or ServeContent ignores it (more than
// maxContentRanges ranges, an empty body, or ranges adding up to more than
// the body), or one of its ranges starts at byte 0, a suffix range counting
// when it reaches back to the start of the body. A malformed header, or
// one that overlaps nothing, is answered 416 with no byte of the body, and
// so is not a first byte; with the length unknown neither is a suffix range.
func firstByteOf(r *http.Request, size int64) bool {
	h := r.Header.Get("Range")
	if h == "" {
		return true
	}
	spec, ok := strings.CutPrefix(h, "bytes=")
	if !ok {
		return false
	}
	if strings.Count(spec, ",")+1 > maxContentRanges {
		return true
	}
	known := size >= 0
	zero, overlaps, sum := false, false, int64(0)
	noOverlap := false
	for ra := range strings.SplitSeq(spec, ",") {
		ra = textproto.TrimString(ra)
		if ra == "" {
			continue
		}
		first, last, ok := strings.Cut(ra, "-")
		if !ok {
			return false
		}
		first, last = textproto.TrimString(first), textproto.TrimString(last)
		if first == "" {
			if last == "" || last[0] == '-' {
				return false
			}
			n, err := strconv.ParseInt(last, 10, 64)
			if err != nil || n < 0 {
				return false
			}
			if known {
				n = min(n, size)
				overlaps, sum = true, sum+n
				zero = zero || n == size
			}
			continue
		}
		start, err := strconv.ParseInt(first, 10, 64)
		if err != nil || start < 0 {
			return false
		}
		if known && start >= size {
			noOverlap = true
			continue
		}
		end := size - 1
		if last != "" {
			e, err := strconv.ParseInt(last, 10, 64)
			if err != nil || start > e {
				return false
			}
			if !known || e < end {
				end = e
			}
		}
		overlaps, sum = true, sum+end-start+1
		zero = zero || start == 0
	}
	if !known {
		return zero
	}
	if noOverlap && !overlaps {
		return size == 0
	}
	return zero || sum > size
}
