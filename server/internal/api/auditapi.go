package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// Reading and exporting the audit log, for an administrator. A web session
// reads only while elevated (requireElevatedRead), even on GET, since the
// answers hold strangers' addresses and the whole company's activity; a
// device token reads with the bearer alone, and so does a web session that
// device token opened from the app (a hand-off). The export is a download, so the
// web session never reaches it: the web client trades its elevated session
// for a ticket (POST /api/audit/export-ticket) and the browser downloads with
// that.

const (
	// auditListDefault is how many entries GET /api/audit answers when the
	// request names no limit.
	auditListDefault = 100
	// auditFilterTextMax is the longest a text filter (actor, address,
	// share, action) may be, in bytes.
	auditFilterTextMax = 512
	// auditTicketFor is how long an export ticket lives unspent.
	auditTicketFor = 2 * time.Minute
	// auditTicketsPerUser and auditTicketsTotal bound the live export
	// tickets of one account and of the whole server.
	auditTicketsPerUser = 8
	auditTicketsTotal   = 256
	// auditExportRetry is the Retry-After, in seconds, of an export refused
	// while another runs.
	auditExportRetry = 10
)

// auditGroups is the action groups the kind filter names.
var auditGroups = map[string]bool{
	auditlog.GroupSecurity: true, auditlog.GroupAdmin: true, auditlog.GroupDirectory: true,
	auditlog.GroupShare: true, auditlog.GroupAccess: true,
}

// auditExportRequest is what one export writes: the format and the entries.
type auditExportRequest struct {
	Format string
	Filter auditlog.Filter
}

// auditFilterParams are the filters the list, the export and the ticket's
// body share, as the request spells them.
type auditFilterParams struct {
	Actor, Address, Share, Action, Kind, From, To string
	Outside                                       bool
}

// filter reads p into f, refusing a value out of range.
func (p auditFilterParams) filter(f *auditlog.Filter) error {
	for name, v := range map[string]string{"actor": p.Actor, "address": p.Address, "share": p.Share, "action": p.Action} {
		if len(v) > auditFilterTextMax {
			return fmt.Errorf("%s is longer than %d bytes", name, auditFilterTextMax)
		}
	}
	f.Actor, f.Address, f.Share, f.Action, f.Outside = p.Actor, p.Address, p.Share, p.Action, p.Outside
	if p.Kind != "" && !auditGroups[p.Kind] {
		return errors.New("kind must be security, admin, directory, share or access")
	}
	f.Group = p.Kind
	for _, t := range []struct {
		name, v string
		dst     *time.Time
	}{{"from", p.From, &f.From}, {"to", p.To, &f.To}} {
		if t.v == "" {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, t.v)
		if err != nil {
			return fmt.Errorf("%s must be an RFC 3339 time", t.name)
		}
		*t.dst = at.UTC()
	}
	return nil
}

// seqParam reads a before or after: a whole number, 0 or more.
func seqParam(name, v string) (int64, error) {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a whole number, 0 or more", name)
	}
	return n, nil
}

// parseAuditQuery reads q, taking only the parameters named in extra besides
// the filters: each at most once, a value out of range or a parameter it
// does not take refused. extra's func reads its parameter.
func parseAuditQuery(q url.Values, extra map[string]func(string) error) (auditlog.Filter, error) {
	var p auditFilterParams
	var f auditlog.Filter
	for name, vs := range q {
		if len(vs) != 1 {
			return f, fmt.Errorf("%s is given more than once", name)
		}
		v := vs[0]
		switch name {
		case "actor":
			p.Actor = v
		case "address":
			p.Address = v
		case "share":
			p.Share = v
		case "action":
			p.Action = v
		case "kind":
			p.Kind = v
		case "from":
			p.From = v
		case "to":
			p.To = v
		case "outside":
			on, err := strconv.ParseBool(v)
			if err != nil {
				return f, errors.New("outside must be 1 or 0")
			}
			p.Outside = on
		default:
			read, ok := extra[name]
			if !ok {
				return f, fmt.Errorf("this route does not take the parameter %q", name)
			}
			if err := read(v); err != nil {
				return f, err
			}
		}
	}
	return f, p.filter(&f)
}

// parseAuditList reads GET /api/audit's parameters: before, limit (1 to
// auditlog.QueryMax, auditListDefault when absent) and the filters.
func parseAuditList(q url.Values) (auditlog.Filter, error) {
	var before int64
	limit := auditListDefault
	f, err := parseAuditQuery(q, map[string]func(string) error{
		"before": func(v string) (err error) { before, err = seqParam("before", v); return err },
		"limit": func(v string) error {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > auditlog.QueryMax {
				return fmt.Errorf("limit must be 1 to %d", auditlog.QueryMax)
			}
			limit = n
			return nil
		},
	})
	f.Before, f.Limit = before, limit
	return f, err
}

// parseAuditExport reads GET /api/audit/export's parameters without a
// ticket: format (required), after and the filters.
func parseAuditExport(q url.Values) (auditExportRequest, error) {
	var req auditExportRequest
	var after int64
	f, err := parseAuditQuery(q, map[string]func(string) error{
		"format": func(v string) error { req.Format = v; return nil },
		"after":  func(v string) (err error) { after, err = seqParam("after", v); return err },
	})
	if err != nil {
		return req, err
	}
	f.After = after
	req.Filter = f
	return req, checkAuditFormat(req.Format)
}

func checkAuditFormat(format string) error {
	if format != auditlog.FormatCSV && format != auditlog.FormatJSONL {
		return errors.New("format must be csv or jsonl")
	}
	return nil
}

// auditExportBody is POST /api/audit/export-ticket's body.
type auditExportBody struct {
	Format  string `json:"format"`
	After   int64  `json:"after"`
	Actor   string `json:"actor"`
	Address string `json:"address"`
	Share   string `json:"share"`
	Action  string `json:"action"`
	Kind    string `json:"kind"`
	From    string `json:"from"`
	To      string `json:"to"`
	Outside bool   `json:"outside"`
}

// request reads b as the export it asks for, refusing a value out of range.
func (b auditExportBody) request() (auditExportRequest, error) {
	req := auditExportRequest{Format: b.Format}
	if err := checkAuditFormat(b.Format); err != nil {
		return req, err
	}
	if b.After < 0 {
		return req, errors.New("after must be a whole number, 0 or more")
	}
	req.Filter.After = b.After
	p := auditFilterParams{Actor: b.Actor, Address: b.Address, Share: b.Share, Action: b.Action, Kind: b.Kind,
		From: b.From, To: b.To, Outside: b.Outside}
	return req, p.filter(&req.Filter)
}

// requireElevatedRead reports whether the request may read the audit log:
// a device token, a web session elevated now, or a web session an app's
// device token opened (a hand-off, webhandoff.go), even on GET. A hand-off
// session reads the list the device token that opened it reads with the
// bearer alone, and it ends when that token does; its export ticket is an
// admin POST, which the admin middleware holds to the elevation first. Otherwise it writes 403
// web-elevation-required and reports false.
func (h *handler) requireElevatedRead(w http.ResponseWriter, r *http.Request) bool {
	if tok := h.callerToken(r); tok.Kind == metadb.TokenKindWeb && !tok.ElevatedUntil.After(time.Now()) &&
		tok.SignInMethod != metadb.SignInMethodHandoff {
		writeErrorCode(w, http.StatusForbidden, "web-elevation-required",
			"confirm your password to read the audit log from the web")
		return false
	}
	return true
}

// writeAuditUnreadable answers a request whose audit file cannot be read.
func writeAuditUnreadable(w http.ResponseWriter, err error) {
	log.Printf("audit log: reading the file: %v", err)
	writeErrorCode(w, http.StatusServiceUnavailable, "audit-log-unavailable", "the audit log cannot be read")
}

// auditListAnswer is GET /api/audit's answer: the entries, newest first,
// and the before that reads the next page, absent on the last one.
type auditListAnswer struct {
	Entries    []auditlog.Entry `json:"entries"`
	NextBefore int64            `json:"nextBefore,omitempty"`
}

// auditList answers GET /api/audit. The file is read whether or not the
// log is on; with no file the answer is no entries.
func (h *handler) auditList(w http.ResponseWriter, r *http.Request) {
	if !h.requireElevatedRead(w, r) {
		return
	}
	f, err := parseAuditList(r.URL.Query())
	if err != nil {
		writeErrorCode(w, http.StatusBadRequest, "bad-request", err.Error())
		return
	}
	s, err := h.auditLog.Reader()
	if err != nil {
		writeAuditUnreadable(w, err)
		return
	}
	ans := auditListAnswer{Entries: []auditlog.Entry{}}
	if s != nil {
		defer s.Close()
		es, next, err := s.Query(f)
		if err != nil {
			writeAuditUnreadable(w, err)
			return
		}
		if es != nil {
			ans.Entries = es
		}
		ans.NextBefore = next
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, ans)
}

// auditExportTicket answers POST /api/audit/export-ticket: the address of
// one export, of the body's filter and format, which the caller's browser
// downloads once without the session. The ticket is the caller's: bound to
// their account and the token that asked for it.
func (h *handler) auditExportTicket(w http.ResponseWriter, r *http.Request) {
	if !h.requireElevatedRead(w, r) {
		return
	}
	caller := h.callerToken(r)
	if caller.ID == "" {
		writeNoCallerToken(w)
		return
	}
	var body auditExportBody
	if !decodeJSONBody(w, r, 16<<10, &body) {
		return
	}
	req, err := body.request()
	if err != nil {
		writeErrorCode(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	t, err := h.auditTickets.issue(reqUser(r).Username, caller.ID, req, time.Now())
	if err != nil {
		writeRetry(w, http.StatusTooManyRequests, "too-many-tickets",
			"too many exports asked for at once, try again in a moment", 5)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"url": "/api/audit/export?t=" + t})
}

// auditTicketCtx carries a ticket an export request presents, checked by
// adminOrTicket and spent by auditExport.
type auditTicketCtx struct{}

type presentedTicket struct {
	raw string
	req auditExportRequest
}

// adminOrTicket guards GET /api/audit/export. A request with a t parameter
// is judged by that ticket alone, and takes no other parameter: the ticket
// must be live, its issuing token still live (metadb.TokenLive, and for a
// web session the web client's switch on), and its account still an
// administrator owing no second factor. The request then goes on as that
// account, to export the ticket's filter and format; a ticket that fails a
// check is dropped. A request without t passes h.adminRead. A HEAD is
// refused (405, Allow: GET) before anything else is read, so it neither
// spends nor looks up a ticket and exports nothing.
func (h *handler) adminOrTicket(next http.HandlerFunc) http.Handler {
	byBearer := h.adminRead(next)
	byTicket := compressText(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("Allow", http.MethodGet)
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		if !q.Has("t") {
			byBearer.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if len(q) != 1 || len(q["t"]) != 1 {
			writeErrorCode(w, http.StatusBadRequest, "bad-request", "an export ticket takes no other parameter")
			return
		}
		raw := q.Get("t")
		u, tok, k, ok := h.auditTicketHolder(raw)
		if !ok {
			writeErrorCode(w, http.StatusNotFound, "not-found", "this export link has been used or has run out")
			return
		}
		ctx := context.WithValue(r.Context(), userKey, u)
		ctx = context.WithValue(ctx, tokenKey, tok)
		ctx = context.WithValue(ctx, auditTicketCtx{}, presentedTicket{raw: raw, req: k.req})
		byTicket(w, r.WithContext(ctx))
	})
}

// auditTicketHolder answers the account and token row ticket raw was issued
// to, and the ticket, when it passes adminOrTicket's checks; it leaves a
// passing ticket unspent and drops one that fails.
func (h *handler) auditTicketHolder(raw string) (metadb.User, metadb.Token, auditTicket, bool) {
	now := time.Now()
	k, ok := h.auditTickets.take(raw, now, false)
	if !ok {
		return metadb.User{}, metadb.Token{}, auditTicket{}, false
	}
	refuse := func() (metadb.User, metadb.Token, auditTicket, bool) {
		h.auditTickets.take(raw, now, true)
		return metadb.User{}, metadb.Token{}, auditTicket{}, false
	}
	kind, live, err := h.db.TokenLive(k.user, k.tokenID, now)
	if err != nil {
		log.Printf("audit export ticket: reading token %s: %v", k.tokenID, err)
		return refuse()
	}
	if !live || (kind == metadb.TokenKindWeb && !h.webOn()) {
		return refuse()
	}
	u, err := h.db.User(k.user)
	if err != nil {
		if !errors.Is(err, metadb.ErrUserNotFound) {
			log.Printf("audit export ticket: reading account %s: %v", k.user, err)
		}
		return refuse()
	}
	var tok metadb.Token
	for _, t := range u.Tokens {
		if t.ID == k.tokenID {
			tok = t
		}
	}
	if !u.IsAdmin() || tok.ID == "" || h.twoFactorRestricted(u, tok) {
		return refuse()
	}
	return u, tok, k, true
}

// auditExport answers GET /api/audit/export: the entries of the ticket's
// or the parameters' filter, oldest first, as a CSV or JSON Lines download
// (auditlog.Store.Export), and with the log on an audit-exported entry. One
// export runs at a time: another while it runs is 429 with Retry-After, and
// a ticket presented then stays unspent. The file is read whether or not the
// log is on; with no file the export is that of no entries. A reader that
// takes nothing for fileStallTimeout has its write fail. An export that
// fails after its first byte aborts the connection, so a cut file never
// arrives as a complete response.
func (h *handler) auditExport(w http.ResponseWriter, r *http.Request) {
	ticket, byTicket := r.Context().Value(auditTicketCtx{}).(presentedTicket)
	req := ticket.req
	if !byTicket {
		var err error
		if req, err = parseAuditExport(r.URL.Query()); err != nil {
			writeErrorCode(w, http.StatusBadRequest, "bad-request", err.Error())
			return
		}
	}
	if !h.auditExporting.CompareAndSwap(false, true) {
		writeRetry(w, http.StatusTooManyRequests, "audit-export-running",
			"an export of the audit log is already running, try again in a moment", auditExportRetry)
		return
	}
	defer h.auditExporting.Store(false)
	via := ""
	if byTicket {
		if _, ok := h.auditTickets.take(ticket.raw, time.Now(), true); !ok {
			writeErrorCode(w, http.StatusNotFound, "not-found", "this export link has been used or has run out")
			return
		}
		via = auditlog.ViaTicket
	}
	s, err := h.auditLog.Reader()
	if err != nil {
		writeAuditUnreadable(w, err)
		return
	}
	if s != nil {
		defer s.Close()
	}
	named := func(id string) bool {
		if s == nil {
			return false
		}
		ok, err := s.NamesShare(id)
		return err == nil && ok
	}
	h.audit(r, auditlog.ActAuditExported, auditWhat{Via: via,
		Detail: auditlog.ExportOf(req.Filter, req.Format, named)})

	ctype := "text/csv; charset=utf-8"
	if req.Format == auditlog.FormatJSONL {
		ctype = "application/jsonl; charset=utf-8"
	}
	hdr := w.Header()
	hdr.Set("Content-Type", ctype)
	hdr.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="audit-log-%s.%s"`,
		time.Now().UTC().Format("2006-01-02"), req.Format))
	hdr.Set("Cache-Control", "no-store")
	sw, clear := withStallDeadlines(w)
	defer clear()
	out := &firstWrite{w: sw}
	if s == nil {
		err = auditlog.ExportNone(out, req.Format, req.Filter.After)
	} else if h.exportAudit != nil {
		_, err = h.exportAudit(r.Context(), s, out, req.Format, req.Filter)
	} else {
		_, err = s.Export(r.Context(), out, req.Format, req.Filter)
	}
	if err == nil {
		return
	}
	if !out.wrote {
		if r.Context().Err() != nil {
			return
		}
		hdr.Del("Content-Disposition")
		writeAuditUnreadable(w, err)
		return
	}
	if r.Context().Err() == nil {
		log.Printf("audit log: an export failed after its first byte, so its connection is cut: %v", err)
	}
	panic(http.ErrAbortHandler)
}

// firstWrite records whether anything was written through it.
type firstWrite struct {
	w     http.ResponseWriter
	wrote bool
}

func (f *firstWrite) Write(p []byte) (int, error) {
	if len(p) > 0 {
		f.wrote = true
	}
	return f.w.Write(p)
}

// auditTicketBook keeps the audit export tickets, in memory only: 32 random
// bytes, bound to the account, the token that asked for it (a web session
// or a device token), the filter and the format, single use, valid for
// auditTicketFor. A restart forgets every ticket.
type auditTicketBook struct {
	mu      sync.Mutex
	m       map[string]auditTicket
	perUser map[string]int // live tickets per account, the bound's count
}

type auditTicket struct {
	user, tokenID string
	req           auditExportRequest
	until         time.Time
}

// issue mints a ticket at now for user, asked for by the token tokenID, to
// export req, answering errTooManyTickets when user already holds
// auditTicketsPerUser live tickets or the server auditTicketsTotal.
func (b *auditTicketBook) issue(user, tokenID string, req auditExportRequest, now time.Time) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic("audit export ticket: " + err.Error())
	}
	t := base64.RawURLEncoding.EncodeToString(raw)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m, b.perUser = map[string]auditTicket{}, map[string]int{}
	}
	for old, k := range b.m {
		if !now.Before(k.until) {
			b.drop(old, k)
		}
	}
	if len(b.m) >= auditTicketsTotal || b.perUser[user] >= auditTicketsPerUser {
		return "", errTooManyTickets
	}
	b.m[t] = auditTicket{user: user, tokenID: tokenID, req: req, until: now.Add(auditTicketFor)}
	b.perUser[user]++
	return t, nil
}

// take answers ticket t when it is live, consuming it when consume is set;
// an expired ticket is dropped either way.
func (b *auditTicketBook) take(t string, now time.Time, consume bool) (auditTicket, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k, ok := b.m[t]
	if !ok {
		return auditTicket{}, false
	}
	stale := !now.Before(k.until)
	if consume || stale {
		b.drop(t, k)
	}
	return k, !stale
}

// drop deletes ticket t, k; b.mu is held.
func (b *auditTicketBook) drop(t string, k auditTicket) {
	delete(b.m, t)
	if b.perUser[k.user]--; b.perUser[k.user] <= 0 {
		delete(b.perUser, k.user)
	}
}
