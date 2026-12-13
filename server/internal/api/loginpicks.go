package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hyperdrop/server/internal/auditlog"
	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// Who signs in with a company login when it does not create accounts on its
// own: the directory an administrator picks people from, the picks, the
// sign-in link sent to each picked person, and the announcement for when it
// does create them. A picked person is sent the link once the login is on:
// a pick made while it is off waits, and turning it on sends every waiting
// one (messageWaitingPicks). These are admin routes (loginadmin.go); none
// answers a secret.

const (
	// pickBatchMax bounds the people one request picks.
	pickBatchMax = 50
	// pickMessageEvery is how soon a picked person may be sent the sign-in
	// link again.
	pickMessageEvery = time.Minute
	// pickMessagesTimeout bounds the messages one request sends together; a
	// message past it is reported not sent.
	pickMessagesTimeout = 30 * time.Second
	// memberQueryMax bounds a member search.
	memberQueryMax = 100
	// memberCursorMax bounds the directory cursor a request carries.
	memberCursorMax = 1024
	// memberPageMax is the most people one members answer holds, and
	// memberSearchPages the most directory pages a search reads to fill it.
	memberPageMax     = 200
	memberSearchPages = 5
)

// memberOut is one person of the directory, with whether they have an
// account here (state account, with its name), are picked, or neither.
type memberOut struct {
	Subject     string `json:"subject"`
	DisplayName string `json:"displayName"`
	RealName    string `json:"realName"`
	Email       string `json:"email"`
	Tenant      string `json:"tenant"`
	State       string `json:"state"`
	Account     string `json:"account,omitempty"`
}

// providerMembers is GET /api/login-providers/{id}/members?q=&cursor=&tenant=:
// the directory of the workspace tenant (the login's first when none is
// named; one it does not admit is 400 invalid) from cursor, holding only
// the people the membership rule admits (no guests, bots, invites or
// deactivated people) → {"members": [...], "nextCursor"}. Without q it is
// one directory page; with q, the people whose names or email contain it
// (any case), read page after page until memberPageMax are found,
// memberSearchPages pages are read or the directory ends, and nextCursor
// continues from there. The directory is the one directoryReader answers:
// the one the login's credentials read, or the people its company's
// directory pushed (active rows with a usable id), both while that
// directory fills and once it is active. A login without credentials, or with no
// directory to list, is provider-not-ready; no answer from the directory
// 503 provider-unavailable.
func (h *handler) providerMembers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	query, cursor := strings.ToLower(strings.TrimSpace(q.Get("q"))), q.Get("cursor")
	if len(query) > memberQueryMax || len(cursor) > memberCursorMax {
		writeErrorCode(w, http.StatusBadRequest, "invalid", "the search or the cursor is too long")
		return
	}
	p, err := h.db.LoginProvider(r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	s, err := h.logins.directoryReader(r.Context(), p, needCredentials)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if !h.askDirectory(s) {
		writeRefusal(w, providerNotReady(p.Label))
		return
	}
	tenant := q.Get("tenant")
	if tenant == "" && len(p.Tenants) > 0 {
		tenant = p.Tenants[0].ID
	}
	if !slices.Contains(tenantIDs(p), tenant) {
		writeErrorCode(w, http.StatusBadRequest, "invalid", "this login does not admit that workspace")
		return
	}
	bound, err := h.db.ProviderSubjects(p.ID)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	picked, err := h.pickedSet(p.ID)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), setupCallTimeout)
	defer cancel()
	out := []memberOut{}
	for page := 0; ; page++ {
		members, next, err := s.List(ctx, tenant, cursor)
		if err != nil {
			writeRefusal(w, providerFault(err, "listing members", func(string) error { return errProviderUnavailable }))
			return
		}
		for _, m := range members {
			if query != "" && !strings.Contains(strings.ToLower(m.DisplayName+"\n"+m.RealName+"\n"+m.Email), query) {
				continue
			}
			row := memberOut{Subject: m.Subject, DisplayName: m.DisplayName, RealName: m.RealName, Email: m.Email,
				Tenant: m.Tenant, State: "none"}
			if name, ok := bound[m.Subject]; ok {
				row.State, row.Account = "account", name
			} else if picked[m.Subject] {
				row.State = "picked"
			}
			out = append(out, row)
		}
		cursor = next
		if query == "" || next == "" || len(out) >= memberPageMax || page+1 >= memberSearchPages {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": out, "nextCursor": cursor})
}

// pickedSet is the set of the subjects the login id has picked.
func (h *handler) pickedSet(id string) (map[string]bool, error) {
	picks, err := h.db.Picks(id)
	if err != nil {
		return nil, err
	}
	set := make(map[string]bool, len(picks))
	for _, k := range picks {
		set[k.Subject] = true
	}
	return set, nil
}

// pickOut is a pick as the admin screens read it.
type pickOut struct {
	Subject     string     `json:"subject"`
	DisplayName string     `json:"displayName"`
	Email       string     `json:"email"`
	QuotaBytes  int64      `json:"quotaBytes"`
	PickedBy    string     `json:"pickedBy"`
	PickedAt    time.Time  `json:"pickedAt"`
	MessagedAt  *time.Time `json:"messagedAt"`
	// LeftAt is when the daily sync found the person gone from the
	// directory; absent while they are a member.
	LeftAt *time.Time `json:"leftAt,omitempty"`
}

// listPicks is GET /api/login-providers/{id}/picks → {"picks": [...]},
// oldest first.
func (h *handler) listPicks(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := h.db.LoginProvider(id); err != nil {
		writeRefusal(w, err)
		return
	}
	picks, err := h.db.Picks(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := []pickOut{}
	for _, k := range picks {
		out = append(out, pickOut{k.Subject, k.DisplayName, k.Email, k.QuotaBytes, k.PickedBy, k.PickedAt, k.MessagedAt, k.LeftAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"picks": out})
}

// pickResult is what a pick request did for one person.
type pickResult struct {
	Subject  string `json:"subject"`
	Result   string `json:"result"`
	Account  string `json:"account,omitempty"`
	Messaged *bool  `json:"messaged,omitempty"`
}

// addPicks is POST /api/login-providers/{id}/picks {"subjects": [...],
// "quotaBytes"}: one to pickBatchMax people, each new pick made with the one
// quota (at least 0; 400 invalid otherwise). The server must be unlocked
// (requireLoginUnlock: provider-not-ready with the reason "code"), the
// login needs credentials (provider-not-ready) and the server its sign-in
// page (setupBase). Each
// person is answered "has-account" when an account is bound to them;
// "picked" when already picked, keeping that pick as it is (its quota, who
// picked them and when, and whether they were sent the link) and sending
// nothing; "not-a-member" when the directory does not call them a member
// now; and "picked" otherwise. The directory not answering about anyone is
// 503 provider-unavailable and picks nobody. A pick is stored only when
// the person is not picked yet (another request storing it first answers
// it as that request left it), and only the picks this request stored are
// sent the link. With the login on, read once the picks are written, each
// is sent the sign-in link (pickMessage, claimed first: sendPickMessage)
// and a pick whose message failed stays; with it off, they wait for it to
// be turned on and the answer carries "heldUntilOn": true. Each picked
// person's "messaged"
// says whether they have been sent the link → {"results": [...],
// "notMessaged": [the picked subjects not sent the link while the login is
// on], "signInURL"}.
func (h *handler) addPicks(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Subjects   []string `json:"subjects"`
		QuotaBytes *int64   `json:"quotaBytes"`
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	if len(req.Subjects) == 0 || len(req.Subjects) > pickBatchMax || req.QuotaBytes == nil || *req.QuotaBytes < 0 ||
		slices.ContainsFunc(req.Subjects, func(s string) bool { return s == "" || len(s) > linkSubjectMax }) {
		writeErrorCode(w, http.StatusBadRequest, "invalid",
			`expected {"subjects": ["<the person's id at the login>", ...], "quotaBytes": <bytes, 0 for no limit>}, at most `+
				strconv.Itoa(pickBatchMax)+` people`)
		return
	}
	if err := h.requireLoginUnlock(); err != nil {
		writeRefusal(w, err)
		return
	}
	p, err := h.db.LoginProvider(r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	s, err := h.pickDirectoryOf(r.Context(), p)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	base, err := h.setupBase()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	bound, err := h.db.ProviderSubjects(p.ID)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	existing, err := h.db.Picks(p.ID)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	stored := make(map[string]metadb.Pick, len(existing))
	for _, k := range existing {
		stored[k.Subject] = k
	}
	ctx, cancel := context.WithTimeout(r.Context(), setupCallTimeout)
	defer cancel()
	seen := map[string]bool{}
	results := []pickResult{}
	fresh := map[string]metadb.Pick{}
	now := time.Now()
	for _, subject := range req.Subjects {
		if seen[subject] {
			continue
		}
		seen[subject] = true
		if name, ok := bound[subject]; ok {
			results = append(results, pickResult{Subject: subject, Result: "has-account", Account: name})
			continue
		}
		if k, ok := stored[subject]; ok {
			messaged := k.MessagedAt != nil
			results = append(results, pickResult{Subject: subject, Result: "picked", Messaged: &messaged})
			continue
		}
		m, status, err := s.Person(ctx, subject)
		if status == companylogin.StatusUnknown {
			log.Printf("company login %s: the directory did not answer at a pick: %s", p.ID, logCause(err))
			writeRefusal(w, errProviderUnavailable)
			return
		}
		if status != companylogin.StatusMember {
			results = append(results, pickResult{Subject: subject, Result: "not-a-member"})
			continue
		}
		name := m.RealName
		if name == "" {
			name = m.DisplayName
		}
		fresh[subject] = metadb.Pick{ProviderID: p.ID, Subject: subject, DisplayName: name, Email: m.Email,
			QuotaBytes: *req.QuotaBytes, PickedBy: reqUser(r).Username, PickedAt: now}
		results = append(results, pickResult{Subject: subject, Result: "picked"})
	}
	// Only the picks this request's own insert stored are sent the link
	// here; one another request stored first is answered as that request
	// left it.
	inserted := map[string]bool{}
	for i, res := range results {
		k, ok := fresh[res.Subject]
		if !ok {
			continue
		}
		created, err := h.db.PutPick(k)
		if err != nil {
			writeRefusal(w, err)
			return
		}
		if created {
			inserted[res.Subject] = true
			h.auditPick(r, auditlog.ActLoginPickAdded, k)
			continue
		}
		cur, err := h.db.PickOf(p.ID, res.Subject)
		if err != nil {
			writeRefusal(w, err)
			return
		}
		messaged := cur.MessagedAt != nil
		results[i].Messaged = &messaged
	}
	// Whether the login is on is read once the picks are written, so a pick
	// written after an enable read the waiting picks is sent here, not left
	// waiting.
	cur, err := h.db.LoginProvider(p.ID)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	on := cur.Enabled
	signIn, server := signInURL(base), serverName(base)
	// The picks are stored, so their messages go even when the caller has
	// gone; each answers in the result whether it went.
	mctx, mcancel := context.WithTimeout(context.WithoutCancel(r.Context()), pickMessagesTimeout)
	defer mcancel()
	notMessaged := []string{}
	for i, res := range results {
		if res.Result != "picked" {
			continue
		}
		if inserted[res.Subject] {
			sent := false
			if on {
				// A claim lost to another sender is a send under way.
				_, err := h.sendPickMessage(mctx, s, cur, fresh[res.Subject], server, signIn, nil)
				sent = err == nil || errors.Is(err, errPickClaimed)
			}
			results[i].Messaged = &sent
		}
		if on && !*results[i].Messaged {
			notMessaged = append(notMessaged, res.Subject)
		}
	}
	out := map[string]any{"results": results, "notMessaged": notMessaged, "signInURL": signIn}
	if !on {
		out["heldUntilOn"] = true
	}
	writeJSON(w, http.StatusOK, out)
}

// errPickClaimed is a send whose claim another sender holds.
var errPickClaimed = errors.New("the pick's message is claimed by another send")

// errPickLeft is a send to a pick the daily sync found gone from the
// directory.
var errPickLeft = refuse(http.StatusConflict, "conflict",
	"This person is no longer in the workspace, so they can't sign in. Remove the pick, or wait for them to come back.")

// pickDirectory is what picking people needs of a login's directory:
// reading one person, and messaging them.
type pickDirectory interface {
	companylogin.People
	companylogin.Messenger
}

// pickDirectoryOf answers the directory of the login p, built from its
// stored credentials whether or not it is on (assemble with
// needCredentials): provider-not-ready while it holds none, or when its
// directory cannot read one person and message them, a kind whose
// credentials read no directory before anything is built.
func (h *handler) pickDirectoryOf(ctx context.Context, p metadb.LoginProvider) (pickDirectory, error) {
	if !kindReadsDirectory(p) {
		return nil, providerNotReady(p.Label)
	}
	_, roster, err := h.logins.assemble(ctx, p, needCredentials)
	if err != nil {
		return nil, err
	}
	d, ok := roster.(pickDirectory)
	if !ok {
		return nil, providerNotReady(p.Label)
	}
	return d, nil
}

// loginMessenger answers what sends messages for the login p, built from
// its stored credentials whether or not it is on (assemble with
// needCredentials): provider-not-ready while it holds none, or when it
// sends no messages, a kind whose credentials read no directory before
// anything is built.
func (h *handler) loginMessenger(ctx context.Context, p metadb.LoginProvider) (companylogin.Messenger, error) {
	if !kindReadsDirectory(p) {
		return nil, providerNotReady(p.Label)
	}
	_, roster, err := h.logins.assemble(ctx, p, needCredentials)
	if err != nil {
		return nil, err
	}
	m, ok := roster.(companylogin.Messenger)
	if !ok {
		return nil, providerNotReady(p.Label)
	}
	return m, nil
}

// sendPickMessage sends the picked person k the sign-in link once it has
// claimed the send in the database (metadb.ClaimPickMessage with
// olderThan): a claim another send holds sends nothing and answers claimed
// false with errPickClaimed, and a claim that cannot be written answers
// claimed false with its error. A message that does not go gives the claim
// back (metadb.ReleasePickMessage), so a pick never sent word waits for a
// later turn-on or resend and a resend's pick keeps the time of the send
// before it; the failure is logged and answered with claimed true. A pick
// marked left is sent nothing and answers claimed false with
// metadb.ErrPickLeft.
func (h *handler) sendPickMessage(ctx context.Context, s companylogin.Messenger, p metadb.LoginProvider, k metadb.Pick, server, signIn string,
	olderThan *time.Time) (claimed bool, err error) {
	claim, claimed, err := h.db.ClaimPickMessage(p.ID, k.Subject, olderThan, time.Now())
	if errors.Is(err, metadb.ErrPickLeft) {
		return false, err
	}
	if err != nil {
		log.Printf("company login %s: claiming a picked person's message: %v", p.ID, err)
		return false, err
	}
	if !claimed {
		return false, errPickClaimed
	}
	if err := s.Message(ctx, k.Subject, pickMessage(k.DisplayName, server, p, signIn)); err != nil {
		log.Printf("company login %s: the sign-in message to a picked person was not sent: %s", p.ID, logCause(err))
		if rerr := h.db.ReleasePickMessage(p.ID, k.Subject, claim); rerr != nil {
			log.Printf("company login %s: giving back a message claim: %v", p.ID, rerr)
		}
		return true, err
	}
	return true, nil
}

// messageWaitingPicks sends the sign-in link to every pick of the login p
// not yet sent it and not marked left, as turning the login on does, within
// pickMessagesTimeout, and answers how many went and the subjects that did
// not. Each send is claimed first (sendPickMessage), so two turn-ons at
// once send each pick one message; a pick another send holds, or one marked
// left meanwhile, is neither counted nor named. A login whose directory
// cannot be built sends nothing.
func (h *handler) messageWaitingPicks(ctx context.Context, p metadb.LoginProvider) (sent int, failed []string) {
	failed = []string{}
	picks, err := h.db.Picks(p.ID)
	if err != nil {
		log.Printf("company login %s: reading the picks to message: %v", p.ID, err)
		return 0, failed
	}
	var waiting []metadb.Pick
	for _, k := range picks {
		if k.MessagedAt == nil && k.LeftAt == nil {
			waiting = append(waiting, k)
		}
	}
	if len(waiting) == 0 {
		return 0, failed
	}
	s, err := h.loginMessenger(ctx, p)
	base, berr := h.setupBase()
	if err != nil || berr != nil {
		log.Printf("company login %s: the waiting picks were not messaged: %s %v", p.ID, logCause(err), berr)
		for _, k := range waiting {
			failed = append(failed, k.Subject)
		}
		return 0, failed
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pickMessagesTimeout)
	defer cancel()
	for _, k := range waiting {
		claimed, err := h.sendPickMessage(ctx, s, p, k, serverName(base), signInURL(base), nil)
		switch {
		case err == nil:
			sent++
		case claimed || !(errors.Is(err, errPickClaimed) || errors.Is(err, metadb.ErrPickLeft)):
			failed = append(failed, k.Subject)
		}
	}
	return sent, failed
}

// messagePick is POST /api/login-providers/{id}/picks/{subject}/message: the
// picked person is sent the sign-in link again. A login that sends no
// messages (loginMessenger) is provider-not-ready, whoever is named; then
// someone not picked is 404 not-found; a login that is off
// provider-not-ready (turning it on sends the link); a pick the daily sync
// found gone from the directory (LeftAt, read again when the send is
// claimed) 409 conflict; the send is claimed only when no message went to them within
// pickMessageEvery and no other send holds it (429 rate-limited with
// Retry-After otherwise); a message that does not go gives the claim back
// and is 503 provider-unavailable → {"messaged": true}.
func (h *handler) messagePick(w http.ResponseWriter, r *http.Request) {
	p, err := h.db.LoginProvider(r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	s, err := h.loginMessenger(r.Context(), p)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	k, err := h.db.PickOf(p.ID, r.PathValue("subject"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if !p.Enabled {
		writeRefusal(w, providerNotReady(p.Label))
		return
	}
	if k.LeftAt != nil {
		writeRefusal(w, errPickLeft)
		return
	}
	base, err := h.setupBase()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), setupCallTimeout)
	defer cancel()
	olderThan := time.Now().Add(-pickMessageEvery)
	switch _, err := h.sendPickMessage(ctx, s, p, k, serverName(base), signInURL(base), &olderThan); {
	case errors.Is(err, metadb.ErrPickLeft):
		writeRefusal(w, errPickLeft)
		return
	case errors.Is(err, errPickClaimed):
		wait := pickMessageEvery
		if cur, err := h.db.PickOf(p.ID, k.Subject); err == nil && cur.MessagedAt != nil {
			wait = time.Until(cur.MessagedAt.Add(pickMessageEvery))
		}
		writeRetry(w, http.StatusTooManyRequests, "rate-limited", "This person was just sent the link. Try again in a minute.",
			max(int(wait.Round(time.Second)/time.Second), 1))
		return
	case err != nil:
		writeErrorCode(w, http.StatusServiceUnavailable, "provider-unavailable",
			"The message was not sent. Copy the sign-in link to them instead.")
		return
	}
	h.auditPick(r, auditlog.ActLoginPickMessaged, k)
	writeJSON(w, http.StatusOK, map[string]bool{"messaged": true})
}

// removePick is DELETE /api/login-providers/{id}/picks/{subject}: the pick
// is gone, and the person gets no account at their first sign-in → 204,
// also for someone not picked.
func (h *handler) removePick(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := h.db.LoginProvider(id); err != nil {
		writeRefusal(w, err)
		return
	}
	k, had := h.auditPickOf(id, r.PathValue("subject"))
	if err := h.db.DeletePick(id, r.PathValue("subject")); err != nil {
		writeRefusal(w, err)
		return
	}
	if had {
		h.auditPick(r, auditlog.ActLoginPickRemoved, k)
	}
	w.WriteHeader(http.StatusNoContent)
}

// providerAnnouncement is GET /api/login-providers/{id}/announcement: the
// text an administrator posts to the company when the login creates
// accounts on its own, answered whether or not it does → {"text"}. The
// server must have its sign-in page (setupBase).
func (h *handler) providerAnnouncement(w http.ResponseWriter, r *http.Request) {
	p, err := h.db.LoginProvider(r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	base, err := h.setupBase()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"text": announcementText(serverName(base), kindName(p), signInURL(base))})
}
