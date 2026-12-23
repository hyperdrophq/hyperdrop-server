package api

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// The way a provider that answers by HTTP-POST (a kind with a postBinding,
// SAML's) hands its answer over. The provider's page posts the answer and
// the start's state to POST /login/{id}/acs, a navigation that carries no
// cookie this server could rely on, so the ACS reads none: it checks the
// answer at once for the live start its state names (checkPostedAnswer),
// keeps only the checked result in memory under that start (answerBook) and
// sends the browser on to GET /login/{id}/callback?state=, which carries the
// sign-in cookie as every kind's callback does. The callback takes the start
// and its checked result together, once, and is where the result is bound
// to this browser's start. GET /login/{id}/metadata serves the service
// provider's metadata a provider's app is created from.

const (
	// postedFormMax bounds the form a provider posts to the ACS, in bytes.
	postedFormMax = 256 << 10
	// postedAnswersMax bounds the bytes of every checked result the ACS
	// keeps at once (checkedAnswer.size).
	postedAnswersMax = 16 << 20
	// answerKept is how long a checked result is kept after its post: the
	// hand-over to the callback is one redirect.
	answerKept = 60 * time.Second
	// The shares of postedAnswersMax the results kept for the starts one
	// address made may take: an address key (an IPv6 address by its /64),
	// an IPv6 /48 across its /64s, and an IPv6 /32 across its /48s.
	postedAnswersPerAddress     = 1 << 20
	postedAnswersPerNetwork     = 2 << 20
	postedAnswersPerWideNetwork = 4 << 20
	// keptEntryBytes is what each entry of the book is charged beside its
	// result, a claim and a mark included: its key, its record and its
	// place in the map, so the same bounds hold how many there are.
	keptEntryBytes = 256
)

// answerShares are the most bytes of kept results the starts of one address
// key, one IPv6 /48 and one IPv6 /32 may take.
type answerShares struct{ perAddress, perNetwork, perWideNetwork int64 }

// postedAnswerShares are the shares a serving handler's book holds to.
var postedAnswerShares = answerShares{postedAnswersPerAddress, postedAnswersPerNetwork, postedAnswersPerWideNetwork}

// unheldStart is where a live start the server holds no address for was
// made from (loginStartBook.addrOf): one made before a restart. Every such
// start's result is charged to this one key, with an address key's share.
var unheldStart = signInAddr{addrKey: "unheld"}

// answerCharge is one key a result is charged to, and that key's share.
type answerCharge struct {
	key   string
	share int64
}

// of answers the keys a result is charged to for a start made at a, each
// with its share: its address key, and for an IPv6 address its /48 and /32.
func (s answerShares) of(a signInAddr) []answerCharge {
	out := []answerCharge{{"addr|" + a.addrKey, s.perAddress}}
	if a.netKey != "" {
		out = append(out, answerCharge{"net|" + a.netKey, s.perNetwork})
	}
	if a.wideKey != "" {
		out = append(out, answerCharge{"wide|" + a.wideKey, s.perWideNetwork})
	}
	return out
}

var (
	errAnswerKept  = errors.New("a post is kept for this start already")
	errAnswersFull = errors.New("the server holds as many checked answers as it takes")
	// errLoginCancelled is the provider's refusal of a start: the person
	// cancelled at its page.
	errLoginCancelled = refuse(http.StatusConflict, "cancelled", "The sign-in was cancelled at the company login.")
	// errPostedForm is a posted form parsePostedForm refuses.
	errPostedForm = errors.New("the posted form is not a provider's answer")
)

// checkedAnswer is what the ACS keeps of an answer that passed every check
// (checkPostedAnswer): the person it proved, with the email and the display
// name as the callback shows them (displayed), the outcome, ResultOK or
// ResultOtherTenant (a person proved without the login's required attribute
// value, whose refusal the callback words and audits), and when the
// login's details it was checked against were verified (nil for a login
// holding none in use), which the callback holds the result to
// (checkedUnder). Nothing else of the answer is kept.
type checkedAnswer struct {
	idn        companylogin.Identity
	result     companylogin.Result
	verifiedAt *time.Time
}

// checkedUnder reports whether a was checked against the details the login
// p uses now: details adopted since its check (another verified_at) void it.
func (a checkedAnswer) checkedUnder(p metadb.LoginProvider) bool {
	if a.verifiedAt == nil || p.VerifiedAt == nil {
		return a.verifiedAt == nil && p.VerifiedAt == nil
	}
	return a.verifiedAt.Equal(*p.VerifiedAt)
}

// size is the bytes the result a holds, which the book charges for it: at
// most its kind's postBinding.resultMax (1,280 for SAML).
func (a checkedAnswer) size() int64 {
	return int64(len(a.idn.Subject) + len(a.idn.Tenant) + len(a.idn.Email) + len(a.idn.DisplayName))
}

// answerBook holds the checked results of the answers posted to the ACS, in
// memory only, each under a hash of its start's raw state (loginStartKey)
// for answerKept after its post, or until its start expires when that comes
// first: at most max bytes of them at once, each entry charged
// keptEntryBytes and its result's size (checkedAnswer.size), and of those at
// most each key's share (answerShares) for the starts one address made,
// whoever posts the answers. Only a post makes an entry, and one start
// takes one post ever: a post claims its start (claim) before its answer is
// checked, so a second post, at the same time or later, is refused without
// a check; the claim then holds the result (fill), or stays a mark of a
// post refused at its check (refuse). A mark, which a result whose time is
// past also becomes, holds no result, is charged keptEntryBytes and stays
// until the start expires or its callback comes. The start's callback, once
// it has consumed the start, takes the entry out with its result (take): a
// consumed start is live to no post, so nothing is kept for it. Every entry
// is therefore of a start not yet consumed, and a start with no post has
// none. Every claim and take sweeps the book, and so does the server's
// housekeeping (sweepExpired).
type answerBook struct {
	mu      sync.Mutex
	m       map[string]keptAnswer
	total   int64
	max     int64
	shares  answerShares
	charged map[string]int64 // bytes kept by charge key (answerShares.of)
	claims  uint64           // the last claim handed out
}

// keptAnswer is one start's post: its checked result (nil for a mark), the
// claim it was made under, whether its check passed (filled) or refused it,
// when the result leaves, when its start expires and where the start was
// made from.
type keptAnswer struct {
	answer  *checkedAnswer
	claim   uint64
	filled  bool
	refused bool
	until   time.Time
	expires time.Time
	by      signInAddr
}

// newAnswerBook answers an empty book holding at most max bytes of results,
// and of those at most shares for one address's starts.
func newAnswerBook(max int64, shares answerShares) *answerBook {
	return &answerBook{m: map[string]keptAnswer{}, max: max, shares: shares, charged: map[string]int64{}}
}

// claim takes the one post of the start of state raw, made from by and
// expiring at expires, after sweeping the book at now (sweep): a mark until
// expires, under the claim it answers, which fill or refuse settle. A start
// that holds a claim, a result or a mark already is errAnswerKept; a mark
// past the book's max, or past the share of any key of by, is
// errAnswersFull. Neither changes the book.
func (b *answerBook) claim(raw string, by signInAddr, expires, now time.Time) (uint64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweep(now)
	k := loginStartKey(raw)
	if _, ok := b.m[k]; ok {
		return 0, errAnswerKept
	}
	if !b.room(by, keptEntryBytes) {
		return 0, errAnswersFull
	}
	b.claims++
	b.m[k] = keptAnswer{claim: b.claims, until: expires, expires: expires, by: by}
	b.charge(by, keptEntryBytes)
	return b.claims, nil
}

// room reports whether n more bytes for a start made from by stay within the
// book's max and every share of by. Runs under b.mu.
func (b *answerBook) room(by signInAddr, n int64) bool {
	if b.total+n > b.max {
		return false
	}
	for _, c := range b.shares.of(by) {
		if b.charged[c.key]+n > c.share {
			return false
		}
	}
	return true
}

// charge adds n bytes for a start made from by to the total and to each of
// by's keys; a negative n gives them back, forgetting a key charged nothing.
// Runs under b.mu.
func (b *answerBook) charge(by signInAddr, n int64) {
	if n == 0 {
		return
	}
	b.total += n
	for _, c := range b.shares.of(by) {
		if b.charged[c.key] += n; b.charged[c.key] <= 0 {
			delete(b.charged, c.key)
		}
	}
}

// fill keeps answer under the claim c of the start of state raw, until
// answerKept after now or the start's expiry, whichever comes first. A start
// that no longer holds that claim unsettled (its callback took the entry
// meanwhile) is errAnswerKept, the book unchanged. A result past the book's
// max, or past the share of any key of the start's address, is
// errAnswersFull and gives the claim up, so the start takes a post again.
func (b *answerBook) fill(raw string, c uint64, answer *checkedAnswer, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := loginStartKey(raw)
	a, ok := b.m[k]
	if !ok || a.claim != c || a.filled || a.refused {
		return errAnswerKept
	}
	n := answer.size()
	if !b.room(a.by, n) {
		b.remove(k)
		return errAnswersFull
	}
	a.answer, a.filled = answer, true
	if until := now.Add(answerKept); until.Before(a.expires) {
		a.until = until
	}
	b.m[k] = a
	b.charge(a.by, n)
	return nil
}

// refuse settles the claim c of the start of state raw as a post its check
// refused: the mark stays until the start expires. A start that no longer
// holds that claim unsettled is left as it is.
func (b *answerBook) refuse(raw string, c uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := loginStartKey(raw)
	if a, ok := b.m[k]; ok && a.claim == c && !a.filled {
		a.refused = true
		b.m[k] = a
	}
}

// giveUp removes the claim c of the start of state raw while it is
// unsettled, giving back what it was charged: a claim made for a start that
// is not live, which is never checked. A start that no longer holds that
// claim unsettled is left as it is.
func (b *answerBook) giveUp(raw string, c uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := loginStartKey(raw)
	if a, ok := b.m[k]; ok && a.claim == c && !a.filled && !a.refused {
		b.remove(k)
	}
}

// take takes out whatever the book holds for the start of state raw as its
// callback runs, the start consumed, after sweeping the book at now
// (sweep): a check still running for it keeps nothing after (fill, refuse).
// It answers the start's checked result, ok false when no post was made for
// it, its post was refused or is being checked, or the result's time is
// past at now. release reports whether the start's place on its address's
// caps may be freed: when no post was made for it, or the one made passed
// its check. A start whose post was refused, or is being checked as its
// callback comes, keeps its place until it expires, so a check that fails
// is never paid for with a place freed at once.
func (b *answerBook) take(raw string, now time.Time) (answer checkedAnswer, ok, release bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweep(now)
	k := loginStartKey(raw)
	a, held := b.m[k]
	if !held {
		return checkedAnswer{}, false, true
	}
	b.remove(k)
	if a.answer == nil {
		return checkedAnswer{}, false, a.filled
	}
	return *a.answer, true, true
}

// sweepExpired forgets every entry whose start has expired at now and gives
// back what the results past their time hold (sweep): the housekeeping's
// pass over the book, which no post or callback may come to run.
func (b *answerBook) sweepExpired(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweep(now)
}

// resultBytes is what a's result is charged: its size, and nothing for a
// mark.
func (a keptAnswer) resultBytes() int64 {
	if a.answer == nil {
		return 0
	}
	return a.answer.size()
}

// sweep forgets every entry whose start has expired at now and turns every
// result whose time is past at now into a mark. Runs under b.mu.
func (b *answerBook) sweep(now time.Time) {
	for k, a := range b.m {
		switch {
		case !now.Before(a.expires):
			b.remove(k)
		case a.answer != nil && !now.Before(a.until):
			b.charge(a.by, -a.resultBytes())
			a.answer = nil
			b.m[k] = a
		}
	}
}

// remove removes the entry under k, if any, giving back all it was charged
// (keptEntryBytes and its result's size). Runs under b.mu.
func (b *answerBook) remove(k string) {
	a, ok := b.m[k]
	if !ok {
		return
	}
	b.charge(a.by, -(keptEntryBytes + a.resultBytes()))
	delete(b.m, k)
}

// parsePostedForm reads a provider's form body (application/x-www-form-
// urlencoded) and answers the values of its answerField and stateField. The
// answer must be there exactly once and not empty; the state at most once,
// "" when it is not there. A value of the two that does not decode is
// refused. Any other field is ignored, its value never decoded; a field
// whose name does not decode is another field. Every refusal is
// errPostedForm.
func parsePostedForm(body []byte, answerField, stateField string) (answer, state string, err error) {
	var answers, states int
	rest := string(body)
	for rest != "" {
		var pair string
		pair, rest, _ = strings.Cut(rest, "&")
		if pair == "" {
			continue
		}
		rawKey, rawValue, _ := strings.Cut(pair, "=")
		key, err := url.QueryUnescape(rawKey)
		if err != nil || (key != answerField && key != stateField) {
			continue
		}
		value, err := url.QueryUnescape(rawValue)
		if err != nil {
			return "", "", errPostedForm
		}
		if key == answerField {
			answers++
			answer = value
		} else {
			states++
			state = value
		}
	}
	if answers != 1 || states > 1 || answer == "" {
		return "", "", errPostedForm
	}
	return answer, state, nil
}

// loginACS is POST /login/{id}/acs, where the provider of a login whose kind
// answers by HTTP-POST (postBinding) posts its answer and the start's state.
// In order: the request must be a page being opened (aNavigation) and not
// one this server's own pages make (fromTheProvider; 400); the caller's
// address must not be held back on the callback lockout; the route's id must
// name a login whose kind answers by HTTP-POST, before any of the body is
// read; the body must be a form of at most postedFormMax bytes
// (application/x-www-form-urlencoded) holding the kind's answer field
// (parsePostedForm); its state must have the shape the server mints
// (loginStateShaped), else the post lands on the sign-in page with
// start-here: a sign-in the provider started from its own app tile posts
// no state, or one of its own. A state of that shape must name a live start
// (metadb.LiveLoginStart: not parked, not expired) of this route's login;
// the address that made the start must take a guess on its callback lockout
// now (loginGuessPrefix: not blocked, and not every guess it has left held
// by posts in flight for its starts), which is reserved only once the body
// is read, so a slow post holds none; the post must claim the start
// (answerBook.claim): a start takes one post ever, and a second, at the same
// time or later, is refused before any check; and the start must be live
// still once it is claimed, or the claim is given up (answerBook.giveUp): a
// callback that consumed the start before the claim leaves nothing for a
// post to land on, and one that comes after it finds the claim
// (answerBook.take). Each of those refusals after the first two lands on
// the sign-in page with login-expired.
//
// Then the answer is checked for the start (checkPostedAnswer), once and
// before anything it says is used, logged or audited. An answer the check
// refuses keeps nothing, leaves the claim as the start's mark
// (answerBook.refuse), and lands on the start's page (landingPage) with the
// code the callback gives that refusal: login-mismatch for a proof that does
// not hold, cancelled for the provider's refusal of the start, and
// provider-not-ready, provider-unavailable or login-expired when the login,
// or a test's waiting details, cannot judge it now. A proof that does not
// hold counts a guess on the callback lockout of the address that made the
// start, as it did at the callback, never on the posting address: any page
// can make a visitor's browser post a form here, and a visitor posting
// forged answers to someone else's starts must not lock the visitor's
// address out. A start made before a restart, whose address the server no
// longer holds, counts nothing. No other refusal counts. The refused start's
// place on its address's caps (loginStartBook) stays until the start
// expires, even after its callback (answerBook.take), so a start whose
// check failed cannot be made again at once. Together these bound the
// checks the starts of one address can force: at most pwFailLimit refused
// proofs before its 12-hour block, and at most loginStartsPerAddress
// refused checks of any kind per metadb.LoginStartTTL.
//
// An answer that passes keeps only its checked result (checkedAnswer) for
// the hand-over (answerBook.fill: answerKept, or until the start expires),
// and the browser is sent with a 303 to the login's callback with the state,
// which takes the start and the result together. A result past the book's
// room, or past the share of the address that made its start, lands on the
// sign-in page with error, which the page words as a try again, nothing
// kept and the start postable again. No answer sets a cookie; a post that
// names no start this server made (start-here) and every refusal before the
// check count nothing: the state is rand.Text, about 130 random bits, and a
// provider's own sign-in from its portal must not lock an address out. The
// ACS reads no cookie and writes no audit entry.
func (h *handler) loginACS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !aNavigation(w, r) {
		return
	}
	if !fromTheProvider(r) {
		writeErrorCode(w, http.StatusBadRequest, "bad-request", "this address takes the identity provider's answer")
		return
	}
	land := func() { http.Redirect(w, r, webPath(signInPage)+"?login=login-expired", http.StatusSeeOther) }
	now := time.Now()
	if h.limits.login.blocked(loginGuessPrefix+addrKey(clientIP(r)), now) {
		land()
		return
	}
	p, err := h.db.LoginProvider(r.PathValue("id"))
	if err != nil {
		land()
		return
	}
	k, ok := kindOf(p.Kind)
	if !ok || k.postBinding == nil {
		land()
		return
	}
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/x-www-form-urlencoded" {
		land()
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, postedFormMax))
	if err != nil {
		land()
		return
	}
	answer, state, err := parsePostedForm(body, k.postBinding.answer, k.postBinding.state)
	if err != nil {
		land()
		return
	}
	if !loginStateShaped(state) {
		http.Redirect(w, r, webPath(signInPage)+"?login=start-here", http.StatusSeeOther)
		return
	}
	st, err := h.db.LiveLoginStart(state, now)
	if err != nil || st.ProviderID != p.ID {
		land()
		return
	}
	by, held := h.loginStarts.addrOf(state, now)
	var att *pwAttempt
	if held {
		a, _, ok := h.limits.login.admit(now, loginGuessPrefix+by.addrKey)
		if !ok {
			land()
			return
		}
		defer a.abandon()
		att = a
	} else {
		by = unheldStart
	}
	claim, err := h.postedAnswers.claim(state, by, st.ExpiresAt, now)
	switch {
	case errors.Is(err, errAnswersFull):
		http.Redirect(w, r, webPath(signInPage)+"?login=error", http.StatusSeeOther)
		return
	case err != nil:
		land()
		return
	}
	if h.startClaimedHook != nil {
		h.startClaimedHook()
	}
	if _, err := h.db.LiveLoginStart(state, now); err != nil {
		h.postedAnswers.giveUp(state, claim)
		land()
		return
	}
	checked, err := h.checkPostedAnswer(r.Context(), st, state, k.postBinding, answer)
	if err != nil {
		h.postedAnswers.refuse(state, claim)
		if att != nil && errors.Is(err, errLoginMismatch) {
			att.failed(loginRefusalTarget)
		}
		http.Redirect(w, r, webPath(loginPageAddress(landingPage(st.Purpose), err)), http.StatusSeeOther)
		return
	}
	switch err := h.postedAnswers.fill(state, claim, &checked, now); {
	case errors.Is(err, errAnswersFull):
		http.Redirect(w, r, webPath(signInPage)+"?login=error", http.StatusSeeOther)
		return
	case err != nil:
		land()
		return
	}
	http.Redirect(w, r, "/login/"+url.PathEscape(p.ID)+"/callback?"+url.Values{"state": {state}}.Encode(), http.StatusSeeOther)
}

// checkPostedAnswer checks answer, posted in the form pb to the ACS for the
// live start st of state raw, as the start's provider finishes a
// sign-in: against the login's details as they are now (finishingLogin: the
// details in use, or for a test the waiting ones it started from) and the
// redirect address the start's request named the ACS from. A SAML answer is
// pre-scanned, its signature verified, its binding to the start's request,
// the audience, the destination, the recipient and its time conditions with
// 60 seconds of skew checked (login/saml). It answers the checked result for
// a person proved (ResultOK) or proved without the login's required value
// (ResultOtherTenant), each value copied and the whole at most
// pb.resultMax bytes; errLoginMismatch for a proof that does not hold or a
// result past that bound,
// errLoginCancelled for the provider's refusal of the start and
// errProviderUnavailable for no answer; a login or a test's details that
// cannot judge an answer now answer finishingLogin's refusal, and a server
// that cannot name its redirect address provider-not-ready.
func (h *handler) checkPostedAnswer(ctx context.Context, st metadb.LoginStart, raw string, pb *postBinding, answer string) (checkedAnswer, error) {
	fl, err := h.finishingLogin(ctx, st)
	if err != nil {
		return checkedAnswer{}, err
	}
	redirect, err := h.redirectURL(st.ProviderID)
	if err != nil {
		return checkedAnswer{}, providerNotReady(fl.p.Label)
	}
	ctx, cancel := context.WithTimeout(ctx, loginFinishTimeout)
	defer cancel()
	if h.answerCheckHook != nil {
		h.answerCheckHook()
	}
	idn, result := fl.prov.Finish(ctx, finishStart(raw, st, redirect, fl.tenants), url.Values{pb.answer: {answer}})
	switch result {
	case companylogin.ResultOK, companylogin.ResultOtherTenant:
		// Each value is copied, so the result holds no part of the
		// answer's decoded document.
		idn = displayed(idn)
		idn = companylogin.Identity{Subject: strings.Clone(idn.Subject), Tenant: strings.Clone(idn.Tenant),
			Email: strings.Clone(idn.Email), DisplayName: strings.Clone(idn.DisplayName)}
		checked := checkedAnswer{idn: idn, result: result, verifiedAt: fl.p.VerifiedAt}
		if checked.size() > pb.resultMax {
			return checkedAnswer{}, errLoginMismatch
		}
		return checked, nil
	case companylogin.ResultDenied:
		return checkedAnswer{}, errLoginCancelled
	case companylogin.ResultBadProof:
		return checkedAnswer{}, errLoginMismatch
	}
	return checkedAnswer{}, errProviderUnavailable
}

// callbackQuery is the callback's query without the answer field of any
// kind that answers by HTTP-POST, so such an answer reaches a provider only
// through the ACS's check.
func callbackQuery(r *http.Request) url.Values {
	vals := r.URL.Query()
	for _, k := range loginKinds {
		if k.postBinding != nil {
			vals.Del(k.postBinding.answer)
		}
	}
	return vals
}

// loginSPMetadata is GET /login/{id}/metadata, the service provider
// metadata a provider's app for the login id is created from (the kind's
// spMetadata), whether the login is on or not: its entity id, which is this
// address, and its ACS. An unknown login, one whose kind publishes no
// metadata, and a server that cannot host a login now (loginOrigin) are 404.
func (h *handler) loginSPMetadata(w http.ResponseWriter, r *http.Request) {
	p, err := h.db.LoginProvider(r.PathValue("id"))
	if err != nil && !errors.Is(err, metadb.ErrNoSuchProvider) {
		writeRefusal(w, err)
		return
	}
	var doc []byte
	if err == nil {
		if k, ok := kindOf(p.Kind); ok && k.spMetadata != nil {
			doc, err = k.spMetadata(h, p)
		}
	}
	if err != nil || doc == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(doc)
}
