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
// name as the callback shows them (displayed), and the outcome, ResultOK or
// ResultOtherTenant (a person proved without the login's required attribute
// value, whose refusal the callback words and audits). Nothing else of the
// answer is kept.
type checkedAnswer struct {
	idn    companylogin.Identity
	result companylogin.Result
}

// size is the bytes the result a holds, which the book charges for it: at
// most its kind's postBinding.resultMax (1,280 for SAML).
func (a checkedAnswer) size() int64 {
	return int64(len(a.idn.Subject) + len(a.idn.Tenant) + len(a.idn.Email) + len(a.idn.DisplayName))
}

// answerBook holds the checked results of the answers posted to the ACS, in
// memory only, each under a hash of its start's raw state (loginStartKey)
// for answerKept after its post, or until its start expires when that comes
// first: at most max bytes of them at once (checkedAnswer.size), and of
// those at most each key's share (answerShares) for the starts one address
// made, whoever posts the answers. One start takes one post ever: the first
// posted wins, and a post refused at its check, or a result that leaves
// unused (its time past), leaves a mark of the start, holding no bytes and
// charged nothing, until the start expires, so no later post for that start
// is checked or kept.
type answerBook struct {
	mu      sync.Mutex
	m       map[string]keptAnswer
	total   int64
	max     int64
	shares  answerShares
	charged map[string]int64 // bytes kept by charge key (answerShares.of)
}

// keptAnswer is one checked result (nil for a mark), when it leaves, when
// its start expires and where the start was made from.
type keptAnswer struct {
	answer  *checkedAnswer
	until   time.Time
	expires time.Time
	by      signInAddr
}

// newAnswerBook answers an empty book holding at most max bytes of results,
// and of those at most shares for one address's starts.
func newAnswerBook(max int64, shares answerShares) *answerBook {
	return &answerBook{m: map[string]keptAnswer{}, max: max, shares: shares, charged: map[string]int64{}}
}

// posted reports whether the start of state raw holds a result or a mark at
// now, after sweeping the book at now (sweep): a start that has taken its
// one post.
func (b *answerBook) posted(raw string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweep(now)
	_, ok := b.m[loginStartKey(raw)]
	return ok
}

// keep keeps answer for the start of state raw, made from by and expiring
// at expires, until answerKept after now or expires, whichever comes
// first, after sweeping the book at now (sweep); a nil answer keeps a mark
// until expires. A start that holds a result or a mark already is
// errAnswerKept; a result past the book's max, or past the share of any key
// of by, is errAnswersFull. Neither changes what is kept.
func (b *answerBook) keep(raw string, answer *checkedAnswer, by signInAddr, expires, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweep(now)
	k := loginStartKey(raw)
	if _, ok := b.m[k]; ok {
		return errAnswerKept
	}
	a := keptAnswer{answer: answer, until: expires, expires: expires, by: by}
	n := a.bytes()
	if b.total+n > b.max {
		return errAnswersFull
	}
	charges := b.shares.of(by)
	for _, c := range charges {
		if b.charged[c.key]+n > c.share {
			return errAnswersFull
		}
	}
	if until := now.Add(answerKept); answer != nil && until.Before(expires) {
		a.until = until
	}
	b.m[k] = a
	b.total += n
	for _, c := range charges {
		b.charged[c.key] += n
	}
	return nil
}

// bytes is what a is charged: its result's size, and nothing for a mark.
func (a keptAnswer) bytes() int64 {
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
			b.refund(a)
			a.answer = nil
			b.m[k] = a
		}
	}
}

// take removes the result kept for the start of state raw and answers it,
// ok false when none is kept, only a mark is, or its time is past at now.
func (b *answerBook) take(raw string, now time.Time) (checkedAnswer, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := loginStartKey(raw)
	a, ok := b.m[k]
	if !ok {
		return checkedAnswer{}, false
	}
	b.remove(k)
	if a.answer == nil || !now.Before(a.until) {
		return checkedAnswer{}, false
	}
	return *a.answer, true
}

// drop removes the result or mark kept for the start of state raw, if any.
func (b *answerBook) drop(raw string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.remove(loginStartKey(raw))
}

// remove removes the entry under k, if any, giving its bytes back (refund).
// Runs under b.mu.
func (b *answerBook) remove(k string) {
	a, ok := b.m[k]
	if !ok {
		return
	}
	b.refund(a)
	delete(b.m, k)
}

// refund takes the bytes of a's result off the total and off each key they
// were charged to, forgetting a key charged nothing. A mark has none. Runs
// under b.mu.
func (b *answerBook) refund(a keptAnswer) {
	n := a.bytes()
	if n == 0 {
		return
	}
	b.total -= n
	for _, c := range b.shares.of(a.by) {
		if b.charged[c.key] -= n; b.charged[c.key] <= 0 {
			delete(b.charged, c.key)
		}
	}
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
// and the start must have taken no post yet. Each of those refusals after
// the first two lands on the sign-in page with login-expired.
//
// Then the answer is checked for the start (checkPostedAnswer), once and
// before anything it says is used, logged or audited. An answer the check
// refuses keeps nothing and leaves a mark of its start, so the start takes no
// other post, and lands on the start's page (landingPage) with the code the
// callback gives that refusal: login-mismatch for a proof that does not hold,
// cancelled for the provider's refusal of the start, and provider-not-ready,
// provider-unavailable or login-expired when the login, or a test's waiting
// details, cannot judge it now. The start stays stored, holding its place on
// its address's caps until it expires. An answer that passes keeps only its
// checked result (checkedAnswer) for the hand-over (answerBook: answerKept,
// or until the start expires), and the browser is sent with a 303 to the
// login's callback with the state, which takes the start and the result
// together. A result past the book's room, or past the share of the address
// that made its start, lands on the sign-in page with error, which the page
// words as a try again, nothing kept. No answer sets a cookie or counts a
// guess: the state is rand.Text, about 130 random bits, and a provider's own
// sign-in from its portal, or an answer anyone else posts, must not lock an
// address out. The ACS reads no cookie and writes no audit entry.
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
	if err != nil || st.ProviderID != p.ID || h.postedAnswers.posted(state, now) {
		land()
		return
	}
	by, held := h.loginStarts.addrOf(state, now)
	if !held {
		by = unheldStart
	}
	checked, err := h.checkPostedAnswer(r.Context(), st, state, k.postBinding, answer)
	if err != nil {
		if h.postedAnswers.keep(state, nil, by, st.ExpiresAt, now) != nil {
			land()
			return
		}
		http.Redirect(w, r, webPath(loginPageAddress(landingPage(st.Purpose), err)), http.StatusSeeOther)
		return
	}
	switch err := h.postedAnswers.keep(state, &checked, by, st.ExpiresAt, now); {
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
	idn, result := fl.prov.Finish(ctx, companylogin.Start{State: raw, Nonce: st.Nonce, PKCEVerifier: st.PKCEVerifier,
		RedirectURL: redirect, Tenants: fl.tenants}, url.Values{pb.answer: {answer}})
	switch result {
	case companylogin.ResultOK, companylogin.ResultOtherTenant:
		// Each value is copied, so the result holds no part of the
		// answer's decoded document.
		idn = displayed(idn)
		idn = companylogin.Identity{Subject: strings.Clone(idn.Subject), Tenant: strings.Clone(idn.Tenant),
			Email: strings.Clone(idn.Email), DisplayName: strings.Clone(idn.DisplayName)}
		checked := checkedAnswer{idn: idn, result: result}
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
