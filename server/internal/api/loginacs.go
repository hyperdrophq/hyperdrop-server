package api

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"hyperdrop/server/internal/metadb"
)

// The way a provider that answers by HTTP-POST (a kind with a postBinding,
// SAML's) hands its answer over. The provider's page posts the answer and
// the start's state to POST /login/{id}/acs, a navigation that carries no
// cookie this server could rely on, so the ACS reads none: it keeps the
// posted answer in memory under the live start its state names
// (answerBook) and sends the browser on to GET /login/{id}/callback?state=,
// which carries the sign-in cookie as every kind's callback does. The
// callback takes the start and its kept answer together, once. GET
// /login/{id}/metadata serves the service provider's metadata a provider's
// app is created from.

const (
	// postedFormMax bounds the form a provider posts to the ACS, in bytes.
	postedFormMax = 256 << 10
	// postedAnswersMax bounds the bytes of every answer the ACS keeps at
	// once.
	postedAnswersMax = 16 << 20
	// relayStateMax bounds the posted state, in bytes: a start's state is
	// rand.Text, 26 characters.
	relayStateMax = 80
)

var (
	errAnswerKept  = errors.New("an answer is kept for this start already")
	errAnswersFull = errors.New("the server holds as many answers as it takes")
	// errPostedForm is a posted form parsePostedForm refuses.
	errPostedForm = errors.New("the posted form is not a provider's answer")
)

// answerBook holds the answers posted to the ACS, in memory only, each under
// a hash of its start's raw state (loginStartKey) until the start expires,
// and at most max bytes of them at once. One start keeps one answer: the
// first posted wins.
type answerBook struct {
	mu    sync.Mutex
	m     map[string]keptAnswer
	total int64
	max   int64
}

// keptAnswer is one posted answer and when its start expires.
type keptAnswer struct {
	answer []byte
	until  time.Time
}

// newAnswerBook answers an empty book holding at most max bytes of answers.
func newAnswerBook(max int64) *answerBook {
	return &answerBook{m: map[string]keptAnswer{}, max: max}
}

// keep keeps answer for the start of state raw until until, after dropping
// every answer whose start has expired at now. A start that keeps one
// already is errAnswerKept, and an answer the book has no room for
// errAnswersFull; neither changes what is kept.
func (b *answerBook) keep(raw string, answer []byte, until, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, a := range b.m {
		if !now.Before(a.until) {
			b.remove(k)
		}
	}
	k := loginStartKey(raw)
	if _, ok := b.m[k]; ok {
		return errAnswerKept
	}
	if b.total+int64(len(answer)) > b.max {
		return errAnswersFull
	}
	b.m[k] = keptAnswer{answer: answer, until: until}
	b.total += int64(len(answer))
	return nil
}

// take removes the answer kept for the start of state raw and answers it,
// ok false when none is kept or its start has expired at now.
func (b *answerBook) take(raw string, now time.Time) ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := loginStartKey(raw)
	a, ok := b.m[k]
	if !ok {
		return nil, false
	}
	b.remove(k)
	if !now.Before(a.until) {
		return nil, false
	}
	return a.answer, true
}

// drop removes the answer kept for the start of state raw, if any.
func (b *answerBook) drop(raw string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.remove(loginStartKey(raw))
}

// remove removes the answer under k, if any, and its bytes from the total.
// Runs under b.mu.
func (b *answerBook) remove(k string) {
	if a, ok := b.m[k]; ok {
		b.total -= int64(len(a.answer))
		delete(b.m, k)
	}
}

// parsePostedForm reads a provider's form body (application/x-www-form-
// urlencoded) and answers the values of its answerField and stateField. Each
// must be there exactly once, the answer not empty and the state at most
// relayStateMax bytes; any other field is ignored, its value never decoded.
// A field name or a value of the two that does not decode is refused.
// Every refusal is errPostedForm.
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
		if err != nil {
			return "", "", errPostedForm
		}
		if key != answerField && key != stateField {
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
	if answers != 1 || states != 1 || answer == "" || len(state) > relayStateMax {
		return "", "", errPostedForm
	}
	return answer, state, nil
}

// loginACS is POST /login/{id}/acs, where the provider of a login whose kind
// answers by HTTP-POST (postBinding) posts its answer and the start's state.
// In order: the request must be a page being opened (aNavigation) and not
// one this server's own pages make (fromTheProvider; 400); the caller's
// address must not be held back on the callback lockout; the body must be a
// form of at most postedFormMax bytes (application/x-www-form-urlencoded)
// holding the kind's two fields (parsePostedForm); its state must name a
// live start (metadb.LiveLoginStart: not parked, not expired) of this
// route's login; and no answer may be kept for that start yet. Then the
// answer is kept until the start expires and the browser is sent with a 303
// to the login's callback with the state, which takes the start and the
// answer together. Every refusal after the first two lands on the sign-in
// page with login-expired, sets no cookie and counts no guess: the state is
// 256 random bits, and a provider's own sign-in from its portal (which names
// no start) must not lock an address out. A book with no room for the answer
// is 503 with Retry-After. The ACS reads no cookie and writes no audit entry.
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
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/x-www-form-urlencoded" {
		land()
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, postedFormMax))
	if err != nil {
		land()
		return
	}
	id := r.PathValue("id")
	p, err := h.db.LoginProvider(id)
	if err != nil {
		land()
		return
	}
	k, ok := kindOf(p.Kind)
	if !ok || k.postBinding == nil {
		land()
		return
	}
	answer, state, err := parsePostedForm(body, k.postBinding.answer, k.postBinding.state)
	if err != nil {
		land()
		return
	}
	st, err := h.db.LiveLoginStart(state, now)
	if err != nil || st.ProviderID != p.ID {
		land()
		return
	}
	switch err := h.postedAnswers.keep(state, []byte(answer), st.ExpiresAt, now); {
	case errors.Is(err, errAnswersFull):
		w.Header().Set("Retry-After", "10")
		writeRefusal(w, &refusal{status: http.StatusServiceUnavailable,
			msg: "the server is holding too many sign-ins in flight, try again shortly"})
		return
	case err != nil:
		land()
		return
	}
	http.Redirect(w, r, "/login/"+url.PathEscape(p.ID)+"/callback?"+url.Values{"state": {state}}.Encode(), http.StatusSeeOther)
}

// callbackValues answers the values the callback hands the provider of the
// login p for the start of state raw: the callback's query without the
// answer field of any kind that answers by HTTP-POST, so such an answer
// reaches a provider only as the ACS kept it. When p's kind answers so, the
// answer kept for the start is taken and set in that field; ok is false
// when none is kept.
func (h *handler) callbackValues(r *http.Request, p metadb.LoginProvider, raw string, now time.Time) (url.Values, bool) {
	vals := r.URL.Query()
	for _, k := range loginKinds {
		if k.postBinding != nil {
			vals.Del(k.postBinding.answer)
		}
	}
	k, ok := kindOf(p.Kind)
	if !ok || k.postBinding == nil {
		return vals, true
	}
	answer, ok := h.postedAnswers.take(raw, now)
	if !ok {
		return nil, false
	}
	vals.Set(k.postBinding.answer, string(answer))
	return vals, true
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
