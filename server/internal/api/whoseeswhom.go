package api

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"hyperdrop/server/internal/metadb"
)

const (
	// whoAnswerFor is how long the question's answer lives unspent.
	whoAnswerFor = 10 * time.Minute
	// whoAnswersPerUser and whoAnswersTotal bound the live answers of one
	// account and of the whole server; issue refuses past either.
	whoAnswersPerUser = 4
	whoAnswersTotal   = 64
)

// errTooManyWhoAnswers is issue's refusal past whoAnswersPerUser or
// whoAnswersTotal.
var errTooManyWhoAnswers = errors.New("too many answers to the question outstanding")

// whoAnswerBook keeps the answers to the question the second account's
// create asks (askWhoSeesWhom), in memory only. An answer is the create's
// one-time capability to set who sees whom to everyone without a second
// step-up: 32 random bytes, bound to the account and the token that made the
// create, valid for whoAnswerFor, gone after its first presentation whoever
// presents it. A restart forgets every answer.
type whoAnswerBook struct {
	mu      sync.Mutex
	m       map[string]whoAnswer
	perUser map[string]int // live answers per account, the bound's count
}

type whoAnswer struct {
	user, tokenID string
	until         time.Time
}

// issue mints an answer at now for user's token tokenID, answering
// errTooManyWhoAnswers when user already holds whoAnswersPerUser live
// answers or the server whoAnswersTotal.
func (b *whoAnswerBook) issue(user, tokenID string, now time.Time) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic("who sees whom answer: " + err.Error())
	}
	a := base64.RawURLEncoding.EncodeToString(raw)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m, b.perUser = map[string]whoAnswer{}, map[string]int{}
	}
	for k, v := range b.m {
		if !now.Before(v.until) {
			b.drop(k, v)
		}
	}
	if len(b.m) >= whoAnswersTotal || b.perUser[user] >= whoAnswersPerUser {
		return "", errTooManyWhoAnswers
	}
	b.m[a] = whoAnswer{user, tokenID, now.Add(whoAnswerFor)}
	b.perUser[user]++
	return a, nil
}

// spend consumes answer a and reports whether it was live and issued to
// user's token tokenID. An answer is gone after any spend, whether or not
// it matched.
func (b *whoAnswerBook) spend(a, user, tokenID string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.m[a]
	if !ok {
		return false
	}
	b.drop(a, v)
	return now.Before(v.until) && v.user == user && v.tokenID == tokenID
}

// drop deletes answer a, v; b.mu is held.
func (b *whoAnswerBook) drop(a string, v whoAnswer) {
	delete(b.m, a)
	if b.perUser[v.user]--; b.perUser[v.user] <= 0 {
		delete(b.perUser, v.user)
	}
}

// validWhoSeesWhom reports whether mode is one of the three modes.
func validWhoSeesWhom(mode string) bool {
	switch metadb.WhoSeesWhom(mode) {
	case metadb.WhoNobody, metadb.WhoGroup, metadb.WhoEveryone:
		return true
	}
	return false
}

// offerWhoAnswer adds the question to a create's answer out when the
// create asked it (metadb.CreateUser's asked): askWhoSeesWhom, and
// whoSeesWhomAnswer, the answer minted for the caller's token. With no
// calling token, or past the book's bounds, the answer is left out and the
// admin sets who sees whom through the settings and their step-up.
func (h *handler) offerWhoAnswer(out map[string]any, r *http.Request) {
	out["askWhoSeesWhom"] = true
	tok := h.callerToken(r)
	if tok.ID == "" {
		return
	}
	a, err := h.whoAnswers.issue(reqUser(r).Username, tok.ID, time.Now())
	if err != nil {
		log.Printf("users: the question's answer: %v", err)
		return
	}
	out["whoSeesWhomAnswer"] = a
}

// answerWhoSeesWhom is POST /api/server/who-sees-whom/answer: the question's
// Yes, which sets who sees whom to everyone with the answer the create
// carried in place of a step-up, and answers the settings document. An
// answer that is spent, expired, forgotten by a restart or presented by any
// other token is 404 not-found. The answer applies only while the setting
// still reads nobody (metadb.AnswerWhoSeesWhom): a mode chosen after the
// create is 409 who-sees-whom-changed, and the answer is spent either way.
func (h *handler) answerWhoSeesWhom(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Answer   string `json:"answer"`
		Everyone *bool  `json:"everyone"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
	if err == nil {
		err = decodeRequest(body, &in)
	}
	if err != nil || in.Everyone == nil || !*in.Everyone {
		writeInvalidBody(w, err, `expected {"answer": "<the create's whoSeesWhomAnswer>", "everyone": true}`)
		return
	}
	now := time.Now()
	if !h.whoAnswers.spend(in.Answer, reqUser(r).Username, h.callerToken(r).ID, now) {
		writeErrorCode(w, http.StatusNotFound, "not-found",
			"this answer is spent, expired or not this device's: set who sees whom in the server's settings")
		return
	}
	changed, err := h.db.AnswerWhoSeesWhom(now)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if !changed {
		writeErrorCode(w, http.StatusConflict, "who-sees-whom-changed",
			"Who people can share with was changed after this person was added. Change it in Team settings.")
		return
	}
	h.auditSetting(r, "whoSeesWhom", string(metadb.WhoNobody), string(metadb.WhoEveryone))
	writeJSON(w, http.StatusOK, h.settings())
}
