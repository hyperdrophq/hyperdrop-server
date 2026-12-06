package api

import (
	"context"
	"log"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// The company login's message to a person added to a share (POST
// /api/shares/{id}/people with "slack"): who can be messaged, the text, and
// the bounds on how many messages go.

const (
	// shareMessageEvery is how soon the same person may be sent the same
	// share's link again.
	shareMessageEvery = time.Minute
	// shareMessagesMax is the most messages one add sends, unless the
	// handler names its own (handler.messagesPerAdd).
	shareMessagesMax = 20
	// shareMessagesHourly is the most messages one account's adds send in
	// an hour, unless the handler names its own (handler.messagesPerHour).
	shareMessagesHourly = 60
	// shareMessagesTimeout bounds the messages one add sends together.
	shareMessagesTimeout = 20 * time.Second
)

// The outcomes of the company login's message to a person added, as an add
// answers them: sent; the login refused or did not answer, or no login can
// send one; the person has no identity at the login; and not sent, for any
// other reason: the person already viewed the share before this grant (a
// grant the caller may not be told of), the add reached its count or time
// limit, the caller reached their hourly limit, or the person was sent this
// share's link within shareMessageEvery. The answer does not say which.
const (
	messageSent       = "sent"
	messageFailed     = "failed"
	messageNoIdentity = "no-identity"
	messageNotSent    = "not-sent"
)

// shareMessenger is the company login that sends a person added to a share
// its link: its record, its client, and the web client's origin the link
// is on.
type shareMessenger struct {
	login  metadb.LoginProvider
	client companylogin.Messenger
	base   string
}

// shareMessenger answers the first company login that is on and ready
// (loginRegistry.assemble with needOn) and sends messages
// (companylogin.Messenger), with the web client's origin (setupBase), or
// false when there is none or the web client is not served.
func (h *handler) shareMessenger(ctx context.Context) (shareMessenger, bool) {
	list, err := h.db.LoginProviders()
	if err != nil {
		log.Printf("people: reading the company logins: %v", err)
		return shareMessenger{}, false
	}
	for _, p := range list {
		if !p.Enabled {
			continue
		}
		_, roster, err := h.logins.assemble(ctx, p, needOn)
		if err != nil {
			continue
		}
		s, ok := roster.(companylogin.Messenger)
		if !ok {
			continue
		}
		base, err := h.setupBase()
		if err != nil {
			return shareMessenger{}, false
		}
		return shareMessenger{login: p, client: s, base: base}, true
	}
	return shareMessenger{}, false
}

// messageable answers, for each of the accounts names that the share
// messenger can reach, its subject at the messenger's login; nil when no
// login can send a message.
func (h *handler) messageable(ctx context.Context, names []string) map[string]string {
	if len(names) == 0 {
		return nil
	}
	m, ok := h.shareMessenger(ctx)
	if !ok {
		return nil
	}
	return h.subjectsAt(m.login.ID, names)
}

// subjectsAt answers the subject of each of the accounts names at the
// company login id, for those bound to it; an identity that cannot be
// read reaches nobody.
func (h *handler) subjectsAt(id string, names []string) map[string]string {
	ids, err := h.db.AccountIdentities(names...)
	if err != nil {
		log.Printf("people: reading identities: %v", err)
		return nil
	}
	out := map[string]string{}
	for name, list := range ids {
		for _, x := range list {
			if x.ProviderID == id {
				out[name] = x.Subject
				break
			}
		}
	}
	return out
}

// sharedMessage is the message a person added to a share is sent:
// "<actor> shared <share name> with you: <link>", the actor's and the
// share's names escaped so the login reads neither as markup, and the share's
// name, which its owner typed, set as inline code with any backtick in it
// made an apostrophe, so no address in it becomes a link in a message the
// company's own app sends.
func sharedMessage(actor, share, link string) string {
	return messageEscape(actor) + " shared `" + messageEscape(strings.ReplaceAll(share, "`", "'")) + "` with you: " + link
}

// messageEscaper escapes the three characters the company login reads as
// markup in a message's text.
var messageEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// messageEscape is s with messageEscaper applied.
func messageEscape(s string) string { return messageEscaper.Replace(s) }

// messageLimits answers the most messages one add sends and one account's
// adds send in an hour: the handler's own when it names them, else
// shareMessagesMax and shareMessagesHourly.
func (h *handler) messageLimits() (perAdd, perHour int) {
	perAdd, perHour = shareMessagesMax, shareMessagesHourly
	if h.messagesPerAdd > 0 {
		perAdd = h.messagesPerAdd
	}
	if h.messagesPerHour > 0 {
		perHour = h.messagesPerHour
	}
	return perAdd, perHour
}

// messageAdded sends each person out names as added, for whom the grant is
// their first way to view the share, the share's link through the share
// messenger, and answers in their result how it went (the message*
// outcomes): a group's members are not messaged, and nor is a person who
// already viewed the share. The sends run after the grants are stored and
// whether or not the caller is still there, one after another within
// shareMessagesTimeout, at most messageLimits' count per add and per
// account per hour; a person sent this share's link within
// shareMessageEvery is not sent it again, and only a message that will be
// sent counts toward the hour; a send that fails gives back its place in
// both; nothing is retried. Each send reads the pause on sharing with
// people just before it and, while paused, sends nothing (not-sent).
func (h *handler) messageAdded(ctx context.Context, v shareView, actor metadb.User, out []addResult) {
	var names []string
	for _, res := range out {
		if res.Kind == metadb.GrantUser && res.Status == metadb.GrantAdded {
			names = append(names, res.Name)
		}
	}
	if len(names) == 0 {
		return
	}
	m, ok := h.shareMessenger(ctx)
	var subjects map[string]string
	var text string
	if ok {
		subjects = h.subjectsAt(m.login.ID, names)
		ok = subjects != nil
		actorName := h.displayNameOf(actor.Username)
		if actorName == "" {
			actorName = actor.Username
		}
		text = sharedMessage(actorName, v.Name, m.base+"/app/shared/"+url.PathEscape(v.ID))
	}
	perAdd, perHour := h.messageLimits()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shareMessagesTimeout)
	defer cancel()
	sent := 0
	for i, res := range out {
		if res.Kind != metadb.GrantUser || res.Status != metadb.GrantAdded {
			continue
		}
		if !ok {
			out[i].Message = messageFailed
			continue
		}
		subject := subjects[res.Name]
		if subject == "" {
			out[i].Message = messageNoIdentity
			continue
		}
		if !res.firstView || sent >= perAdd || ctx.Err() != nil {
			out[i].Message = messageNotSent
			continue
		}
		if h.beforeShareMessage != nil {
			h.beforeShareMessage()
		}
		if h.sharingPausedNow() {
			out[i].Message = messageNotSent
			continue
		}
		now := time.Now()
		key := v.ID + "/" + res.Name
		if !h.shareMessagesSent.claim(key, now) {
			out[i].Message = messageNotSent
			continue
		}
		if !h.shareMessagesSent.claimHour(actor.Username, now, perHour) {
			h.shareMessagesSent.release(key, now)
			out[i].Message = messageNotSent
			continue
		}
		sent++
		if err := m.client.Message(ctx, subject, text); err != nil {
			log.Printf("share %s: the company login's message to a person added was not sent: %v", v.ID, err)
			h.shareMessagesSent.release(key, now)
			h.shareMessagesSent.releaseHour(actor.Username, now)
			out[i].Message = messageFailed
			continue
		}
		out[i].Message = messageSent
	}
}

// shareMessageBook remembers, in memory, when each person was last sent
// each share's link (key "<share id>/<username>"), so that within
// shareMessageEvery they are not sent it again, and the messages each
// account's adds asked for in the last hour. Its zero value is ready.
type shareMessageBook struct {
	mu    sync.Mutex
	at    map[string]time.Time
	asked map[string][]time.Time
}

// prune drops what is past both windows; b.mu is held.
func (b *shareMessageBook) prune(now time.Time) {
	for k, at := range b.at {
		if now.Sub(at) >= shareMessageEvery {
			delete(b.at, k)
		}
	}
	for k, list := range b.asked {
		keep := list[:0]
		for _, at := range list {
			if now.Sub(at) < time.Hour {
				keep = append(keep, at)
			}
		}
		if len(keep) == 0 {
			delete(b.asked, k)
		} else {
			b.asked[k] = keep
		}
	}
}

// claim reports whether key may be sent at now and, when it may, records
// the send.
func (b *shareMessageBook) claim(key string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.at == nil {
		b.at = map[string]time.Time{}
	}
	b.prune(now)
	if _, held := b.at[key]; held {
		return false
	}
	b.at[key] = now
	return true
}

// release gives back the claim claim recorded for key at at, for a send
// that did not go.
func (b *shareMessageBook) release(key string, at time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.at[key].Equal(at) {
		delete(b.at, key)
	}
}

// claimHour reports whether the account may send another message at now,
// at most limit in an hour, and when it may, counts it.
func (b *shareMessageBook) claimHour(account string, now time.Time, limit int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.asked == nil {
		b.asked = map[string][]time.Time{}
	}
	b.prune(now)
	if len(b.asked[account]) >= limit {
		return false
	}
	b.asked[account] = append(b.asked[account], now)
	return true
}

// releaseHour gives back the count claimHour recorded for the account at
// at, for a send that did not go.
func (b *shareMessageBook) releaseHour(account string, at time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	list := b.asked[account]
	if i := slices.IndexFunc(list, func(t time.Time) bool { return t.Equal(at) }); i >= 0 {
		b.asked[account] = slices.Delete(list, i, i+1)
	}
}
