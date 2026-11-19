package api

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"hyperdrop/server/internal/login/slack"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

// Sharing with people, on a Teams server: whom a person may pick, who a
// share is shared with and the changes to that, and the share's history.
//
// Nothing here tells a caller about a person or group they do not see. The
// picker answers only those they see (metadb.People); an add names an
// unseen person or group exactly as one that does not exist, "not-found"
// after the same statement (metadb.PutGrants resolves every entry through
// VisiblePerson or SeesGroup); and a change or removal of an unseen grantee
// answers the same 404 body as a name that is no account
// (errNoSuchGrantee), after the same statements (metadb's
// editableGrantTx). The one place a caller sees names outside their groups
// is the people list of a share they view, which names whoever holds a
// grant on it: a grant outlives the two people sharing a group.

const (
	// peopleQueryMax is the most characters the picker's q holds.
	peopleQueryMax = 64
	// peopleAddMax is the most entries one add names.
	peopleAddMax = 50
	// historyPageMax is the most events, and the default number, one
	// history page answers.
	historyPageMax = 100
	// shareMessageEvery is how soon the same person may be sent the same
	// share's link again.
	shareMessageEvery = time.Minute
	// shareMessagesMax is the most messages one add sends.
	shareMessagesMax = 20
	// shareMessagesTimeout bounds the messages one add sends together.
	shareMessagesTimeout = 20 * time.Second
)

// The outcomes of the company login's message to a person added, as an add
// answers them: sent, the login refused or did not answer (or no login can
// send one), the person has no identity at the login, and not sent because
// the add reached its count or time limit first or the person was sent this
// share's link within shareMessageEvery.
const (
	messageSent       = "sent"
	messageFailed     = "failed"
	messageNoIdentity = "no-identity"
	messageNotSent    = "not-sent"
)

// groupIDRe is the shape of every group id but Everyone's.
var groupIDRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// errNoSuchGrantee is the one answer for a grantee a change or removal
// cannot name: no grant, a person or group the caller does not see, a name
// that is no account or group, and a name no account or group could hold.
var errNoSuchGrantee = refuse(http.StatusNotFound, "not-found", "There is no such person or group on this share.")

// errGranteeKind refuses a kind that is neither of the two.
var errGranteeKind = refuse(http.StatusBadRequest, "invalid", `a grantee's kind is "user" or "group"`)

// validKind reports whether kind is a grant's kind.
func validKind(kind string) bool { return kind == metadb.GrantUser || kind == metadb.GrantGroup }

// validGrantee reports whether name could be a grantee of the kind: a
// username, or a group id.
func validGrantee(kind, name string) bool {
	if kind == metadb.GrantUser {
		return metadb.ValidUsername(name)
	}
	return name == metadb.EveryoneID || groupIDRe.MatchString(name)
}

// personOut is one person the picker offers. Messageable says the company
// login that sends a share's link (shareMessenger) can reach them.
type personOut struct {
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Messageable bool   `json:"messageable,omitempty"`
}

// groupOut is one group the picker offers, with its member count.
type groupOut struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Members int    `json:"members"`
}

// searchPeople is GET /api/people?q=: the accounts the caller sees that can
// sign in, never the caller, whose username or display name starts with q,
// and the groups they may share with whose name does, ignoring case; at
// most 50 of each (metadb.People). An empty q answers the first 50 of each;
// a q past peopleQueryMax characters is 400 invalid →
// {"people": [{"username", "displayName", "messageable"?}], "groups": [{"id", "name", "members"}]}.
func (h *handler) searchPeople(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if utf8.RuneCountInString(q) > peopleQueryMax {
		writeErrorCode(w, http.StatusBadRequest, "invalid", "a search is at most "+strconv.Itoa(peopleQueryMax)+" characters")
		return
	}
	people, groups, err := h.db.People(reqUser(r), q, 0)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	names := make([]string, len(people))
	for i, p := range people {
		names[i] = p.Username
	}
	reach := h.messageable(names)
	out := struct {
		People []personOut `json:"people"`
		Groups []groupOut  `json:"groups"`
	}{People: []personOut{}, Groups: []groupOut{}}
	for _, p := range people {
		out.People = append(out.People, personOut{Username: p.Username, DisplayName: p.DisplayName, Messageable: reach[p.Username] != ""})
	}
	for _, g := range groups {
		out.Groups = append(out.Groups, groupOut{ID: g.ID, Name: g.Name, Members: g.Members})
	}
	writeJSON(w, http.StatusOK, out)
}

// ownerOut is a share's owner in its people list.
type ownerOut struct {
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
}

// personRow is one grant in a share's people list: the kind, the username or
// group id and the display name (the account's company login name, "" for
// none, or the group's name) for everyone who views the share; the
// switches, who added the grant and when, whether the caller may change it,
// a group's member count and the groups whose grants reach the same person
// too only for the owner and a person holding Share with others.
type personRow struct {
	Kind        string     `json:"kind"`
	Name        string     `json:"name"`
	DisplayName string     `json:"displayName"`
	Members     *int       `json:"members,omitempty"`
	Add         *bool      `json:"add,omitempty"`
	Edit        *bool      `json:"edit,omitempty"`
	Delete      *bool      `json:"delete,omitempty"`
	Share       *bool      `json:"share,omitempty"`
	GrantedBy   string     `json:"grantedBy,omitempty"`
	GrantedAt   *time.Time `json:"grantedAt,omitempty"`
	CanChange   *bool      `json:"canChange,omitempty"`
	AlsoThrough []string   `json:"alsoThrough,omitempty"`
}

// personRows answers grants on v as the caller holding a sees them
// (personRow): a person with View alone sees who has the share; its owner,
// and a person holding Share with others, see each grant whole, with
// canChange true where the caller is the owner or added the grant.
func (h *handler) personRows(v shareView, a shareAccess, grants []metadb.Grant) ([]personRow, error) {
	rows := make([]personRow, 0, len(grants))
	manage := a.has(rightShare)
	var also map[string][]string
	var members map[string]int
	if manage && len(grants) > 0 {
		var err error
		if also, err = h.db.AlsoThrough(v.ID); err != nil {
			return nil, err
		}
		if slices.ContainsFunc(grants, func(g metadb.Grant) bool { return g.Kind == metadb.GrantGroup }) {
			all, err := h.db.Groups()
			if err != nil {
				return nil, err
			}
			members = make(map[string]int, len(all))
			for _, x := range all {
				members[x.ID] = x.Members
			}
		}
	}
	for _, g := range grants {
		row := personRow{Kind: g.Kind, Name: g.Name, DisplayName: g.DisplayName}
		if manage {
			r := g.Rights
			at := g.GrantedAt
			change := a.Owner || g.GrantedBy == a.Caller.Username
			row.Add, row.Edit, row.Delete, row.Share = &r.Add, &r.Edit, &r.Delete, &r.Share
			row.GrantedBy, row.GrantedAt, row.CanChange = g.GrantedBy, &at, &change
			if g.Kind == metadb.GrantGroup {
				n := members[g.Name]
				row.Members = &n
			} else {
				row.AlsoThrough = also[g.Name]
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// displayNameOf is the display name of the account's company login
// identity, "" when it has none or it cannot be read.
func (h *handler) displayNameOf(username string) string {
	id, err := h.db.IdentityOf(username)
	if err != nil {
		if !errors.Is(err, metadb.ErrNoSuchIdentity) {
			log.Printf("people: reading %s's display name: %v", username, err)
		}
		return ""
	}
	return id.DisplayName
}

// sharePeople is GET /api/shares/{id}/people (View): the share's owner and
// every grant on it, oldest first, as the caller sees them (personRows),
// and for its owner or a person holding Share with others, the label of the
// company login an add can send the link through (shareMessenger), when one
// can → {"owner": {"username", "displayName"}, "people": [...], "messageVia"?}.
func (h *handler) sharePeople(w http.ResponseWriter, r *http.Request) {
	v, a, ok := h.shareForReq(w, r, rightView, h.viewMeta)
	if !ok {
		return
	}
	grants, err := h.db.Grants(v.ID)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	rows, err := h.personRows(v, a, grants)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := map[string]any{
		"owner":  ownerOut{Username: v.Owner, DisplayName: h.displayNameOf(v.Owner)},
		"people": rows,
	}
	if a.has(rightShare) {
		if m, ok := h.shareMessenger(); ok {
			out["messageVia"] = providerName(m.login)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// addResult is what an add did with one entry; Message is the company
// login's message, answered only for a person added while the add asked
// for it.
type addResult struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

// addPeople is POST /api/shares/{id}/people (Share with others):
// {"people": [{"kind", "name", "add", "edit", "delete", "share"}], "notify",
// "slack"} adds or updates each entry's grant in one transaction
// (metadb.PutGrants): 1 to 50 entries, each kind "user" or "group" (400
// invalid otherwise), switches no wider than the caller's own unless they
// own the share, and only grants they added for anyone but the owner (403
// not-allowed, nothing written). "notify" (absent: true) owes each person
// the grant newly reaches a notice in their HyperDrop apps. With "slack",
// once the grants are stored, each person added is sent the share's link
// through the company login (messageAdded); a message that does not go
// leaves the grant as stored. A Receive Inbox is 409 not-allowed →
// {"results": [{"kind", "name", "status", "message"?}]}, status one of
// added, updated, not-found (a name that is no account or group, or one the
// caller does not see), owner, self.
func (h *handler) addPeople(w http.ResponseWriter, r *http.Request) {
	var req struct {
		People []struct {
			Kind   string `json:"kind"`
			Name   string `json:"name"`
			Add    bool   `json:"add"`
			Edit   bool   `json:"edit"`
			Delete bool   `json:"delete"`
			Share  bool   `json:"share"`
		} `json:"people"`
		Notify *bool `json:"notify"`
		Slack  bool  `json:"slack"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err == nil {
		err = decodeRequest(body, &req)
	}
	if err != nil {
		writeErrorCode(w, http.StatusBadRequest, "invalid", badJSONMessage(err))
		return
	}
	if len(req.People) == 0 || len(req.People) > peopleAddMax {
		writeErrorCode(w, http.StatusBadRequest, "invalid", `expected {"people": [{"kind": "user" or "group", "name", "add", "edit", "delete", "share"}, ...], "notify", "slack"}, 1 to `+
			strconv.Itoa(peopleAddMax)+` people`)
		return
	}
	in := make([]metadb.GrantInput, len(req.People))
	for i, e := range req.People {
		if !validKind(e.Kind) {
			writeRefusal(w, errGranteeKind)
			return
		}
		in[i] = metadb.GrantInput{Kind: e.Kind, Name: e.Name,
			Rights: metadb.Rights{Add: e.Add, Edit: e.Edit, Delete: e.Delete, Share: e.Share}}
	}
	v, a, ok := h.shareForReq(w, r, rightShare, h.viewMeta)
	if !ok {
		return
	}
	// The route sends the company login's message itself (messageAdded),
	// so the notices it owes ask for none.
	_, _, results, err := h.db.PutGrants(v.ID, in, metadb.GrantOpts{By: a.Caller.Username, Notify: req.Notify == nil || *req.Notify})
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := make([]addResult, len(results))
	for i, res := range results {
		out[i] = addResult{Kind: res.Kind, Name: res.Name, Status: res.Outcome}
	}
	if req.Slack {
		h.messageAdded(r.Context(), v, a.Caller, out)
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": out})
}

// shareMessenger is the company login that sends a person added to a share
// its link: its record, its client, and the web client's origin the link
// is on.
type shareMessenger struct {
	login  metadb.LoginProvider
	client *slack.Slack
	base   string
}

// shareMessenger answers the first company login of kind slack that is on
// and ready (loginRegistry.provider), with the web client's origin
// (setupBase), or false when there is none or the web client is not served.
func (h *handler) shareMessenger() (shareMessenger, bool) {
	list, err := h.db.LoginProviders()
	if err != nil {
		log.Printf("people: reading the company logins: %v", err)
		return shareMessenger{}, false
	}
	for _, p := range list {
		if p.Kind != "slack" || !p.Enabled {
			continue
		}
		prov, _, rec, err := h.logins.provider(p.ID)
		if err != nil {
			continue
		}
		s, ok := prov.(*slack.Slack)
		if !ok {
			continue
		}
		base, err := h.setupBase()
		if err != nil {
			return shareMessenger{}, false
		}
		return shareMessenger{login: rec, client: s, base: base}, true
	}
	return shareMessenger{}, false
}

// messageable answers, for each of the accounts names that the share
// messenger can reach, its subject at the messenger's login; nil when no
// login can send a message.
func (h *handler) messageable(names []string) map[string]string {
	if len(names) == 0 {
		return nil
	}
	m, ok := h.shareMessenger()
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
// `<actor> shared “<share name>” with you: <link>`, the actor's and the
// share's names escaped so the login reads neither as markup.
func sharedMessage(actor, share, link string) string {
	return messageEscape(actor) + " shared “" + messageEscape(share) + "” with you: " + link
}

// messageEscape escapes the three characters the company login reads as
// markup in a message's text.
func messageEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// messageAdded sends each person out names as added the share's link
// through the share messenger and answers in their result how it went
// (the message* outcomes): a group's members are not messaged. The sends
// run after the grants are stored and whether or not the caller is still
// there, one after another within shareMessagesTimeout, at most
// shareMessagesMax of them; a person sent this share's link within
// shareMessageEvery is not sent it again; nothing is retried.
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
	m, ok := h.shareMessenger()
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
		if sent >= shareMessagesMax || ctx.Err() != nil {
			out[i].Message = messageNotSent
			continue
		}
		key, now := v.ID+"/"+res.Name, time.Now()
		if !h.shareMessages.claim(key, now) {
			out[i].Message = messageNotSent
			continue
		}
		sent++
		if err := m.client.Message(ctx, subject, text); err != nil {
			log.Printf("share %s: the company login's message to a person added was not sent: %v", v.ID, err)
			h.shareMessages.release(key, now)
			out[i].Message = messageFailed
			continue
		}
		out[i].Message = messageSent
	}
}

// shareMessageBook remembers, in memory, when each person was last sent
// each share's link (key "<share id>/<username>"), so that within
// shareMessageEvery they are not sent it again. Its zero value is ready.
type shareMessageBook struct {
	mu sync.Mutex
	at map[string]time.Time
}

// claim reports whether key may be sent at now and, when it may, records
// the send; entries older than shareMessageEvery are dropped as it goes.
func (b *shareMessageBook) claim(key string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.at == nil {
		b.at = map[string]time.Time{}
	}
	for k, at := range b.at {
		if now.Sub(at) >= shareMessageEvery {
			delete(b.at, k)
		}
	}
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

// granteeOf answers the {kind} and {name} of a people route, refusing a
// kind that is neither of the two with 400 invalid. ok=false means the
// response has been written.
func granteeOf(w http.ResponseWriter, r *http.Request) (kind, name string, ok bool) {
	kind, name = r.PathValue("kind"), r.PathValue("name")
	if !validKind(kind) {
		writeRefusal(w, errGranteeKind)
		return "", "", false
	}
	return kind, name, true
}

// grantRefusal is how a change or removal answers err: a grant it cannot
// name is errNoSuchGrantee, anything else as itself.
func grantRefusal(w http.ResponseWriter, err error) {
	if errors.Is(err, metadb.ErrNotFound) {
		err = errNoSuchGrantee
	}
	writeRefusal(w, err)
}

// changePerson is PATCH /api/shares/{id}/people/{kind}/{name} (Share with
// others): {"add", "edit", "delete", "share"}, each optional, sets the
// switches named on the grant and keeps the others (metadb.PatchGrant). A
// caller other than the owner changes only a grant they added and leaves no
// switch beyond their own (403 not-allowed). A grant the caller cannot name
// is errNoSuchGrantee; a name that could not be an account or group is
// answered so before any query names it → the grant's personRow.
func (h *handler) changePerson(w http.ResponseWriter, r *http.Request) {
	kind, name, ok := granteeOf(w, r)
	if !ok {
		return
	}
	var req struct {
		Add    *bool `json:"add"`
		Edit   *bool `json:"edit"`
		Delete *bool `json:"delete"`
		Share  *bool `json:"share"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
	if err == nil {
		err = decodeRequest(body, &req)
	}
	if err != nil {
		writeErrorCode(w, http.StatusBadRequest, "invalid", badJSONMessage(err))
		return
	}
	v, a, ok := h.shareForReq(w, r, rightShare, h.viewMeta)
	if !ok {
		return
	}
	if !validGrantee(kind, name) {
		writeRefusal(w, errNoSuchGrantee)
		return
	}
	g, err := h.db.PatchGrant(v.ID, kind, name,
		metadb.RightsPatch{Add: req.Add, Edit: req.Edit, Delete: req.Delete, Share: req.Share}, a.Caller.Username, time.Now())
	if err != nil {
		grantRefusal(w, err)
		return
	}
	rows, err := h.personRows(v, a, []metadb.Grant{g})
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rows[0])
}

// removePerson is DELETE /api/shares/{id}/people/{kind}/{name} (Share with
// others): the grant is gone (metadb.RemoveGrant). A caller other than the
// owner removes only a grant they added (403 not-allowed); a grant the
// caller cannot name is errNoSuchGrantee, as for changePerson → 204.
func (h *handler) removePerson(w http.ResponseWriter, r *http.Request) {
	kind, name, ok := granteeOf(w, r)
	if !ok {
		return
	}
	v, a, ok := h.shareForReq(w, r, rightShare, h.viewMeta)
	if !ok {
		return
	}
	if !validGrantee(kind, name) {
		writeRefusal(w, errNoSuchGrantee)
		return
	}
	if err := h.db.RemoveGrant(v.ID, kind, name, a.Caller.Username, time.Now()); err != nil {
		grantRefusal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// eventOut is one line of a share's history.
type eventOut struct {
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Detail string    `json:"detail"`
}

// shareHistory is GET /api/shares/{id}/history?before=&limit=: the share's
// events, newest first, for its owner and for an administrator, who reads
// any share's (an id naming no share is 404); anyone else who views the
// share is 403 not-allowed and anyone who does not 404, as on every share
// route. limit is 1 to 100 (default 100); before is the "next" of the page
// before, the events older than it → {"events": [{"at", "actor", "action",
// "detail"}], "next"?}, "next" present when older events remain.
func (h *handler) shareHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, before := historyPageMax, int64(0)
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > historyPageMax {
			writeErrorCode(w, http.StatusBadRequest, "invalid", "limit is 1 to "+strconv.Itoa(historyPageMax))
			return
		}
		limit = n
	}
	if s := q.Get("before"); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 1 {
			writeErrorCode(w, http.StatusBadRequest, "invalid", `before is the "next" of the page before`)
			return
		}
		before = n
	}
	u, id := reqUser(r), r.PathValue("id")
	var v shareView
	var err error
	switch {
	case !u.IsAdmin():
		v, _, err = h.shareFor(id, u, rightOwner, h.viewMeta)
	case !shareid.ValidID(id):
		err = metadb.ErrNotFound
	default:
		v, err = h.viewMeta(id)
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	events, err := h.db.ShareEvents(v.ID, before, limit+1)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := struct {
		Events []eventOut `json:"events"`
		Next   int64      `json:"next,omitempty"`
	}{Events: []eventOut{}}
	for i, e := range events {
		if i == limit {
			out.Next = events[limit-1].Seq
			break
		}
		out.Events = append(out.Events, eventOut{At: e.At, Actor: e.Actor, Action: e.Action, Detail: e.Detail})
	}
	writeJSON(w, http.StatusOK, out)
}
