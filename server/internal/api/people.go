package api

import (
	"errors"
	"io"
	"log"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

// Sharing with people: whom a person may pick, who a share is shared with
// and the changes to that, and the share's history.
//
// Nothing here tells a caller about a person or group they do not see. The
// picker answers only those they see (metadb.People); an add names an
// unseen person or group exactly as one that does not exist, "not-found"
// after the same statement (metadb.PutGrants resolves every entry through
// VisiblePerson or seesGroupTx); a change or removal of an unseen grantee on
// a grant someone else added answers the same 404 body as a name that is
// no account (errNoSuchGrantee), after the same statements (metadb's
// editableGrantTx); and a share's people list names to anyone but its owner
// only the grants the caller could name anyway, counting the rest
// (personRows).
// The owner is told of every grant on their share: a grant outlives the two
// people sharing a group.

const (
	// peopleQueryMax is the most characters the picker's q holds.
	peopleQueryMax = 64
	// peopleAddMax is the most entries one add names.
	peopleAddMax = 50
	// historyPageMax is the most events, and the default number, one
	// history page answers.
	historyPageMax = 100
)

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
	return validGroupID(name)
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
	ID          string `json:"id"`
	Name        string `json:"name"`
	MemberCount int    `json:"memberCount"`
}

// searchPeople is GET /api/people?q=: the accounts the caller sees that can
// sign in, never the caller, whose username starts with q or whose name has
// a word that does, and the groups they may share with whose name starts
// with q, ignoring case, q taken in NFC; at most 50 of each (metadb.People).
// An empty q answers the first 50 of each;
// a q past peopleQueryMax characters is 400 invalid →
// {"people": [{"username", "displayName", "messageable"?}], "groups": [{"id", "name", "memberCount"}]}.
func (h *handler) searchPeople(w http.ResponseWriter, r *http.Request) {
	q := norm.NFC.String(r.URL.Query().Get("q"))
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
	reach := h.messageable(r.Context(), names)
	out := struct {
		People []personOut `json:"people"`
		Groups []groupOut  `json:"groups"`
	}{People: []personOut{}, Groups: []groupOut{}}
	for _, p := range people {
		out.People = append(out.People, personOut{Username: p.Username, DisplayName: p.DisplayName, Messageable: reach[p.Username] != ""})
	}
	for _, g := range groups {
		out.Groups = append(out.Groups, groupOut{ID: g.ID, Name: g.Name, MemberCount: g.Members})
	}
	writeJSON(w, http.StatusOK, out)
}

// ownerOut is a share's owner in its people list.
type ownerOut struct {
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
}

// personRow is one grant in a share's people list (personRows).
type personRow struct {
	Kind        string     `json:"kind"`
	Name        string     `json:"name"`
	DisplayName string     `json:"displayName"`
	MemberCount *int       `json:"memberCount,omitempty"`
	Add         *bool      `json:"add,omitempty"`
	Edit        *bool      `json:"edit,omitempty"`
	Share       *bool      `json:"share,omitempty"`
	GrantedBy   string     `json:"grantedBy,omitempty"`
	GrantedAt   *time.Time `json:"grantedAt,omitempty"`
	CanChange   *bool      `json:"canChange,omitempty"`
	AlsoThrough []string   `json:"alsoThrough,omitempty"`
}

// personRows answers the grants on v the caller holding a may be told of, as
// they may see them, and how many others there are.
//
// The owner is told of every grant, each whole. Anyone else is told of a
// grant only when it names them, names a person they see or a group they may
// name by who sees whom (metadb.SeenAmong; an administrator: anyone and any
// group), or was added by them; every other grant is only counted. A person
// is named whether or not their account can sign in: people who see each
// other already know each other, and a suspended person's grant is one an
// owner or a sharer needs to see and take away. The picker differs on purpose
// and leaves out accounts that cannot sign in, since nothing can be granted
// to them. A row carries the kind, the username or group id and the display
// name (the account's name: the company login's when it gives one, else the
// one an administrator set, "" for none; or the group's name). For the owner
// and a person holding Share with others it also carries the switches, when
// the grant was added and by whom (the granter named only when they are the
// caller, the owner or a person the caller sees), canChange (the caller is
// the owner or added the grant, which is what the change and remove routes
// allow), a group's member count, and a person's alsoThrough: the share's
// group grants that reach them too, for anyone but the owner only the groups
// the caller may name.
func (h *handler) personRows(v shareView, a shareAccess, grants []metadb.Grant) (rows []personRow, others int, err error) {
	rows = make([]personRow, 0, len(grants))
	me := a.Caller.Username
	manage := a.has(rightShare)
	var seenUser, seenGroup map[string]bool
	if !a.Owner && len(grants) > 0 {
		var users, groups []string
		for _, g := range grants {
			if g.Kind == metadb.GrantGroup {
				groups = append(groups, g.Name)
			} else {
				users = append(users, g.Name)
			}
			users = append(users, g.GrantedBy)
		}
		slices.Sort(users)
		if seenUser, seenGroup, err = h.db.SeenAmong(a.Caller, slices.Compact(users), groups); err != nil {
			return nil, 0, err
		}
	}
	named := func(g metadb.Grant) bool {
		switch {
		case a.Owner, g.GrantedBy == me:
			return true
		case g.Kind == metadb.GrantGroup:
			return seenGroup[g.Name]
		}
		return g.Name == me || seenUser[g.Name]
	}
	var also map[string][]metadb.GroupRef
	if manage && len(grants) > 0 {
		if also, err = h.db.AlsoThrough(v.ID); err != nil {
			return nil, 0, err
		}
	}
	for _, g := range grants {
		if !named(g) {
			others++
			continue
		}
		row := personRow{Kind: g.Kind, Name: g.Name, DisplayName: g.DisplayName}
		if manage {
			r := g.Rights
			at := g.GrantedAt
			change := a.Owner || g.GrantedBy == me
			row.Add, row.Edit, row.Share = &r.Add, &r.Edit, &r.Share
			row.GrantedAt, row.CanChange = &at, &change
			if granterNamed(g.GrantedBy, me, v.Owner, seenUser) {
				row.GrantedBy = g.GrantedBy
			}
			if g.Kind == metadb.GrantGroup {
				n := g.Members()
				row.MemberCount = &n
			}
			for _, x := range also[g.Name] {
				if g.Kind == metadb.GrantUser && (a.Owner || seenGroup[x.ID]) {
					row.AlsoThrough = append(row.AlsoThrough, x.Name)
				}
			}
		}
		rows = append(rows, row)
	}
	return rows, others, nil
}

// granterNamed reports whether the caller may be told that granter added a
// grant on a share owner owns: always when the caller is the owner, else
// when the granter is the caller, the owner, or a person the caller sees
// (seen, metadb.SeenAmong's answer for the caller). The people list and
// Shared with me both name a granter by it.
func granterNamed(granter, caller, owner string, seen map[string]bool) bool {
	return caller == owner || granter == caller || granter == owner || seen[granter]
}

// displayNameOf is the name of the account: its company login's, else the
// one an administrator gave it, "" when it has none or it cannot be read.
func (h *handler) displayNameOf(username string) string {
	name, err := h.db.DisplayNameOf(username)
	if err != nil {
		log.Printf("people: reading %s's display name: %v", username, err)
		return ""
	}
	return name
}

// sharePeople is GET /api/shares/{id}/people (View): the share's owner,
// shown to anyone who views the share, the grants on it the caller may be
// told of, oldest first, and how many others there are (personRows), and
// for its owner or a person holding Share with others, the label of the
// company login an add can send the link through (shareMessenger), when one
// can → {"owner": {"username", "displayName"}, "people": [...], "others"?,
// "messageVia"?}.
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
	rows, others, err := h.personRows(v, a, grants)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := map[string]any{
		"owner":  ownerOut{Username: v.Owner, DisplayName: h.displayNameOf(v.Owner)},
		"people": rows,
	}
	if others > 0 {
		out["others"] = others
	}
	if a.has(rightShare) {
		if m, ok := h.shareMessenger(r.Context()); ok {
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
	// firstView is metadb.GrantResult's FirstView.
	firstView bool
}

// addPeople is POST /api/shares/{id}/people (Share with others):
// {"people": [{"kind", "name", "add", "edit", "share"}], "notify",
// "slack"} adds or updates each entry's grant in one transaction
// (metadb.PutGrants): 1 to 50 entries, each kind "user" or "group" (400
// invalid otherwise), "edit" storing "add" with it, switches no wider than
// the caller's own unless they own the share, and only grants they added
// for anyone but the owner (403 not-allowed, nothing written). "notify" (absent: true) owes each person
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
			Kind  string `json:"kind"`
			Name  string `json:"name"`
			Add   bool   `json:"add"`
			Edit  bool   `json:"edit"`
			Share bool   `json:"share"`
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
		writeErrorCode(w, http.StatusBadRequest, "invalid", `expected {"people": [{"kind": "user" or "group", "name", "add", "edit", "share"}, ...], "notify", "slack"}, 1 to `+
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
			Rights: metadb.Rights{Add: e.Add, Edit: e.Edit, Share: e.Share}}
	}
	v, a, ok := h.shareForReq(w, r, rightShare, h.viewMeta)
	if !ok {
		return
	}
	// The route sends the company login's message itself (messageAdded),
	// so the notices it owes ask for none.
	// Past the account's hourly number of adds that owe notices, the add
	// goes on and owes none.
	notify := req.Notify == nil || *req.Notify
	if notify {
		limit := noticeAddsHourly
		if h.noticeAddsPerHour > 0 {
			limit = h.noticeAddsPerHour
		}
		notify = h.noticeAdds.claim(a.Caller.Username, time.Now(), limit)
	}
	_, _, results, err := h.db.PutGrants(v.ID, in, metadb.GrantOpts{By: a.Caller.Username, Notify: notify})
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := make([]addResult, len(results))
	for i, res := range results {
		out[i] = addResult{Kind: res.Kind, Name: res.Name, Status: res.Outcome, firstView: res.FirstView}
		switch res.Outcome {
		case metadb.GrantAdded:
			h.auditGrant(r, auditlog.ActGrantAdded, v, res.Kind, res.Name, res.DisplayName, res.Rights)
		case metadb.GrantUpdated:
			h.auditGrant(r, auditlog.ActGrantChanged, v, res.Kind, res.Name, res.DisplayName, res.Rights)
		}
	}
	if req.Slack {
		h.messageAdded(r.Context(), v, a.Caller, out)
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": out})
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
// others): {"add", "edit", "share"}, each optional, sets the
// switches named on the grant and keeps the others (metadb.PatchGrant). A
// caller other than the owner changes only a grant they added, whether or
// not they still see its grantee (403 not-allowed for someone else's), and
// leaves no switch beyond their own unless the change only narrows the
// grant. A result holding Edit without Add is 400 invalid ("Edit includes
// Add."), nothing written. A grant the caller cannot name is errNoSuchGrantee; a name that
// could not be an account or group is answered so before any query names
// it → the grant's personRow.
func (h *handler) changePerson(w http.ResponseWriter, r *http.Request) {
	kind, name, ok := granteeOf(w, r)
	if !ok {
		return
	}
	var req struct {
		Add   *bool `json:"add"`
		Edit  *bool `json:"edit"`
		Share *bool `json:"share"`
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
		metadb.RightsPatch{Add: req.Add, Edit: req.Edit, Share: req.Share}, a.Caller.Username, time.Now())
	if err != nil {
		grantRefusal(w, err)
		return
	}
	h.auditGrant(r, auditlog.ActGrantChanged, v, g.Kind, g.Name, g.DisplayName, g.Rights)
	rows, _, err := h.personRows(v, a, []metadb.Grant{g})
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if len(rows) == 0 {
		// The owner and the grant's granter, the only callers a change
		// admits, are both told of it.
		writeRefusal(w, errNoSuchGrantee)
		return
	}
	writeJSON(w, http.StatusOK, rows[0])
}

// removePerson is DELETE /api/shares/{id}/people/{kind}/{name} (Share with
// others): the grant is gone (metadb.RemoveGrant). A caller other than the
// owner removes only a grant they added, whether or not they still see its
// grantee (403 not-allowed for someone else's); a grant the caller cannot
// name is errNoSuchGrantee, as for changePerson → 204.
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
	g := h.auditGrantOf(v.ID, kind, name)
	if err := h.db.RemoveGrant(v.ID, kind, name, a.Caller.Username, time.Now()); err != nil {
		grantRefusal(w, err)
		return
	}
	h.auditGrant(r, auditlog.ActGrantRemoved, v, kind, name, g.DisplayName, g.Rights)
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

// noticeAddsHourly is how many adds of people that owe notices one account
// makes in an hour. An add past it still grants and owes no notice, so a
// loop of adding and removing people, or of adding everyone, cannot flood
// every account's notifications or hold back the notices other people owe.
const noticeAddsHourly = 60

// noticeBook remembers, in memory, when each account's adds that owed
// notices were made over the last hour. Its zero value is ready.
type noticeBook struct {
	mu    sync.Mutex
	asked map[string][]time.Time
}

// claim records an add by user at now and answers true while user's adds
// over the hour before now number fewer than limit; past it, it records
// nothing and answers false.
func (b *noticeBook) claim(user string, now time.Time, limit int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.asked == nil {
		b.asked = map[string][]time.Time{}
	}
	recent := b.asked[user][:0]
	for _, t := range b.asked[user] {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	if len(recent) >= limit {
		b.asked[user] = recent
		return false
	}
	b.asked[user] = append(recent, now)
	return true
}
