package api

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/scim"
)

// The administrator's side of a company login's SCIM directory: minting
// and revoking the token the company's directory pushes with, activating
// and deactivating the pushed directory (the push branch of
// POST /api/login-providers/{id}/directory), and the pushed people with
// their conflicts. None of these sends a notice to the other
// administrators; the audit log records each one.

const (
	// scimTokenBytes is how many random bytes a SCIM token carries, after
	// scimTokenPrefix, in unpadded base64url: 43 characters.
	scimTokenBytes = 32
	// scimPeopleDefault and scimPeopleMax are the people one page of
	// GET …/scim-people lists when no limit is asked, and at most.
	scimPeopleDefault = 100
	scimPeopleMax     = 200
)

// scimPeopleStates are the states GET …/scim-people filters by, beside
// none (every person): the ones metadb.SCIMListState puts a person in.
var scimPeopleStates = map[string]bool{metadb.SCIMListMember: true, metadb.SCIMListNoID: true,
	metadb.SCIMListInactive: true, metadb.SCIMListConflict: true}

// newSCIMAdminToken is a new SCIM token: scimTokenPrefix and scimTokenBytes
// from crypto/rand in unpadded base64url.
func newSCIMAdminToken() string {
	b := make([]byte, scimTokenBytes)
	if _, err := rand.Read(b); err != nil {
		panic("api: crypto/rand failed: " + err.Error())
	}
	return scimTokenPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// scimMatchOf is the pushed attribute the login p ties its SCIM people to
// sign-ins by: metadb.SCIMMatchUserName when its settings name it, else
// metadb.SCIMMatchExternalID.
func scimMatchOf(p metadb.LoginProvider) string {
	if p.Settings.SCIMMatch == metadb.SCIMMatchUserName {
		return metadb.SCIMMatchUserName
	}
	return metadb.SCIMMatchExternalID
}

// scimURL is the SCIM endpoint's address an administrator enters at the
// provider: on the company login's origin (loginBase), "" while the server
// serves no domain. The mint's answer and the login's record both answer
// it; a mint is refused while it is "" (requireLoginUnlock).
func (h *handler) scimURL() string {
	if base := h.loginBase(); base != "" {
		return base + "/scim/v2"
	}
	return ""
}

// scimDirectory adds to dir what a login holding a SCIM token answers of
// it: the endpoint's address (scimURL, absent while the server serves no
// domain), when the token was minted, the last request presented with it,
// what activating would do now (metadb.SCIMPreview), and whether its match
// step is passed (metadb.SetSCIMMatchDone). A login holding
// no token is left as it is.
func (h *handler) scimDirectory(p metadb.LoginProvider, dir *directoryOut) error {
	if p.SCIMTokenAt == nil {
		return nil
	}
	dir.URL = h.scimURL()
	dir.TokenAt, dir.LastRequestAt = p.SCIMTokenAt, p.SCIMLastRequestAt
	pv, err := h.db.SCIMPreview(p.ID, "")
	if err != nil {
		return err
	}
	dir.Counts = &directoryCounts{Pushed: pv.Pushed, Usable: pv.Usable, Matched: pv.Matched, ToMake: pv.ToMake,
		Conflicts: pv.Conflicts, SignOut: pv.SignOut}
	dir.SignOutNames, dir.MatchDone = pv.SignOutNames, p.SCIMMatchDone
	return nil
}

// scimLoginOf reads the login named by the request's {id} for a SCIM route,
// writing the refusal itself: 404 for an unknown login, 400 invalid for one
// whose kind takes no SCIM directory.
func (h *handler) scimLoginOf(w http.ResponseWriter, r *http.Request) (metadb.LoginProvider, bool) {
	p, err := h.db.LoginProvider(r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return p, false
	}
	if k, ok := kindOf(p.Kind); !ok || !k.scim {
		writeRefusal(w, invalid(kindName(p)+" takes no SCIM directory."))
		return p, false
	}
	return p, true
}

// noSCIMToken refuses activating the directory of a login holding no SCIM
// token.
func noSCIMToken() error {
	return refuse(http.StatusConflict, "provider-not-ready", "Create the SCIM token first.")
}

// postSCIMToken is POST /api/login-providers/{id}/scim-token
// {"currentPassword", "totp"}, answered with Cache-Control: no-store. An
// unknown login is 404, one whose kind takes no SCIM directory 400 invalid;
// then the unlock code (requireLoginUnlock), waiting details that would
// change the SCIM match 409 conflict (matchWaiting), and the step-up. A new token
// replaces any the login holds, so the one before it stops working at once;
// the server keeps its SHA-256 alone, a login with no directory goes to
// connecting and any other keeps its state, and every address the SCIM
// lockout holds is let go (scimGuessPrefix), so a provider pasted the new
// token is served at once → 200 {"url": <scimURL>, "token": "hdscim_…",
// "provider": <login>}. The token is answered here alone, never again.
func (h *handler) postSCIMToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req stepUpCreds
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	p, ok := h.scimLoginOf(w, r)
	if !ok {
		return
	}
	if err := h.requireLoginUnlock(); err != nil {
		writeRefusal(w, err)
		return
	}
	if err := h.matchWaiting(p); err != nil {
		writeRefusal(w, err)
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	token := newSCIMAdminToken()
	if err := h.db.SetSCIMToken(p.ID, scimTokenHash(token), time.Now()); err != nil {
		writeRefusal(w, err)
		return
	}
	h.limits.login.forgetPrefix(scimGuessPrefix)
	h.logins.forget(p.ID)
	h.auditLogin(r, auditlog.ActSCIMTokenMinted, p, nil)
	out, ok := h.loginAnswer(w, p.ID)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, struct {
		URL      string      `json:"url"`
		Token    string      `json:"token"`
		Provider providerOut `json:"provider"`
	}{h.scimURL(), token, out})
}

// matchWaiting refuses, as 409 conflict, minting a SCIM token for the login
// p while the details waiting in its pending slot carry another SCIM match
// than its live ones: adopting them would change how the pushed people are
// tied to sign-ins under the token, which a save is refused for
// (samlMatchFixed).
func (h *handler) matchWaiting(p metadb.LoginProvider) error {
	if !p.HasPending {
		return nil
	}
	pc, err := h.db.PendingCredentials(p.ID)
	switch {
	case errors.Is(err, metadb.ErrLoginExpired):
		return nil
	case err != nil:
		return err
	}
	if pc.Settings.SCIMMatch != p.Settings.SCIMMatch {
		return refuse(http.StatusConflict, "conflict", samlMatchWaiting)
	}
	return nil
}

// deleteSCIMToken is DELETE /api/login-providers/{id}/scim-token
// {"currentPassword", "totp"}, answered with Cache-Control: no-store. An
// unknown login is 404, one holding no SCIM token 400 invalid; then the
// step-up, and no unlock code. The token stops working at once and the
// directory goes to none, the sign-ins the login made ending on a schedule
// again; the pushed people and groups stay (metadb.RevokeSCIMToken) → 200
// {"provider": <login>}. It signs nobody out, and it widens access: with no
// directory to ask, a sign-in admits whoever the provider proves, so the
// people the directory turned away sign in again while the provider still
// lets them.
func (h *handler) deleteSCIMToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req stepUpCreds
	if !decodeOptionalJSONBody(w, r, 64<<10, &req) {
		return
	}
	p, err := h.db.LoginProvider(r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if p.SCIMTokenAt == nil {
		writeRefusal(w, invalid(loginName(p)+" holds no SCIM token."))
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	old := h.directoryOf(p).State
	err = h.db.RevokeSCIMToken(p.ID, time.Now())
	if errors.Is(err, metadb.ErrNoSCIMToken) {
		err = invalid(loginName(p) + " holds no SCIM token.")
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	h.logins.forget(p.ID)
	h.auditLogin(r, auditlog.ActSCIMTokenRevoked, p, nil)
	h.auditLoginSetting(r, p, "directory", old, dirStateNone)
	h.writeLoginDirectory(w, p.ID)
}

// pushDirectory is the push branch of POST /api/login-providers/{id}/directory,
// for the login p whose kind's directory is pushed over SCIM: a key is 400
// invalid; {"active": true, "signOut": n} activates the directory
// (activateSCIM) and {"active": false} deactivates it (deactivateSCIM); any
// other body is 400 invalid.
func (h *handler) pushDirectory(w http.ResponseWriter, r *http.Request, p metadb.LoginProvider, req directoryRequest) {
	switch {
	case req.Key != "":
		writeRefusal(w, invalid(kindName(p)+" takes no directory key."))
	case req.Active == nil:
		writeRefusal(w, invalid(`Send {"active": true, "signOut": <the people it signs out>} or {"active": false}.`))
	case *req.Active:
		h.activateSCIM(w, r, p, req)
	default:
		h.deactivateSCIM(w, r, p, req)
	}
}

// activateSCIM makes the pushed directory of the login p the authority on
// who is a member, the administrator having confirmed it signs out signOut
// accounts. Refused, in order: no signOut (or a negative one) 400 invalid;
// a locked server (requireLoginUnlock); a login holding no SCIM token 409
// provider-not-ready; the step-up; then metadb.ActivateSCIM's refusals: 409
// provider-not-ready with the reason test-first, mapping or match-first, or
// 409 conflict with "signOut": <the accounts it signs out now>. Done → 200
// {"provider": <login>, "signedOut": n, "made": n, "groups": n}.
func (h *handler) activateSCIM(w http.ResponseWriter, r *http.Request, p metadb.LoginProvider, req directoryRequest) {
	if req.SignOut == nil || *req.SignOut < 0 {
		writeRefusal(w, invalid(`Send "signOut": the number of people activating signs out, as the login's directory counts them.`))
		return
	}
	if err := h.requireLoginUnlock(); err != nil {
		writeRefusal(w, err)
		return
	}
	if p.SCIMTokenAt == nil {
		writeRefusal(w, noSCIMToken())
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	old := h.directoryOf(p).State
	a, err := h.db.ActivateSCIM(p.ID, reqUser(r).Username, *req.SignOut, time.Now())
	if err != nil {
		writeRefusal(w, activationRefusal(p, err))
		return
	}
	h.logins.forget(p.ID)
	if old != dirStateActive {
		h.auditActivation(r, p, old, a)
	}
	after, err := h.scimDB().LoginProvider(p.ID)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out, err := h.providerOut(after)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Provider  providerOut `json:"provider"`
		SignedOut int         `json:"signedOut"`
		Made      int         `json:"made"`
		Groups    int         `json:"groups"`
	}{out, a.SignedOut, a.Made, a.Groups})
}

// activationRefusal is how an activation of the login p refused by
// metadb.ActivateSCIM with err is answered.
func activationRefusal(p metadb.LoginProvider, err error) error {
	var notReady *metadb.SCIMNotReady
	var changed *metadb.SCIMSignOutChanged
	switch {
	case errors.Is(err, metadb.ErrNoSCIMToken):
		return noSCIMToken()
	case errors.As(err, &notReady) && notReady.Reason == notReadyMapping:
		return directoryMapping("Your own account must be one of the people " + loginName(p) + " sends.")
	case errors.As(err, &notReady):
		msg := "Test the login's sign-in first."
		if notReady.Reason == "match-first" {
			msg = "Match the existing accounts to " + loginName(p) + "'s people first."
		}
		return &refusal{status: http.StatusConflict, code: "provider-not-ready", msg: msg,
			extra: map[string]any{"reason": notReady.Reason}}
	case errors.As(err, &changed):
		return &refusal{status: http.StatusConflict, code: "conflict",
			msg:   "Activating now signs out " + strconv.Itoa(changed.Now) + " people. Check who before you confirm.",
			extra: map[string]any{"signOut": changed.Now}}
	}
	return err
}

// auditActivation records what activating the directory of the login p
// did (a), p as it was read before the activation and old its directory's
// state then, from what the activation answered and committed: each account
// it signed out (member-left), let back in (member-returned) and made
// (account-provisioned) and each HyperDrop group it changed, as the
// directory's own effect from this request's address (auditDirectory); then,
// as the administrator's, the directory's state, now active, and the login's
// auto-create, now off, when they changed.
func (h *handler) auditActivation(r *http.Request, p metadb.LoginProvider, old string, a metadb.SCIMActivation) {
	if !h.auditLog.On() {
		return
	}
	for _, name := range a.SignedOutNames {
		h.auditDirectory(r, p, auditlog.ActMemberLeft, auditWhat{Target: name, Detail: auditlog.MemberChange{By: "scim"}})
	}
	for _, name := range a.ReturnedNames {
		h.auditDirectory(r, p, auditlog.ActMemberReturned, auditWhat{Target: name, Detail: auditlog.MemberChange{By: "scim"}})
	}
	for _, name := range a.MadeNames {
		h.auditDirectory(r, p, auditlog.ActAccountProvisioned, auditWhat{Target: name})
	}
	h.auditSCIMEffect(r, p, metadb.SCIMEffect{Groups: a.GroupChanges})
	h.auditLoginSetting(r, p, "directory", old, dirStateActive)
	h.auditLoginSetting(r, p, "autoCreate", strconv.FormatBool(p.AutoCreate), "false")
}

// deactivateSCIM takes the active pushed directory of the login p back to
// connecting: no account is made or deleted, the pushed people and groups
// stay (the groups keep following, frozen), sign-in goes back to having no
// active directory and the sign-ins the login made end on a schedule from
// now (metadb.DeactivateSCIM). A directory that is not active is 400
// invalid; then the step-up, and no unlock code → 200 {"provider": <login>}.
// It signs nobody out, and it widens access: with no active directory a
// sign-in admits whoever the provider proves, so the people the directory
// turned away sign in again while the provider still lets them.
func (h *handler) deactivateSCIM(w http.ResponseWriter, r *http.Request, p metadb.LoginProvider, req directoryRequest) {
	old := h.directoryOf(p).State
	if old != dirStateActive {
		writeRefusal(w, invalid(loginName(p)+"'s directory is not active."))
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	if err := h.db.DeactivateSCIM(p.ID, time.Now()); err != nil {
		writeRefusal(w, err)
		return
	}
	h.logins.forget(p.ID)
	h.auditLoginSetting(r, p, "directory", old, dirStateConnecting)
	h.writeLoginDirectory(w, p.ID)
}

// scimPersonOut is a pushed person as GET …/scim-people lists them: their
// SCIM id, userName, displayName and email as pushed, whether the directory
// calls them active, the one state the list filters them by
// (metadb.SCIMListState) and the account bound to them at the login (""
// for none). A person in conflict also carries the two values the
// administrator decides between: TiedID, the subject their account is bound
// by now, and SentID, the match value the directory sends now, which Same
// person binds that account to, and ConflictReason, why the row is in
// conflict as stored (metadb.SCIMConflictMatch, metadb.SCIMConflictReturned).
// The three are absent in every other state.
type scimPersonOut struct {
	ID             string `json:"id"`
	UserName       string `json:"userName"`
	DisplayName    string `json:"displayName"`
	Email          string `json:"email"`
	Active         bool   `json:"active"`
	State          string `json:"state"`
	Account        string `json:"account"`
	TiedID         string `json:"tiedId,omitempty"`
	SentID         string `json:"sentId,omitempty"`
	ConflictReason string `json:"conflictReason,omitempty"`
}

// scimPerson is u as the list answers it, its sent id read by the login
// p's match (scimMatchOf).
func scimPerson(p metadb.LoginProvider, u metadb.SCIMUser) scimPersonOut {
	out := scimPersonOut{ID: u.ID, UserName: u.UserName, DisplayName: u.DisplayName, Email: u.Email,
		Active: u.Active, State: metadb.SCIMListState(u), Account: u.Username}
	if out.State == metadb.SCIMListConflict {
		out.TiedID, out.SentID, out.ConflictReason = u.Subject, u.ExternalID, u.ConflictReason
		if scimMatchOf(p) == metadb.SCIMMatchUserName {
			out.SentID = u.UserName
		}
	}
	return out
}

// listSCIMPeople is GET /api/login-providers/{id}/scim-people
// ?state=&after=&limit=: the people the login's SCIM directory pushed, by
// userName in any case. state narrows them to the people in one state
// (metadb.SCIMListState: conflict, inactive, no-id or member, each person
// in exactly one; absent: every one); limit is how
// many a page holds, 100 when absent and at most 200 (a larger one is held
// to 200); after is the "next" of the page before → {"people": [{"id",
// "userName", "displayName", "email", "active", "state", "account",
// "tiedId"?, "sentId"?, "conflictReason"?}], "next"?}, next present when
// more people follow. An unknown login is 404,
// one whose kind takes no SCIM directory 400 invalid, any other state, a
// limit that is no whole number above 0, an after that is no SCIM id, and
// one naming a person no longer pushed, 400 invalid.
func (h *handler) listSCIMPeople(w http.ResponseWriter, r *http.Request) {
	p, ok := h.scimLoginOf(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	state, after := q.Get("state"), q.Get("after")
	if state != "" && !scimPeopleStates[state] {
		writeRefusal(w, invalid("state is member, no-id, inactive or conflict."))
		return
	}
	limit := scimPeopleDefault
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			writeRefusal(w, invalid("limit is a whole number above 0."))
			return
		}
		limit = min(n, scimPeopleMax)
	}
	cursor := ""
	if after != "" {
		if !scim.ValidID(after) {
			writeRefusal(w, invalid(`after is the "next" of the page before.`))
			return
		}
		u, err := h.db.SCIMUser(p.ID, after)
		if errors.Is(err, metadb.ErrNoSuchSCIM) {
			writeRefusal(w, invalid("The list changed: start it again."))
			return
		}
		if err != nil {
			writeRefusal(w, err)
			return
		}
		cursor = metadb.SCIMPeopleCursor(u)
	}
	people, more, err := h.db.SCIMPeople(p.ID, state, cursor, limit)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := struct {
		People []scimPersonOut `json:"people"`
		Next   string          `json:"next,omitempty"`
	}{People: []scimPersonOut{}}
	for _, u := range people {
		out.People = append(out.People, scimPerson(p, u))
	}
	if more != "" && len(people) > 0 {
		out.Next = people[len(people)-1].ID
	}
	writeJSON(w, http.StatusOK, out)
}

// resolveRequest is the body of POST
// /api/login-providers/{id}/scim-people/{scimId}/resolve.
type resolveRequest struct {
	SamePerson *bool `json:"samePerson"`
	stepUpCreds
}

// resolveSCIMPerson is POST
// /api/login-providers/{id}/scim-people/{scimId}/resolve {"samePerson": bool,
// "currentPassword", "totp"}, answered with Cache-Control: no-store: the
// administrator's decision on a pushed person in conflict. With samePerson
// the account tied to them stays theirs, now tied to the value pushed;
// without, it is untied from the login and the value pushed is a new
// person, who gets an account while the directory is active
// (metadb.ResolveSCIMConflict). An unknown login is 404, one whose kind
// takes no SCIM directory 400 invalid, a scimId that is no SCIM id 404, no
// samePerson 400 invalid; then the step-up. A person not pushed or not in
// conflict is 404; a value pushed that cannot identify anyone, or that
// another pushed person is tied to, is 409 conflict; a value another
// account is tied to 409 identity-taken → 200 {"person": <the person>}.
func (h *handler) resolveSCIMPerson(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req resolveRequest
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	p, ok := h.scimLoginOf(w, r)
	if !ok {
		return
	}
	scimID := r.PathValue("scimId")
	if !scim.ValidID(scimID) {
		writeRefusal(w, resolveRefusal(p, metadb.ErrNoSuchSCIM))
		return
	}
	if req.SamePerson == nil {
		writeRefusal(w, invalid(`Send "samePerson": true when the pushed person is the one the account belongs to, else false.`))
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	prev, err := h.db.SCIMUser(p.ID, scimID)
	if err != nil {
		writeRefusal(w, resolveRefusal(p, err))
		return
	}
	eff, err := h.db.ResolveSCIMConflict(p.ID, scimID, *req.SamePerson, time.Now())
	if err != nil {
		writeRefusal(w, resolveRefusal(p, err))
		return
	}
	h.logins.forget(p.ID)
	h.auditResolve(r, p, *req.SamePerson, prev.Username, eff)
	u, err := h.scimDB().SCIMUser(p.ID, scimID)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"person": scimPerson(p, u)})
}

// resolveRefusal is how a resolve refused by metadb.ResolveSCIMConflict
// with err is answered for the login p.
func resolveRefusal(p metadb.LoginProvider, err error) error {
	switch {
	case errors.Is(err, metadb.ErrNoSuchSCIM):
		return refuse(http.StatusNotFound, "not-found", "No person "+loginName(p)+" pushed is in conflict there.")
	case errors.Is(err, metadb.ErrSCIMUnusableMatch):
		return refuse(http.StatusConflict, "conflict",
			"The value "+loginName(p)+" sends for this person cannot identify them. Fix it there first.")
	case errors.Is(err, metadb.ErrSCIMUniqueness):
		return refuse(http.StatusConflict, "conflict",
			"Another person "+loginName(p)+" sends is tied to the value this person now carries. Fix it there first.")
	}
	return err
}

// auditResolve records the resolve of a pushed person at the login p
// (samePerson as decided), account being the account tied to them before
// it, from what the resolve answered, as the administrator's: with
// samePerson that account linked to the value pushed (identity-linked);
// without, the account untied (identity-unlinked); and the account made
// for the person when one was (account-provisioned). The HyperDrop groups
// the resolve changed are recorded as the directory's effect
// (auditSCIMEffect).
func (h *handler) auditResolve(r *http.Request, p metadb.LoginProvider, samePerson bool, account string, eff metadb.SCIMEffect) {
	if !h.auditLog.On() {
		return
	}
	login := loginName(p)
	switch {
	case samePerson && account != "" && eff.Made == "":
		h.auditLinked(r, "", "", account, login)
	case !samePerson && eff.Unbound != "":
		h.audit(r, auditlog.ActIdentityUnlinked, auditWhat{Target: eff.Unbound,
			Detail: auditlog.FieldChanged{Field: "identity", Old: login}})
	}
	if eff.Made != "" {
		h.audit(r, auditlog.ActAccountProvisioned, auditWhat{Target: eff.Made})
	}
	h.auditSCIMEffect(r, p, metadb.SCIMEffect{Groups: eff.Groups})
}

// loginAnswer is the login id as providerOut, read again; on a failure it
// writes the refusal itself and answers false.
func (h *handler) loginAnswer(w http.ResponseWriter, id string) (providerOut, bool) {
	p, err := h.db.LoginProvider(id)
	if err != nil {
		writeRefusal(w, err)
		return providerOut{}, false
	}
	out, err := h.providerOut(p)
	if err != nil {
		writeRefusal(w, err)
		return providerOut{}, false
	}
	return out, true
}
