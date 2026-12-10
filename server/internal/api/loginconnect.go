package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"hyperdrop/server/internal/auditlog"
	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// Connecting an existing account to a company login, and an admin's link
// and unlink of an account. A connect binds the person the provider
// vouches for to the account that asked: from the account's own web session
// through the provider's page (connectIdentity, then the callback's
// finishConnect), or right after a password sign-in that an "I already have
// an account" answer parked (connectIdentity with parked). The account a
// connect binds is always the one its start names, or the caller of the
// parked connect: the browser coming back from the provider carries no
// session cookie on that navigation, so the stored start, not a cookie, says
// who is connecting. A non-administrator bound to a login that is on holds
// the password marker; an administrator keeps the password. Binding keeps the account's
// tokens and sessions signed in; when it drops the password at a login whose
// sign-ins end on a schedule, it gives each of them an end
// (metadb.BindIdentity). No state, code or token is ever logged.

// linkSubjectMax bounds the subject an admin names for a link.
const linkSubjectMax = 256

// identityTaken refuses binding subject to the account username at the
// login p: the subject bound to another account, or the account to another
// person at p, each worded by p's label.
func (h *handler) identityTaken(p metadb.LoginProvider, subject, username string) error {
	label := p.Label
	if label == "" {
		label = "company login"
	}
	if id, err := h.db.IdentityBySubject(p.ID, subject); err == nil && id.Username != username {
		return refuse(http.StatusConflict, "identity-taken", "That "+label+" account is already connected to another HyperDrop account.")
	}
	return refuse(http.StatusConflict, "identity-taken", "This HyperDrop account is already connected to another "+label+" account.")
}

// bindConnect binds the person id names to the account username at the
// login p, for a connect: refused no-access (with its reason) when the
// account is gone or cannot sign in now (signInRefusal, and again inside
// the binding's transaction, metadb.BindIdentity), and identity-taken
// when the person is bound to another account or the account to another
// person at p. Binding the person the account is already bound to changes
// nothing. The password gives way to the marker unless the account is an
// administrator or the login is off (metadb.BindIdentity); the connect's
// route had the person confirm it. When it does and the login's sign-ins
// end on a schedule (limited, asked of the login as the binding's
// transaction reads it), every sign-in the account already holds is given
// an end in the binding's transaction. Every connect follows the directory calling the person a member, so a
// new binding carries that answer, given at answered (memberAnswer). A
// binding it makes, and what it changes in the HyperDrop groups of the
// login's pushed groups (metadb.BindIdentityGroups), is recorded as the
// account's own, by the request r.
func (h *handler) bindConnect(r *http.Request, username string, p metadb.LoginProvider, id metadb.Identity, answered, now time.Time) error {
	u, err := h.db.User(username)
	if errors.Is(err, metadb.ErrUserNotFound) {
		return noAccess("")
	}
	if err != nil {
		return err
	}
	if rf := signInRefusal(u, now); rf != nil {
		return rf
	}
	id.ProviderID, id.Username = p.ID, u.Username
	had := h.auditBound(u.Username, p.ID, id.Subject)
	groups, err := h.db.BindIdentityGroups(memberAnswer(id, answered), true, h.limited, now)
	switch {
	case errors.Is(err, metadb.ErrIdentityTaken):
		return h.identityTaken(p, id.Subject, u.Username)
	case errors.Is(err, metadb.ErrInactive), errors.Is(err, metadb.ErrSignInOff):
		return mintRefusal(err)
	case errors.Is(err, metadb.ErrUserNotFound):
		return noAccess("")
	case err != nil:
		return err
	}
	via := ""
	if reqUser(r).Username == "" {
		via = auditlog.ViaWebSession
	}
	if !had {
		h.auditLinked(r, u.Username, via, u.Username, loginName(p))
	}
	h.auditBoundGroups(r, u.Username, via, groups)
	return nil
}

// finishConnect binds the member idn the provider p vouched for to the
// account the consumed connect start st names (bindConnect), at the
// callback r that asked the directory now.
func (h *handler) finishConnect(r *http.Request, st metadb.LoginStart, p metadb.LoginProvider, idn companylogin.Identity, now time.Time) error {
	return h.bindConnect(r, st.Username, p, metadb.Identity{Subject: idn.Subject, Email: idn.Email, DisplayName: idn.DisplayName}, now, now)
}

// connectIdentity is POST /api/me/identities/{provider}/connect
// {"dropPassword": bool, "parked": bool, "currentPassword", "totp"}, from a
// web session. A non-administrator must send dropPassword true, the
// confirmation that the password stops working (400 invalid otherwise); an
// administrator keeps the password either way. On a locked server an
// account not yet bound at this login is refused provider-not-ready with
// the reason "code", parked or not (requireLoginUnlock; an account bound
// there admits nobody new by connecting again, boundAt). An administrator's
// own connect without parked also goes through the lock while the login
// owes its provider a new redirect address (owesRedirect): a changed domain
// locks the server and hides the login at once, and that round trip is the
// one way to bring the login back.
//
// Without parked it starts a connect at the login. A connect replaces the
// password a non-administrator signs in with, so it asks what changing the
// password asks: an account holding the marker has none to give
// (provider-bound); then the caller's current password, and its code when
// the account has a second factor (requireCurrentPasswordAndCode, after the
// login is known to take a sign-in now, so that refusal spends no code:
// provider-not-ready, or 404 for an unknown login; an administrator's
// connect also goes on while the login owes its provider a new redirect
// address, since that round trip is how the new address is proved,
// readyRecord; then the start's place on the caps, taken before the
// provider is built, so a connect past a cap fetches nothing
// (holdLoginStart: 429 locked-out, or 503); then the provider, built
// (readyProvider: provider-unavailable)). Only then is a start of purpose
// connect naming the caller's account stored (beginLogin), the sign-in
// cookie set to its state, answered {"url": "<the provider's page>"} for
// the browser to go to. The callback then binds the person (finishConnect)
// and lands on the account page.
//
// With parked it binds, with no second trip to the provider, the person a
// sign-in parked at "connect" under the request's sign-in cookie
// (connectParked); it asks no password, since that flow has just signed in
// with it.
func (h *handler) connectIdentity(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		DropPassword bool `json:"dropPassword"`
		Parked       bool `json:"parked"`
		stepUpCreds
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	u := reqUser(r)
	if !u.IsAdmin() && !req.DropPassword {
		writeErrorCode(w, http.StatusBadRequest, "invalid",
			`confirm that the password stops working: {"dropPassword": true}`)
		return
	}
	provesRedirect := u.IsAdmin() && !req.Parked && h.owesRedirect(r.PathValue("provider"))
	if !provesRedirect && !h.boundAt(u.Username, r.PathValue("provider")) {
		if err := h.requireLoginUnlock(); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	now := time.Now()
	if req.Parked {
		h.connectParked(w, r, u, now)
		return
	}
	if u.SlackOnly() {
		writeRefusal(w, h.providerBound(u.Username))
		return
	}
	if req.CurrentPassword == "" {
		writeStepUpRequired(w)
		return
	}
	p, err := h.readyRecord(r.PathValue("provider"), u.IsAdmin())
	if err != nil {
		writeRefusal(w, err)
		return
	}
	state, err := h.holdLoginStart(r, p, now)
	if held := (*loginStartHeld)(nil); errors.As(err, &held) {
		writeLoginStartHeld(w, held, now)
		return
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	begun := false
	defer func() {
		if !begun {
			h.loginStarts.release(state)
		}
	}()
	prov, _, err := h.readyProvider(r.Context(), p)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	authURL, err := h.beginLogin(r, prov, p, metadb.LoginStart{Purpose: purposeConnect, Username: u.Username}, state, now)
	if held := (*loginStartHeld)(nil); errors.As(err, &held) {
		writeLoginStartHeld(w, held, now)
		return
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	begun = true
	setLoginCookie(w, state)
	writeJSON(w, http.StatusOK, map[string]string{"url": authURL})
}

// providerBound is the refusal of a plain connect for the account name,
// which holds the marker: the bound login's label when it is bound, the bare
// metadb.ErrProviderBound otherwise.
func (h *handler) providerBound(name string) error {
	id, err := h.db.IdentityOf(name)
	if errors.Is(err, metadb.ErrNoSuchIdentity) {
		return metadb.ErrProviderBound
	}
	if err != nil {
		return err
	}
	p, err := h.db.LoginProvider(id.ProviderID)
	if err != nil {
		return err
	}
	return &metadb.ProviderBoundError{Label: p.Label}
}

// connectParked binds the person parked at "connect" under the request's
// sign-in cookie to the caller u (connectIdentity with parked). The start is
// spent first (one use; none, unknown or expired: 410 login-expired). It
// asks no password again, so the caller's web session must be one the
// account's password signed in (metadb.SignInMethodPassword: never a
// browser a device approved, a company login's or any other) at or after the
// second the start was parked (an "I already have an account" answer, then
// the password sign-in); any other session is 410 login-expired. Sign-in
// times are kept to the second, so the park time is compared at the second.
// The start must be this route's login (400 login-mismatch) and the login
// must still be ready; then bindConnect binds the person to the caller,
// with the directory's answer of the callback stamped at the start's
// StartedAt (no later than that callback).
// Every answer drops the sign-in cookie; success is 204, and sets the
// caller's session cookie again from its row (restateSession), since the
// bind may have given the session an earlier end; no answer of an app's
// sign-in sets a session cookie. A start of an app's
// sign-in (purpose device) is parked again at "device" for the caller once
// bound, keeping the sign-in cookie, and answers {"next": "device"}, the
// confirm page; when the caller's password session passed the account's
// second factor (passedFactor) that is recorded on the app's request. An
// administrator's account is refused for an app's sign-in by typed code
// before it binds (adminOnTypedCode).
func (h *handler) connectParked(w http.ResponseWriter, r *http.Request, u metadb.User, now time.Time) {
	raw := loginCookieValue(r)
	if raw == "" {
		h.endLogin(w, "", metadb.ErrLoginExpired)
		return
	}
	st, err := h.db.TakeParkedStart(raw, "connect", now)
	if err != nil {
		h.endLogin(w, "", err)
		return
	}
	if st.ProviderID != r.PathValue("provider") {
		h.endLogin(w, "", errLoginMismatch)
		return
	}
	if tok := h.callerToken(r); tok.SignInMethod != metadb.SignInMethodPassword ||
		tok.CreatedAt.Before(st.StoredAt().Truncate(time.Second)) {
		h.endLogin(w, "", metadb.ErrLoginExpired)
		return
	}
	_, _, p, err := h.readyLogin(r.Context(), st.ProviderID)
	if errors.Is(err, metadb.ErrNoSuchProvider) {
		err = providerNotReady("")
	}
	if err != nil {
		h.endLogin(w, "", err)
		return
	}
	if rf := h.adminOnTypedCode(st, u); rf != nil {
		h.auditLoginRefused(r, u.Username, rf)
		h.endLogin(w, "", rf)
		return
	}
	if err := h.bindConnect(r, u.Username, p, metadb.Identity{Subject: st.VerifiedSubject, Email: st.VerifiedEmail,
		DisplayName: st.VerifiedName}, st.StartedAt(), now); err != nil {
		h.auditLoginRefused(r, u.Username, err)
		h.endLogin(w, "", err)
		return
	}
	if st.Purpose == purposeDevice {
		st.Username = u.Username
		if err := h.db.ParkLoginStart(st, "device", now); err != nil {
			h.endLogin(w, "", err)
			return
		}
		if passedFactor(u, h.callerToken(r)) {
			h.browserSignIns.passSecondFactor(st.DeviceRequest, p.ID, u.Username, h.browserSignIns.now())
		}
		writeNextDevice(w)
		return
	}
	h.restateSession(w, r, u.Username, now)
	clearLoginCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

// linkUser is POST /api/users/{name}/identities {"provider", "subject",
// "currentPassword", "totp"}, an admin binding the account name to the
// person subject at the login provider. In order: both fields named and the
// subject at most linkSubjectMax bytes (400 invalid); the server is
// unlocked (requireLoginUnlock: provider-not-ready with the reason "code");
// the account exists
// (404 user-not-found) and can sign in (403 no-access, with the reason
// suspended or signed-off); the login holds verified credentials, whether
// it is on or off, so an administrator matches accounts before turning it
// on (directoryReader with needVerified, and a directory that reads one
// person: provider-not-ready; an unknown one is 404); the person
// is not bound to another account (409 identity-taken); the caller's
// step-up is sent (403 step-up-required); the login's directory calls the
// person a member now (personNow); and then the step-up is checked
// (requireCurrentPasswordAndCode), so a refusal the request would get
// anyway spends no code. The binding's own transaction refuses the account
// again when it was suspended or signed off meanwhile (403 no-access). The
// binding stores the name and email the directory answered and keeps an
// administrator's password; a non-administrator's is dropped (the marker)
// when the login is on as the binding is written, and kept while it is
// off, until turning the login on drops it (metadb.SetProviderEnabled). The account's tokens stay. → 204,
// recorded as the caller's with what the bind changed in the HyperDrop
// groups of the login's pushed groups (metadb.BindIdentityGroups).
func (h *handler) linkUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider string `json:"provider"`
		Subject  string `json:"subject"`
		stepUpCreds
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	if req.Provider == "" || req.Subject == "" || len(req.Subject) > linkSubjectMax {
		writeErrorCode(w, http.StatusBadRequest, "invalid",
			`expected {"provider": "<login id>", "subject": "<the person's id at the login>"}`)
		return
	}
	if err := h.requireLoginUnlock(); err != nil {
		writeRefusal(w, err)
		return
	}
	name := r.PathValue("name")
	target, err := h.db.User(name)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if rf := signInRefusal(target, time.Now()); rf != nil {
		writeRefusal(w, rf)
		return
	}
	p, err := h.db.LoginProvider(req.Provider)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	roster, err := h.logins.directoryReader(r.Context(), p, needVerified)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	people, ok := roster.(companylogin.People)
	if !ok {
		writeRefusal(w, providerNotReady(p.Label))
		return
	}
	if id, err := h.db.IdentityBySubject(p.ID, req.Subject); err == nil && id.Username != target.Username {
		writeRefusal(w, h.identityTaken(p, req.Subject, target.Username))
		return
	} else if err != nil && !errors.Is(err, metadb.ErrNoSuchIdentity) {
		writeRefusal(w, err)
		return
	}
	if req.CurrentPassword == "" {
		writeStepUpRequired(w)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), loginFinishTimeout)
	defer cancel()
	m, err := h.personNow(ctx, people, p, req.Subject, time.Now())
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	called := m.RealName
	if called == "" {
		called = m.DisplayName
	}
	had := h.auditBound(target.Username, p.ID, req.Subject)
	groups, err := h.db.BindIdentityGroups(memberAnswer(metadb.Identity{ProviderID: p.ID, Subject: req.Subject, Username: target.Username,
		Email: m.Email, DisplayName: called}, time.Now()), true, h.limited, time.Now())
	switch {
	case errors.Is(err, metadb.ErrIdentityTaken):
		err = h.identityTaken(p, req.Subject, target.Username)
	case errors.Is(err, metadb.ErrInactive), errors.Is(err, metadb.ErrSignInOff):
		err = mintRefusal(err)
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if !had {
		h.auditLinked(r, "", "", target.Username, loginName(p))
	}
	h.auditBoundGroups(r, "", "", groups)
	w.WriteHeader(http.StatusNoContent)
}

// personNow asks the directory of the login p who subject is now, for an
// admin's link, as memberNow asks about a sign-in: the person for a member
// (whose answer is recorded at now when subject is bound at p),
// provider-unavailable when the directory does not answer (logged),
// provider-not-ready for a person the company's directory has not pushed
// (notSentYet), and not-a-member for anyone else.
func (h *handler) personNow(ctx context.Context, people companylogin.People, p metadb.LoginProvider, subject string,
	now time.Time) (companylogin.Member, error) {
	m, status, err := people.Person(ctx, subject)
	switch {
	case status == companylogin.StatusUnknown:
		log.Printf("company login %s: the directory did not answer at an admin's link: %s", p.ID, logCause(err))
		return companylogin.Member{}, errProviderUnavailable
	case errors.Is(err, companylogin.ErrNotAssigned):
		return companylogin.Member{}, notSentYet(p.Label)
	case status != companylogin.StatusMember:
		return companylogin.Member{}, errNotAMember
	}
	h.recordMember(p.ID, subject, now)
	return m, nil
}

// notSentYet refuses a link to a person the company's directory has not
// pushed to the login labelled label (companylogin.ErrNotAssigned): 409
// provider-not-ready, since the link can go on once it does.
func notSentYet(label string) error {
	if label == "" {
		label = "The company's directory"
	}
	return refuse(http.StatusConflict, "provider-not-ready", label+" has not sent this person to the server.")
}

// unlinkMe is DELETE /api/me/identities/{provider}: an administrator
// removing its own account's identity at the login (unlink). Only an
// administrator reaches it, since an administrator keeps a password; a
// non-administrator's account is unlinked by an administrator.
func (h *handler) unlinkMe(w http.ResponseWriter, r *http.Request) {
	h.unlink(w, r, reqUser(r).Username, r.PathValue("provider"))
}

// unlinkUser is DELETE /api/users/{name}/identities/{provider}: an admin
// removing the account's identity at the login (unlink). An account that
// does not exist is 404 user-not-found.
func (h *handler) unlinkUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, err := h.db.User(name); err != nil {
		writeRefusal(w, err)
		return
	}
	h.unlink(w, r, name, r.PathValue("provider"))
}

// unlink removes the identity of the account name, which must be bound at
// the login providerID (404 not-found otherwise), and signs out what the
// login signed in (metadb.UnbindIdentityGroups): every token of an account
// holding the marker, and of an account with a password only the sign-ins
// the login made. An administrator keeps the password, and a
// non-administrator holding the marker has no way to sign in until an
// administrator sets a password or sends an invite. → 204, recorded as the
// caller's (r), with what the unbind changed in the HyperDrop groups of the
// login's pushed groups.
func (h *handler) unlink(w http.ResponseWriter, r *http.Request, name, providerID string) {
	id, err := h.db.IdentityOf(name)
	if errors.Is(err, metadb.ErrNoSuchIdentity) || (err == nil && id.ProviderID != providerID) {
		writeErrorCode(w, http.StatusNotFound, "not-found", "this account is not connected to that company login")
		return
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	login := h.auditLoginNamed(providerID)
	groups, err := h.db.UnbindIdentityGroups(name, time.Now())
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if h.auditOn() {
		h.audit(r, auditlog.ActIdentityUnlinked, auditWhat{Target: name,
			Detail: auditlog.FieldChanged{Field: "identity", Old: login}})
	}
	h.auditBoundGroups(r, "", "", groups)
	w.WriteHeader(http.StatusNoContent)
}

// boundMemberNow is the membership check a sign-in that no provider page
// vouched for (a browser or a computer a phone approves) runs for the
// account name: nil for an account bound to no login, for an administrator
// (who keeps a password, so the directory decides nothing about its
// sign-ins), or for one bound to a login that vouches for nobody now (off
// or without verified credentials: turning a login off signs its accounts
// without a password out, and the others sign in with their password), or
// for one bound to a login with no directory to ask (askDirectory), which
// records nothing, since no provider answered; otherwise the login's
// directory must call the person a member now (memberNow).
func (h *handler) boundMemberNow(ctx context.Context, name string) error {
	id, err := h.db.IdentityOf(name)
	if errors.Is(err, metadb.ErrNoSuchIdentity) {
		return nil
	}
	if err != nil {
		return err
	}
	u, err := h.db.User(name)
	if err != nil {
		return err
	}
	if u.IsAdmin() {
		return nil
	}
	_, roster, p, err := h.logins.provider(ctx, id.ProviderID)
	if errors.Is(err, metadb.ErrProviderNotReady) {
		return nil
	}
	if err != nil {
		return err
	}
	if !h.askDirectory(roster) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, loginFinishTimeout)
	defer cancel()
	return h.memberNow(ctx, roster, p, companylogin.Identity{Subject: id.Subject}, "a phone-approved sign-in", time.Now())
}
