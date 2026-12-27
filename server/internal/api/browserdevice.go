package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"hyperdrop/core/signinannounce"
	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// The browser's half of signing an app in with a company login
// (browsersignin.go is the app's). The app opens the system browser at
// GET /login/{id}/start?device=<request>, and the company login's web flow
// runs with purpose device (loginflow.go): the provider's page, then for
// some people the choose step, the parked connect after a password sign-in,
// or an administrator's code step. Wherever that flow would mint a web
// session it parks the start at "device" for the account instead, and the
// web client's confirm page names the app and the account
// (GET /api/web/login/device) and asks the person (POST
// /api/web/login/device-confirm). Yes approves the app's request, and for a
// loopback or app return answers the address the page sends the browser to,
// carrying the proof the app must present; no burns the request. No web
// session or known-browser cookie is ever set on this path, and neither
// route ever answers the typed code, a proof but the one returnTo carries,
// or a poll secret. returnTo is built by the request book alone
// (browserReturnTo); nothing the browser sends is a redirect target.
//
// The parked start lives in the database and the request in memory: after
// a restart the confirm page finds the start and no request, and answers
// browser-sign-in-expired, the app's sign-in that ran out.

// typedCodeApprover is who a device signed in by a typed code was approved
// by, as the announcement to the account's other devices words it.
const typedCodeApprover = signinannounce.TypedCodeApprover

// deviceRecheckAge is how old the person's last membership answer may be
// at the yes before the login's directory is asked again.
const deviceRecheckAge = 60 * time.Second

// parkDevice parks the consumed start st of an app's sign-in at "device"
// for the account name and sends the browser to the confirm page. The start
// carries who the provider vouched for.
func (h *handler) parkDevice(w http.ResponseWriter, r *http.Request, st metadb.LoginStart, name string, now time.Time) error {
	st.Username = name
	if err := h.db.ParkLoginStart(st, "device", now); err != nil {
		return err
	}
	toWebClient(w, r, "/sign-in?step=device")
	return nil
}

// writeNextDevice answers a step of an app's sign-in that leads to the
// confirm page.
func writeNextDevice(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]string{"next": "device"})
}

// passDeviceCode is the code step of an app's sign-in for the account name,
// after loginCode's conditions: the code is checked and the start st moved
// on to "device" in one transaction (metadb.PassDeviceCode), with the code
// step's answers for a wrong code and a refusal, and the app's request
// records that the account passed its second factor. → 200 {"next":
// "device"}, the sign-in cookie kept.
func (h *handler) passDeviceCode(w http.ResponseWriter, r *http.Request, att *pwAttempt, st metadb.LoginStart, p metadb.LoginProvider,
	name, code string, lockedOut func(http.ResponseWriter, time.Time, time.Time), now time.Time) {
	_, err := h.db.PassDeviceCode(metadb.IdentitySignIn{ProviderID: p.ID, Subject: st.VerifiedSubject, Username: name,
		StartID: st.ID, Code: code}, now)
	switch {
	case errors.Is(err, metadb.ErrTOTPInvalid):
		if !lockedOutBy(w, att, name, lockedOut) {
			writeRefusal(w, err)
			h.auditSignInRefused(r, name, "totp-invalid", "")
		}
		return
	case errors.Is(err, metadb.ErrLoginExpired):
		h.endLogin(w, "", err)
		return
	case errors.Is(err, metadb.ErrNoAccess), errors.Is(err, metadb.ErrInactive), errors.Is(err, metadb.ErrSignInOff):
		h.auditLoginRefused(r, name, mintRefusal(err))
		h.endLogin(w, st.ID, mintRefusal(err))
		return
	case err != nil:
		writeRefusal(w, err)
		return
	}
	att.succeeded(name)
	h.auditCodeUsed(r, name, true, code)
	h.browserSignIns.passSecondFactor(st.DeviceRequest, p.ID, name, h.browserSignIns.now())
	writeNextDevice(w)
}

// deviceRequestOut is what the confirm page shows: the app's label and
// system, the request's return kind, the account, and when the sign-in runs
// out. otherAddress is the address the app asked from, set only when it is
// not this browser's.
type deviceRequestOut struct {
	Label        string    `json:"label"`
	Platform     string    `json:"platform"`
	PlatformName string    `json:"platformName"`
	Kind         string    `json:"kind"`
	Username     string    `json:"username"`
	DisplayName  string    `json:"displayName"`
	OtherAddress string    `json:"otherAddress,omitempty"`
	ExpiresAt    time.Time `json:"expiresAt"`
}

// parkedDeviceStart answers the start the request's sign-in cookie names
// parked at "device", reading it without taking it (deviceStart).
func (h *handler) parkedDeviceStart(r *http.Request, now time.Time) (metadb.LoginStart, error) {
	raw := loginCookieValue(r)
	if raw == "" {
		return metadb.LoginStart{}, metadb.ErrLoginExpired
	}
	return deviceStart(h.db.ParkedStart(raw, "device", now))
}

// deviceStart answers a start read at "device" only when it is an app's
// sign-in (purpose device), and ErrLoginExpired for any other: the confirm
// routes approve nothing for a start that some other flow parked there.
func deviceStart(st metadb.LoginStart, err error) (metadb.LoginStart, error) {
	if err == nil && st.Purpose != purposeDevice {
		return metadb.LoginStart{}, metadb.ErrLoginExpired
	}
	return st, err
}

// waitingRequest answers the app's request the start st names while it
// waits for st's login. A kind-code request while the administrator's
// typed-code switch is off is not answered, and codeOff reports it.
func (h *handler) waitingRequest(st metadb.LoginStart) (s browserSignIn, ok, codeOff bool) {
	s, ok = h.browserSignIns.waiting(st.DeviceRequest, st.ProviderID, h.browserSignIns.now())
	if ok && s.kind == returnCode && !h.codeSignInOn() {
		return browserSignIn{}, false, true
	}
	return s, ok, false
}

// deviceRequest is GET /api/web/login/device, the confirm page reading what
// it asks about, from the web app's own request (loginStepAccepted). It
// changes nothing. A sign-in cookie naming no start of an app's sign-in
// parked at "device" is 410 login-expired; a start whose app request is gone (lapsed, cancelled,
// answered, forgotten by a restart, or of kind code while sign-in by typed
// code is off) is 410 browser-sign-in-expired. → 200 deviceRequestOut,
// expiresAt the earlier of the start's expiry and the request's.
func (h *handler) deviceRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !h.loginStepAccepted(w, r) {
		return
	}
	st, err := h.parkedDeviceStart(r, time.Now())
	if err != nil {
		writeRefusal(w, err)
		return
	}
	s, ok, _ := h.waitingRequest(st)
	if !ok {
		writeBrowserSignInExpired(w)
		return
	}
	out := deviceRequestOut{Label: s.label, Platform: s.platform, PlatformName: signinannounce.PlatformName(s.platform),
		Kind: s.kind, Username: st.Username, DisplayName: st.VerifiedName, ExpiresAt: s.until}
	if st.ExpiresAt.Before(out.ExpiresAt) {
		out.ExpiresAt = st.ExpiresAt
	}
	if s.addrMark != h.linkAddrMark(r) {
		out.OtherAddress = s.addr
	}
	writeJSON(w, http.StatusOK, out)
}

var (
	// errTypeTheCode is a yes to a kind-code request that carries no code.
	errTypeTheCode = refuse(http.StatusBadRequest, "invalid", "Type the code your terminal shows.")
	// errNotTheCode is a yes whose code is not the request's.
	errNotTheCode = refuse(http.StatusBadRequest, "invalid", "That is not the code your terminal shows. Check it and type it again.")
)

// membershipUnknown is the refusal of a yes whose membership check found the
// login p's directory silent.
func membershipUnknown(p metadb.LoginProvider) error {
	label := p.Label
	if label == "" {
		label = "the company login"
	}
	return refuse(http.StatusServiceUnavailable, "provider-unavailable", "Couldn't reach "+label+" to check your membership. Try again.")
}

// memberAtYes is the membership check of a yes for the person id at the
// login p: nothing is asked when the last answer about them is a member's,
// less than deviceRecheckAge old, or when the login has no directory to ask
// (askDirectory), whose provider answered at the callback that parked the
// start; otherwise the directory is asked now. A
// member's answer is recorded (recordMember) and answers nil; a directory
// that does not answer, or answers no status, is membershipUnknown with
// silent set (logged), a person the pushed directory never sent
// (companylogin.ErrNotAssigned) no-access, not-picked, and anyone else
// no-access, not-a-member. memberNow
// asks the same directory at the other steps of a sign-in and reads no
// status as not a member.
func (h *handler) memberAtYes(ctx context.Context, roster companylogin.Roster, p metadb.LoginProvider, id metadb.Identity,
	now time.Time) (silent bool, err error) {
	if !h.askDirectory(roster) ||
		(id.LastCheckAt != nil && id.LastCheck == string(companylogin.StatusMember) && now.Sub(*id.LastCheckAt) < deviceRecheckAge) {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, loginFinishTimeout)
	defer cancel()
	status, err := roster.Check(ctx, companylogin.Identity{Subject: id.Subject})
	switch status {
	case companylogin.StatusMember:
		h.recordMember(p.ID, id.Subject, now)
		return false, nil
	case companylogin.StatusUnknown, "":
		log.Printf("company login %s: the directory did not answer at an app's sign-in: %v", p.ID, err)
		return true, membershipUnknown(p)
	}
	if errors.Is(err, companylogin.ErrNotAssigned) {
		return false, noAccess(reasonNotPicked)
	}
	return false, noAccess(reasonNotAMember)
}

// confirmDevice is POST /api/web/login/device-confirm {"approve": bool,
// "code"?: string}, the person's answer on the confirm page, from the web
// app's own request (loginStepAccepted: same-origin, the web client's
// header). In order:
//
//   - a body that does not decode strictly, or without approve (400);
//   - the start the sign-in cookie names parked at "device" is taken, one
//     use (none, unknown, expired, or not an app's sign-in: 410
//     login-expired);
//   - its app request must still wait for this login, and a kind-code one
//     only while sign-in by typed code is on (410 browser-sign-in-expired;
//     a code request found while the switch is off is burned, and a request
//     another browser approved is left for the app to collect);
//   - no burns the request (deny) → 200 {"approved": false};
//   - the login must still take a sign-in (provider-not-ready); the account
//     must still be able to sign in and the person still be bound to it
//     (no-access, with the reason suspended or signed-off, or none); kind
//     code never signs in an administrator (no-access,
//     admin-needs-password, which also ends the app's request:
//     adminOnTypedCode); the account must not be past its sign-in
//     meter (429 locked-out);
//   - a kind-code request needs the code (400 invalid);
//   - the membership check (memberAtYes): a silent directory is 503
//     provider-unavailable, and anyone but a member no-access, not-a-member;
//   - approve: a wrong code is 400 invalid, and the third burns the request
//     (410 browser-sign-in-expired); a request answered meanwhile is 410
//     browser-sign-in-expired.
//
// Yes → 200 {"approved": true}, with "returnTo" for a loopback or app
// return, counted on the account's sign-in meter. The refusals a person
// can retry (no code, a wrong code, a silent directory) park the start at
// "device" again under the same state and expiry and keep the sign-in
// cookie; every other answer drops it, and an answer that ends the
// sign-in for the person leaves the app's request waiting until it lapses
// or the app cancels it, except admin-needs-password, which ends it.
func (h *handler) confirmDevice(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !h.loginStepAccepted(w, r) {
		return
	}
	var req struct {
		Approve *bool  `json:"approve"`
		Code    string `json:"code"`
	}
	if !decodeJSONBody(w, r, 4<<10, &req) {
		return
	}
	if req.Approve == nil {
		writeErrorCode(w, http.StatusBadRequest, "invalid", `expected {"approve": true or false}`)
		return
	}
	raw := loginCookieValue(r)
	if raw == "" {
		h.endLogin(w, "", metadb.ErrLoginExpired)
		return
	}
	now := time.Now()
	st, err := deviceStart(h.db.TakeParkedStart(raw, "device", now))
	if err != nil {
		h.endLogin(w, "", err)
		return
	}
	b := &h.browserSignIns
	s, ok, codeOff := h.waitingRequest(st)
	if codeOff {
		b.deny(st.DeviceRequest, st.ProviderID, b.now())
	}
	if !ok {
		h.endLogin(w, "", errBrowserSignInExpired)
		return
	}
	if !*req.Approve {
		b.deny(st.DeviceRequest, st.ProviderID, b.now())
		clearLoginCookie(w)
		writeJSON(w, http.StatusOK, map[string]bool{"approved": false})
		return
	}
	// retry answers a refusal the person can try again after: the start is
	// parked at "device" again and the sign-in cookie kept.
	retry := func(rf error) {
		if err := h.db.ParkLoginStart(st, "device", now); err != nil {
			h.endLogin(w, "", err)
			return
		}
		writeRefusal(w, rf)
	}
	_, roster, p, err := h.readyLogin(r.Context(), st.ProviderID)
	if errors.Is(err, metadb.ErrNoSuchProvider) {
		err = providerNotReady("")
	}
	if err != nil {
		h.endLogin(w, "", err)
		return
	}
	u, err := h.db.User(st.Username)
	if errors.Is(err, metadb.ErrUserNotFound) {
		err = noAccess("")
	} else if err == nil {
		err = signInRefusal(u, now)
	}
	if err != nil {
		h.auditLoginRefused(r, u.Username, err)
		h.endLogin(w, "", err)
		return
	}
	id, err := h.db.IdentityBySubject(p.ID, st.VerifiedSubject)
	if errors.Is(err, metadb.ErrNoSuchIdentity) || (err == nil && id.Username != u.Username) {
		err = noAccess("")
	}
	if err != nil {
		h.auditLoginRefused(r, u.Username, err)
		h.endLogin(w, "", err)
		return
	}
	if rf := h.adminOnTypedCode(st, u); rf != nil {
		h.auditLoginRefused(r, u.Username, rf)
		h.endLogin(w, "", rf)
		return
	}
	if _, over := h.signInMeter.over(u.Username); over {
		h.endLogin(w, "", errTooManySignIns)
		return
	}
	if s.kind == returnCode && req.Code == "" {
		retry(errTypeTheCode)
		return
	}
	if silent, err := h.memberAtYes(r.Context(), roster, p, id, now); silent {
		retry(err)
		return
	} else if err != nil {
		h.auditLoginRefused(r, u.Username, err)
		h.endLogin(w, "", err)
		return
	}
	returnTo, ok, err := b.approve(st.DeviceRequest, p.ID, u.Username, id.Subject, req.Code, b.now())
	switch {
	case errors.Is(err, errWrongCode) && ok:
		retry(errNotTheCode)
		return
	case !ok:
		h.endLogin(w, "", errBrowserSignInExpired)
		return
	}
	h.signInMeter.spend(u.Username)
	clearLoginCookie(w)
	out := map[string]any{"approved": true}
	if returnTo != "" {
		out["returnTo"] = returnTo
	}
	writeJSON(w, http.StatusOK, out)
}

// adminOnTypedCode is the refusal of an app's sign-in by typed code for an
// administrator's account u (no-access, admin-needs-password), nil for any
// other start or account. It is asked as soon as the account is known (the
// callback, before a second factor is asked; the code step; the parked
// connect) and again at the yes, so an administrator never spends a code on
// a sign-in that cannot finish. Unlike every other refusal of the person,
// which leaves the app's request waiting for another try, this one can never
// finish, so it also ends the request with its reason (browserSignIns.refuse):
// the app's next poll answers the same refusal instead of waiting it out.
// The caller holds the start that names the request, so only the flow that
// could approve the request ends it.
func (h *handler) adminOnTypedCode(st metadb.LoginStart, u metadb.User) error {
	if st.Purpose != purposeDevice || !u.IsAdmin() {
		return nil
	}
	b := &h.browserSignIns
	if s, ok := b.waiting(st.DeviceRequest, st.ProviderID, b.now()); ok && s.kind == returnCode {
		b.refuse(st.DeviceRequest, st.ProviderID, reasonAdminNeedsPassword, b.now())
		return noAccess(reasonAdminNeedsPassword)
	}
	return nil
}

// passedFactor reports whether the password session tok passed the second
// factor of the account u: the account has a confirmed factor, confirmed
// before the second the session was signed in (sign-in times are kept to the
// second), so the sign-in asked for it. A factor confirmed in that second or
// later passes nothing.
func passedFactor(u metadb.User, tok metadb.Token) bool {
	return u.TwoFactorEnabled() && u.TOTPConfirmedAt.Before(tok.CreatedAt)
}
