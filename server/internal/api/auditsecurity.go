package api

import (
	"errors"
	"net/http"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/totp"
)

// The Sign-in and account security entries. A sign-in names the account
// and how it came (auditlog.SignedIn); a refused sign-in is a visitor's,
// with the account it was aimed at as the target only when one is known
// (a name typed that names no account is not kept); a refused step-up is
// the signed-in account's. A refusal the lockout makes is written once per
// block: an address blocked writes one entry for its block, and a block of
// the account (its lane, its codes, its step-ups) one for the account's
// block, however many addresses meet it. Every helper returns at once with
// the log off, before it reads or builds anything.

// The sign-in methods an entry names beside metadb's SignInMethod values:
// an invite spent, and an app's company sign-in approved with the code it
// showed typed in the browser.
const (
	signInByInvite = "invite"
	signInByCode   = "code"
)

// lockoutWriter answers a lockout's refusal, until being when it ends.
type lockoutWriter = func(w http.ResponseWriter, until, now time.Time)

// auditSignIn records the account name's sign-in by method on the device
// labelled device, kept as the token list keeps it.
func (h *handler) auditSignIn(r *http.Request, name, method, device string) {
	if !h.auditLog.On() {
		return
	}
	h.audit(r, auditlog.ActSignIn, auditWhat{Actor: name,
		Detail: auditlog.SignedIn{Method: method, Device: metadb.ClampLabel(device)}})
}

// auditSignInRefused records a sign-in refused with code (and reason, for
// no-access), aimed at the account name ("" for none known).
func (h *handler) auditSignInRefused(r *http.Request, account, code, reason string) {
	if !h.auditLog.On() {
		return
	}
	h.audit(r, auditlog.ActSignInRefused, auditWhat{Target: account, Result: code,
		Detail: auditlog.Refused{Code: code, Reason: reason}})
}

// auditPasswordRefused records a password sign-in refused with code,
// aimed at the name typed, which the entry names only when it is an
// account's.
func (h *handler) auditPasswordRefused(r *http.Request, typed, code string) {
	if !h.auditLog.On() {
		return
	}
	h.auditSignInRefused(r, h.accountNamed(typed), code, "")
}

// accountNamed is the account the name typed at a sign-in names, "" when
// none does.
func (h *handler) accountNamed(typed string) string {
	if !metadb.ValidUsername(typed) {
		return ""
	}
	u, err := h.db.User(typed)
	if err != nil {
		return ""
	}
	return u.Username
}

// auditSignInLockedOut records a password sign-in (or its code) the login
// lockout refuses until until, once per block: a block of the caller's
// address once per address, any other (the account's lane, its codes, its
// sign-in meter) once per account name, keyed by what (a name typed that
// names no account keys under it too, and is not recorded).
func (h *handler) auditSignInLockedOut(r *http.Request, typed, what string, until, now time.Time) {
	if !h.auditLog.On() {
		return
	}
	key := h.shareOnceKey("sign-in-"+what, signInLaneKey(typed))
	if h.addressBlocked(r, now) {
		key = h.onceKey(r, "sign-in-locked-out", "")
	}
	if !h.auditOnce.admit(key, h.auditLog.Now(), until.Sub(now), h.auditLog.On) {
		return
	}
	h.auditPasswordRefused(r, typed, "locked-out")
}

// addressBlocked reports whether the login lockout blocks the caller's
// address (any of addrKeys) at now.
func (h *handler) addressBlocked(r *http.Request, now time.Time) bool {
	for _, k := range addrKeys(clientIP(r)) {
		if h.limits.login.blocked(k, now) {
			return true
		}
	}
	return false
}

// signInLockout is write recording, once per block, the refusal it
// answers for the name typed; with the log off it is write itself.
func (h *handler) signInLockout(r *http.Request, typed, what string, write lockoutWriter) lockoutWriter {
	if !h.auditLog.On() {
		return write
	}
	return func(w http.ResponseWriter, until, now time.Time) {
		write(w, until, now)
		h.auditSignInLockedOut(r, typed, what, until, now)
	}
}

// auditStepUpRefused records the signed-in caller's step-up refused with
// code (wrong-password, totp-invalid).
func (h *handler) auditStepUpRefused(r *http.Request, code string) {
	if !h.auditLog.On() {
		return
	}
	h.audit(r, auditlog.ActStepUpRefused, auditWhat{Result: code, Detail: auditlog.Refused{Code: code}})
}

// stepUpLockout is writeStepUpLockedOut recording the refusal as
// step-up-refused locked-out once per account and block; with the log off
// it is writeStepUpLockedOut itself.
func (h *handler) stepUpLockout(r *http.Request) lockoutWriter {
	if !h.auditLog.On() {
		return writeStepUpLockedOut
	}
	return func(w http.ResponseWriter, until, now time.Time) {
		writeStepUpLockedOut(w, until, now)
		h.auditStepUpLockedOut(r, until, now)
	}
}

// auditStepUpLockedOut records the caller's step-up the lockout refuses
// until until, once per account and block.
func (h *handler) auditStepUpLockedOut(r *http.Request, until, now time.Time) {
	if !h.auditLog.On() {
		return
	}
	if !h.auditOnce.admit(h.shareOnceKey("step-up-locked-out", reqUser(r).Username), h.auditLog.Now(), until.Sub(now), h.auditLog.On) {
		return
	}
	h.auditStepUpRefused(r, "locked-out")
}

// auditCodeUsed records a recovery code spent by the account name, when
// code, which its second factor accepted, is one: an authenticator code is
// totp.Digits digits, and a recovery code is longer. An account with no
// second factor accepts any code and spends none.
func (h *handler) auditCodeUsed(r *http.Request, name string, factor bool, code string) {
	if !h.auditLog.On() || !factor || len(totp.Normalize(code)) == totp.Digits {
		return
	}
	h.audit(r, auditlog.ActRecoveryCodeUsed, auditWhat{Actor: name})
}

// auditAccount records action by the request's signed-in account, about
// target ("" for none).
func (h *handler) auditAccount(r *http.Request, action, target string) {
	if !h.auditLog.On() {
		return
	}
	h.audit(r, action, auditWhat{Target: target})
}

// auditSignedOut records the web session labelled label of the account
// name ended by its own browser.
func (h *handler) auditSignedOut(r *http.Request, name, label string) {
	if !h.auditLog.On() {
		return
	}
	h.audit(r, auditlog.ActSignOut, auditWhat{Actor: name, Via: auditlog.ViaWebSession, Target: label})
}

// auditRevoked records the caller's tokens revoked (ids, the revoke's
// answer): the caller's own token as sign-out, every other as
// device-revoked, each naming its label as u, read before the revoke,
// holds it.
func (h *handler) auditRevoked(r *http.Request, u metadb.User, callerID string, ids []string) {
	if !h.auditLog.On() {
		return
	}
	for _, id := range ids {
		label := ""
		for _, tok := range u.Tokens {
			if tok.ID == id {
				label = tok.Label
			}
		}
		action := auditlog.ActDeviceRevoked
		if id == callerID {
			action = auditlog.ActSignOut
		}
		h.audit(r, action, auditWhat{Target: label})
	}
}

// auditLoginRefused records a company sign-in the provider confirmed and
// the server refused, err being the refusal: no-access (with its reason) or
// not-a-member; any other refusal is not recorded. account is the account
// the person signs in to, "" for none.
func (h *handler) auditLoginRefused(r *http.Request, account string, err error) {
	if !h.auditLog.On() || err == nil {
		return
	}
	rf := refusalOf(err)
	if rf.code != "no-access" && rf.code != "not-a-member" {
		return
	}
	reason, _ := rf.extra["reason"].(string)
	h.auditSignInRefused(r, account, rf.code, reason)
}

// auditAccountRefused records a password sign-in refused by the state of
// account, whose password matched: suspended or expired (ErrInactive), or
// its sign-in off (ErrSignInOff), as the same no-access refusal a company
// sign-in records. Any other error is not recorded here.
func (h *handler) auditAccountRefused(r *http.Request, account string, err error) {
	if !errors.Is(err, metadb.ErrInactive) && !errors.Is(err, metadb.ErrSignInOff) {
		return
	}
	h.auditLoginRefused(r, account, mintRefusal(err))
}

// signingIn reports whether the start st is a sign-in: a browser's or an
// app's, not a connect or a test.
func signingIn(st metadb.LoginStart) bool {
	return st.Purpose == purposeSignIn || st.Purpose == purposeDevice
}

// auditLoginRefusedFor is auditLoginRefused for the person subject at the
// login providerID, naming the account they are bound to, if any.
func (h *handler) auditLoginRefusedFor(r *http.Request, providerID, subject string, err error) {
	if !h.auditLog.On() || err == nil {
		return
	}
	account := ""
	if id, ierr := h.db.IdentityBySubject(providerID, subject); ierr == nil {
		account = id.Username
	}
	h.auditLoginRefused(r, account, err)
}
