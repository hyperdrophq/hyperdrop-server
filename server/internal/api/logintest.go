package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// The test sign-in. The credentials an administrator saves for a login of a
// kind that proves them by test (loginKind.provesByTest) wait in the login's
// pending slot, and the only way out of it is this: the administrator signs
// in through the provider with them, and only a sign-in that finishes makes
// them the login's own. The route stores a start of purpose test naming the
// administrator's account, built from the pending credentials; the shared
// callback (loginCallback) finishes it with finishTest. A test mints no
// session, no token and no device approval, whatever its outcome. No state,
// code or token is ever logged.

const (
	// purposeTest is a start that proves a login's pending credentials for
	// the administrator it names.
	purposeTest = "test"
	// adminLoginsPage is the web client's page of the company logins, where
	// a test lands.
	adminLoginsPage = "/admin/teams/logins"
)

// errTestOtherPerson is a test signed in as someone else than the person the
// administrator's account is bound to at the login.
var errTestOtherPerson = &refusal{status: http.StatusConflict, code: "other-person",
	msg: "You signed in as a different person than this account is connected to."}

// testable is nil when the login p takes a test now: of a kind whose
// credentials are proven by test, with credentials in its pending slot. Any
// other login is the provider-not-ready refusal naming its label.
func testable(p metadb.LoginProvider) error {
	if k, ok := kindOf(p.Kind); !ok || !k.provesByTest || !p.HasPending {
		return providerNotReady(p.Label)
	}
	return nil
}

// pendingLogin builds the login p from the credentials in its pending slot
// (loginRegistry.pending), read once, and answers them beside the provider:
// a login that takes no test (testable), or whose slot is found empty, is
// provider-not-ready, and a provider that cannot be reached
// provider-unavailable.
func (h *handler) pendingLogin(ctx context.Context, p metadb.LoginProvider) (companylogin.Provider, metadb.PendingCredentials, error) {
	if err := testable(p); err != nil {
		return nil, metadb.PendingCredentials{}, err
	}
	prov, pc, err := h.logins.pending(ctx, p)
	if errors.Is(err, errNothingPending) {
		return nil, metadb.PendingCredentials{}, providerNotReady(p.Label)
	}
	if err != nil {
		return nil, metadb.PendingCredentials{}, unavailableIfUnreachable(err)
	}
	return prov, pc, nil
}

// pendingTenantIDs are the ids of the tenants pending credentials admit.
func pendingTenantIDs(pc metadb.PendingCredentials) []string {
	out := make([]string, 0, len(pc.Tenants))
	for _, t := range pc.Tenants {
		out = append(out, t.ID)
	}
	return out
}

// testLoginProvider is POST /api/login-providers/{id}/test
// {"currentPassword", "totp"}: an administrator (h.admin) proving the
// credentials waiting in the login's pending slot. In order: the caller is
// a web session (400 web-session-only for a bearer token); the body decodes
// strictly; the login exists (404 not-found); the server is unlocked
// (requireLoginUnlock); the login takes a test (testable:
// provider-not-ready); the step-up is sent (403 step-up-required), so a
// request without one never makes the server dial the provider; the
// provider builds from the pending credentials (pendingLogin:
// provider-unavailable when it cannot be reached); and the step-up holds
// (requireCurrentPasswordAndCode). Only then is a start of purpose test
// naming the caller's account stored, capped as a sign-in's and holding the
// person to the pending tenants (beginLoginFor), the sign-in cookie set to
// its state → 200 {"url": "<the provider's page>"}, which the web client
// sends the browser to. The login's being off or unverified does not matter
// here.
func (h *handler) testLoginProvider(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !h.webSessionOnly(w, r) {
		return
	}
	var req struct {
		stepUpCreds
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	p, err := h.db.LoginProvider(r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if err := h.requireLoginUnlock(); err != nil {
		writeRefusal(w, err)
		return
	}
	if err := testable(p); err != nil {
		writeRefusal(w, err)
		return
	}
	if req.CurrentPassword == "" {
		writeStepUpRequired(w)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), setupCallTimeout)
	defer cancel()
	prov, pc, err := h.pendingLogin(ctx, p)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	now := time.Now()
	authURL, state, err := h.beginLoginFor(r, prov, p, pendingTenantIDs(pc),
		metadb.LoginStart{Purpose: purposeTest, Username: reqUser(r).Username}, now)
	if held := (*loginStartHeld)(nil); errors.As(err, &held) {
		writeLoginStartHeld(w, held, now)
		return
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	setLoginCookie(w, state)
	writeJSON(w, http.StatusOK, map[string]string{"url": authURL})
}

// finishTest decides the consumed test start st at the login p, whose
// provider, built from the pending credentials proven, has just proved the
// person idn in their tenants through the redirect address redirect. The
// server must still be unlocked (requireLoginUnlock), and the account the
// start names must still be an administrator who can sign in (no-access,
// with its reason, otherwise). The account's identity at p decides the
// binding: with none, the person is bound to the account (identity-taken
// when they are another account's); bound to the same person, nothing is
// bound; bound to someone else, errTestOtherPerson. Then, in one write
// (metadb.AdoptPendingCredentials), proven becomes the login's credentials,
// stamped verified at now with redirect as their redirect address; that
// write refuses, changing nothing, when the slot no longer holds proven
// (login-expired) or the credentials belong to another workspace than the
// accounts bound to p (tenant-mismatch). On success the registry forgets
// the login, so its next sign-in builds from the new credentials. Nothing
// here mints a session or a token.
func (h *handler) finishTest(st metadb.LoginStart, p metadb.LoginProvider, proven metadb.PendingCredentials, redirect string,
	idn companylogin.Identity, now time.Time) error {
	if err := h.requireLoginUnlock(); err != nil {
		return err
	}
	u, err := h.db.User(st.Username)
	if errors.Is(err, metadb.ErrUserNotFound) {
		return noAccess("")
	}
	if err != nil {
		return err
	}
	if !u.IsAdmin() {
		return noAccess("")
	}
	if rf := signInRefusal(u, now); rf != nil {
		return rf
	}
	ids, err := h.db.AccountIdentities(u.Username)
	if err != nil {
		return err
	}
	var bind *metadb.Identity
	have := false
	for _, a := range ids[u.Username] {
		if a.ProviderID != p.ID {
			continue
		}
		have = true
		if a.Subject != idn.Subject {
			return errTestOtherPerson
		}
	}
	if !have {
		if held, err := h.db.IdentityBySubject(p.ID, idn.Subject); err == nil && held.Username != u.Username {
			return h.identityTaken(p, idn.Subject, u.Username)
		} else if err != nil && !errors.Is(err, metadb.ErrNoSuchIdentity) {
			return err
		}
		bind = &metadb.Identity{Subject: idn.Subject, Username: u.Username, Email: idn.Email, DisplayName: idn.DisplayName}
	}
	err = h.db.AdoptPendingCredentials(p.ID, metadb.Adoption{Proven: proven, RedirectURL: redirect, Bind: bind}, now)
	switch {
	case errors.Is(err, metadb.ErrIdentityTaken):
		return h.identityTaken(p, idn.Subject, u.Username)
	case errors.Is(err, metadb.ErrInactive), errors.Is(err, metadb.ErrSignInOff):
		return mintRefusal(err)
	case errors.Is(err, metadb.ErrUserNotFound):
		return noAccess("")
	case err != nil:
		return err
	}
	h.logins.forget(p.ID)
	h.logins.dropProof(p.ID)
	return nil
}
