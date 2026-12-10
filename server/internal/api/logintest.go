package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"time"

	"hyperdrop/server/internal/auditlog"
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

// errPendingChanged is a test naming a save that is no longer the one
// waiting in the login's pending slot: another save or a paste replaced it
// after the administrator's page read the login.
var errPendingChanged = &refusal{status: http.StatusConflict, code: "pending-changed",
	msg: "Other details wait now. Check them before you test."}

// errNoPendingNamed is a test that names no waiting save.
var errNoPendingNamed = invalid("Name the waiting details to test.")

// testable is nil when the login p takes a test now: of a kind whose
// credentials are proven by test, with credentials in its pending slot. Any
// other login is the provider-not-ready refusal naming its label.
func testable(p metadb.LoginProvider) error {
	if k, ok := kindOf(p.Kind); !ok || !k.provesByTest || !p.HasPending {
		return providerNotReady(p.Label)
	}
	return nil
}

// pendingSlot reads the login p's pending slot once (loginRegistry.pendingSlot):
// the credentials and the digest of the save that stored them. A login that
// takes no test (testable), or whose slot is found empty, is
// provider-not-ready.
func (h *handler) pendingSlot(p metadb.LoginProvider) (metadb.PendingCredentials, string, error) {
	if err := testable(p); err != nil {
		return metadb.PendingCredentials{}, "", err
	}
	pc, digest, err := h.logins.pendingSlot(p)
	if errors.Is(err, errNothingPending) {
		return metadb.PendingCredentials{}, "", providerNotReady(p.Label)
	}
	return pc, digest, err
}

// buildPending builds the login p from pc, read from its pending slot
// (loginRegistry.buildPending); a provider that cannot be reached is
// provider-unavailable.
func (h *handler) buildPending(ctx context.Context, p metadb.LoginProvider, pc metadb.PendingCredentials) (companylogin.Provider, error) {
	prov, err := h.logins.buildPending(ctx, p, pc)
	return prov, unavailableIfUnreachable(err)
}

// sameSave reports whether the test start st was built from the save whose
// digest is digest; a test start naming no save matches none.
func sameSave(st metadb.LoginStart, digest string) bool {
	return st.PendingDigest != "" && subtle.ConstantTimeCompare([]byte(st.PendingDigest), []byte(digest)) == 1
}

// pendingTenantIDs are the ids of the tenants pending credentials admit.
func pendingTenantIDs(pc metadb.PendingCredentials) []string {
	out := make([]string, 0, len(pc.Tenants))
	for _, t := range pc.Tenants {
		out = append(out, t.ID)
	}
	return out
}

// testHold is a test start's place on the caps of the sign-ins in flight
// (holdLoginStart), taken before anything is fetched for the start: the
// start's raw state, when the place was taken, and whether a start was
// stored under it.
type testHold struct {
	state string
	now   time.Time
	begun bool
}

// holdTest takes the place of a test start at the login p
// (holdLoginStart) and answers it; past a cap (429 locked-out, or 503), or
// on a server that cannot take the browser back (provider-not-ready), it
// writes the refusal itself and answers nil. Its caller defers releaseTest.
func (h *handler) holdTest(w http.ResponseWriter, r *http.Request, p metadb.LoginProvider) *testHold {
	now := time.Now()
	state, err := h.holdLoginStart(r, p, now)
	if held := (*loginStartHeld)(nil); errors.As(err, &held) {
		writeLoginStartHeld(w, held, now)
		return nil
	}
	if err != nil {
		writeRefusal(w, err)
		return nil
	}
	return &testHold{state: state, now: now}
}

// releaseTest gives the place th holds back unless a start was stored
// under it; a nil th holds none.
func (h *handler) releaseTest(th *testHold) {
	if th != nil && !th.begun {
		h.loginStarts.release(th.state)
	}
}

// beginTest stores the test start whose place th holds at the login p,
// from prov, built from the pending credentials pc of the save whose digest
// is digest: a start of purpose test naming the caller's account and that
// digest, holding the person to pc's tenants (beginLoginFor). It sets the
// sign-in cookie to the start's state and answers the provider's page, or
// the refusal (the stored starts' cap: a *loginStartHeld;
// provider-not-ready), which its caller writes (writeTestRefusal). Both the
// test route and a save that starts its test (testSaved) store their start
// here.
func (h *handler) beginTest(w http.ResponseWriter, r *http.Request, th *testHold, prov companylogin.Provider,
	p metadb.LoginProvider, pc metadb.PendingCredentials, digest string) (string, error) {
	authURL, err := h.beginLoginFor(r, prov, p, pendingTenantIDs(pc),
		metadb.LoginStart{Purpose: purposeTest, Username: reqUser(r).Username, PendingDigest: digest}, th.state, th.now)
	if err != nil {
		return "", err
	}
	th.begun = true
	setLoginCookie(w, th.state)
	return authURL, nil
}

// writeTestRefusal writes err, a refusal met starting a test whose place th
// holds, or after a save that starts none (th nil): a *loginStartHeld as
// writeLoginStartHeld answers it, any other as writeRefusal does. saved, when set, is the digest of the save the same
// request made before it was refused, answered beside the refusal as
// "saved", so the caller tells its own save from any other waiting.
func writeTestRefusal(w http.ResponseWriter, th *testHold, err error, saved string) {
	var extra map[string]any
	if saved != "" {
		extra = map[string]any{"saved": saved}
	}
	if held := (*loginStartHeld)(nil); errors.As(err, &held) {
		writeLoginStartHeldWith(w, held, th.now, extra)
		return
	}
	writeRefusalWith(w, err, extra)
}

// testSaved starts the test of the save the caller has just made to the
// login p's pending slot, whose digest is saved (metadb.SavePendingSlot),
// under the place th holds. The slot is read back once (pendingSlot) and
// must still hold that very save: any save made since, even of the same
// values, replaced it (410 login-expired). The provider is built from it
// (buildPending: provider-unavailable when it cannot be reached) and the
// start stored (beginTest), which answers the provider's page. A refusal
// stores no start and is written here, naming saved (writeTestRefusal);
// it answers false.
func (h *handler) testSaved(w http.ResponseWriter, r *http.Request, th *testHold, p metadb.LoginProvider,
	saved string) (string, bool) {
	authURL, err := h.startSaved(w, r, th, p, saved)
	if err != nil {
		writeTestRefusal(w, th, err, saved)
		return "", false
	}
	return authURL, true
}

// startSaved is testSaved's start, answering its refusal unwritten.
func (h *handler) startSaved(w http.ResponseWriter, r *http.Request, th *testHold, p metadb.LoginProvider,
	saved string) (string, error) {
	pc, digest, err := h.pendingSlot(p)
	if err != nil {
		return "", err
	}
	if digest != saved {
		return "", metadb.ErrLoginExpired
	}
	ctx, cancel := context.WithTimeout(r.Context(), setupCallTimeout)
	defer cancel()
	prov, err := h.buildPending(ctx, p, pc)
	if err != nil {
		return "", err
	}
	return h.beginTest(w, r, th, prov, p, pc, digest)
}

// testLoginProvider is POST /api/login-providers/{id}/test
// {"pending", "currentPassword", "totp"}: an administrator (h.admin)
// proving the credentials waiting in the login's pending slot, "pending"
// naming the save the administrator's page shows (the login's pending.id).
// In order: the caller is a web session (400 web-session-only for a bearer
// token); the body decodes strictly; the login exists (404 not-found); the
// server is unlocked (requireLoginUnlock); the login takes a test
// (testable: provider-not-ready); the step-up is sent (403
// step-up-required), so a request without one never makes the server dial
// the provider; "pending" is set (400 invalid); the pending slot is read
// once (pendingSlot) and must hold the save "pending" names (409
// pending-changed when another save or a paste replaced it), before the
// step-up counts, a place on the caps is taken or a start is stored; the
// start takes its place on the caps as a sign-in's does, before anything
// is fetched (holdTest: 429 locked-out, or 503); the provider is built from
// the slot (buildPending: provider-unavailable when it cannot be reached),
// never kept and never answered from a failed build's memory; and the
// step-up holds (requireCurrentPasswordAndCode). Only then is the start
// stored for that save (beginTest) → 200 {"url": "<the provider's page>"},
// which the web client sends the browser to. The login's being off or unverified does not matter
// here. A save of the credentials route with "test" starts its test through
// the same beginTest (testSaved).
func (h *handler) testLoginProvider(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !h.webSessionOnly(w, r) {
		return
	}
	var req struct {
		Pending string `json:"pending"`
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
	if req.Pending == "" {
		writeRefusal(w, errNoPendingNamed)
		return
	}
	pc, digest, err := h.pendingSlot(p)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.Pending), []byte(digest)) != 1 {
		writeRefusal(w, errPendingChanged)
		return
	}
	th := h.holdTest(w, r, p)
	if th == nil {
		return
	}
	defer h.releaseTest(th)
	ctx, cancel := context.WithTimeout(r.Context(), setupCallTimeout)
	defer cancel()
	prov, err := h.buildPending(ctx, p, pc)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	authURL, err := h.beginTest(w, r, th, prov, p, pc, digest)
	if err != nil {
		writeTestRefusal(w, th, err, "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": authURL})
}

// finishTest decides the consumed test start st at the login p, whose provider,
// built from the pending credentials proven, has just proved the person idn in
// their tenants through the redirect address redirect. The server must still be
// unlocked (requireLoginUnlock), and the account the start names must still be
// an administrator who can sign in (no-access, with its reason, otherwise). The
// account's identity at p decides the binding: with none, the person is bound
// to the account (identity-taken when they are another account's); bound to the
// same person, nothing is bound; bound to someone else, errTestOtherPerson.
// Then, in one write (metadb.AdoptPendingCredentialsGroups), proven becomes the
// login's credentials, stamped verified at now with redirect as their redirect
// address; that write refuses, changing nothing, when the slot no longer holds
// proven (login-expired), the credentials belong to another workspace than the
// accounts bound to p (tenant-mismatch), or they carry another SCIM match than
// the live details while p holds a SCIM token (conflict). On success the
// registry forgets the login, so its next sign-in builds from the new
// credentials, and the test, the adoption, any binding and the changes that
// binding made to the HyperDrop groups of the login's pushed groups are recorded
// as the administrator's, by the callback request r. Nothing here mints a
// session or a token.
func (h *handler) finishTest(r *http.Request, st metadb.LoginStart, p metadb.LoginProvider, proven metadb.PendingCredentials, redirect string,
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
	groups, err := h.db.AdoptPendingCredentialsGroups(p.ID, metadb.Adoption{Proven: proven, RedirectURL: redirect, Bind: bind}, now)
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
	h.auditAdopted(r, u.Username, p.ID, bind != nil)
	h.auditBoundGroups(r, u.Username, auditlog.ViaWebSession, groups)
	return nil
}
