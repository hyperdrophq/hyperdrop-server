package api

import (
	"net/url"

	"hyperdrop/core/loginunlock"
	"hyperdrop/server/internal/metadb"
)

// The company login unlock: a server starts or widens a company login only
// while it holds an unlock code (hyperdrop/core/loginunlock) one of
// Deployment.LoginUnlockKeys signed for exactly the domain it serves. An
// operator stores the code with `hyperdrop-server company-login unlock`;
// no route takes one. A login that exists keeps working on a locked
// server: its sign-ins, its messages, the membership recheck, the daily
// sync and every route that reads, narrows or ends it are not gated.

// loginUnlocked reports whether this server may start or widen a company
// login now: the stored code opens against Deployment.LoginUnlockKeys and
// names the host of loginBase, compared as loginunlock.NormalDomain
// (lowercase, a trailing dot trimmed; no parent or child domain). A server
// with no domain, no key, no code, or a code that fails either check is
// locked. Nothing is cached: an operator's lock, a new code and a changed
// domain each show at the next request.
func (h *handler) loginUnlocked() bool {
	base := h.loginBase()
	if base == "" || len(h.dep.LoginUnlockKeys) == 0 {
		return false
	}
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" {
		return false
	}
	code, err := h.db.LoginUnlockCode()
	if err != nil || code == "" {
		return false
	}
	st, err := loginunlock.Open(code, h.dep.LoginUnlockKeys)
	return err == nil && st.Domain == loginunlock.NormalDomain(u.Hostname())
}

// requireLoginUnlock is nil on an unlocked server (loginUnlocked) and the
// provider-not-ready refusal otherwise: reason "domain" when the server
// serves no domain, which no code can name, else reason "code". A gated
// route calls it once its body is known to be well formed and before it
// asks for a step-up, so a refused request spends no code.
func (h *handler) requireLoginUnlock() error {
	if h.loginUnlocked() {
		return nil
	}
	if h.loginBase() == "" {
		return setupNotReady(notReadyDomain)
	}
	return setupNotReady(notReadyCode)
}

// boundAt reports whether the account username is bound to a person at the
// company login providerID. Such an account connecting again admits nobody
// new, so the lock lets it through.
func (h *handler) boundAt(username, providerID string) bool {
	id, err := h.db.IdentityOf(username)
	return err == nil && id.ProviderID == providerID
}

// owesRedirect reports whether the company login providerID owes its
// provider a new redirect address (newRedirect). An unknown login owes
// none.
func (h *handler) owesRedirect(providerID string) bool {
	p, err := h.db.LoginProvider(providerID)
	return err == nil && h.newRedirect(p) != ""
}

// followsAlready reports whether the group g follows the user group
// externalID of the login providerID, so following it again reaches no
// further.
func followsAlready(g metadb.Group, providerID, externalID string) bool {
	return g.ProviderID == providerID && sameUserGroup(g.ExternalID, externalID)
}
