package api

import (
	"net/http"

	"hyperdrop/server/internal/metadb"
)

// An account that owes a second factor (twoFactorRestricted) reaches only
// the routes in twoFactorSetupRoutes: signing in still mints, and the
// account may enrol, look after its own sign-ins and devices, draw the
// apps' screens and gate, and claim the server's first free name. h.auth
// refuses every other authenticated route with 403
// two-factor-setup-required, after the caller resolves and before the
// route runs, so the rule covers every gate built on it (h.read, h.admin,
// h.adminRead, h.webAuth). twofactorsetup_test.go walks api.go and drives
// every authenticated route missing from the map as such an account, so a
// new route is refused until it is listed here.

// setupRule decides whether a restricted account may make request r on a
// listed route.
type setupRule func(h *handler, r *http.Request) bool

// always admits every request on its route.
func always(*handler, *http.Request) bool { return true }

// twoFactorSetupRoutes is keyed by the matched mux pattern
// ("METHOD /pattern", r.Pattern), like cookieRoutes, so a HEAD on a GET
// route reads the GET route's entry. The unauthenticated routes (sign-in,
// the web sign-out, /api/health) never reach the check and are not listed.
var twoFactorSetupRoutes = map[string]setupRule{
	"GET /api/me":                   always,
	"GET /api/me/totp":              always,
	"POST /api/me/totp":             always,
	"POST /api/me/totp/confirm":     always,
	"POST /api/me/totp/recovery":    always,
	"DELETE /api/auth/token":        always,
	"PATCH /api/me/password":        always,
	"GET /api/me/tokens":            always,
	"DELETE /api/me/tokens/{id}":    always,
	"PUT /api/me/push":              always,
	"PUT /api/me/activity":          always,
	"GET /api/web/session":          always,
	"POST /api/web/session/elevate": always,
	"GET /api/usage":                always,
	"GET /api/server/settings":      always,
	"GET /api/local-addresses":      always,
	"GET /api/ddns":                 always,
	"GET /api/ddns/available":       always,
	"PUT /api/ddns":                 noFreeNameHeld,
	"DELETE /api/ddns":              cancelsAPendingName,
}

// noFreeNameHeld admits the free-name choice, and its retry after the
// owner approves it, while the server holds no free name: none chosen, or
// one whose enrolment is still pending. Changing a held name needs an
// account with a second factor.
func noFreeNameHeld(h *handler, _ *http.Request) bool {
	if h.ddns == nil {
		return false
	}
	st := h.ddns.Store().Snapshot()
	return st.Name == "" || st.Pending
}

// cancelsAPendingName admits the cancel of a pending free name, which
// serves nothing; releasing a held name needs an account with a second
// factor.
func cancelsAPendingName(_ *handler, r *http.Request) bool {
	return r.URL.Query().Get("pendingName") != ""
}

// twoFactorRestricted reports whether u, calling with tok, owes a second
// factor before it may use the server: an admin with no confirmed one.
func (h *handler) twoFactorRestricted(u metadb.User, tok metadb.Token) bool {
	return !u.TwoFactorEnabled() && u.Role == metadb.RoleAdmin
}

// twoFactorSetupAllows reports whether a restricted account may make r.
func (h *handler) twoFactorSetupAllows(r *http.Request) bool {
	rule, ok := twoFactorSetupRoutes[r.Pattern]
	return ok && rule(h, r)
}

// writeTwoFactorSetupRequired answers a restricted account's request on a
// route outside the setup routes.
func writeTwoFactorSetupRequired(w http.ResponseWriter) {
	writeErrorCode(w, http.StatusForbidden, "two-factor-setup-required", "Set up two-factor for this account first.")
}
