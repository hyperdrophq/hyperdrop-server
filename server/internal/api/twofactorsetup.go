package api

import (
	"net/http"
	"strings"

	"hyperdrop/server/internal/ddns"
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
	"PUT /api/ddns":                 firstFreeNameSetup,
	"DELETE /api/ddns":              cancelsAPendingName,
}

// firstFreeNameSetup admits the free-name choice, and its retry after the
// owner approves it, only during first setup: the server holds no free name
// (one whose enrolment is still pending counts as none) and serves no
// domain but, at most, the free name its install asked for
// (HYPERDROP_DDNS_NAME adopts that name at boot whether or not the claim
// went through). Changing a held name, or moving a server that serves a
// domain of its own onto a free name, needs an account with a second factor.
func firstFreeNameSetup(h *handler, _ *http.Request) bool {
	if h.ddns == nil {
		return false
	}
	if st := h.ddns.Store().Snapshot(); st.Name != "" && !st.Pending {
		return false
	}
	d := h.dom.Current()
	return d == "" || strings.HasSuffix(d, "."+ddns.Zone)
}

// cancelsAPendingName admits the cancel of a pending free name, which
// serves nothing; releasing a held name needs an account with a second
// factor.
func cancelsAPendingName(_ *handler, r *http.Request) bool {
	return r.URL.Query().Get("pendingName") != ""
}

// twoFactorRestricted reports whether u, calling with tok, owes a second
// factor before it may use the server: an account with no confirmed one
// that is an admin, or whose tok was signed in at or after the second
// "require two-factor for every account" was turned on
// (requireTwoFactorSince). tok.CreatedAt is the sign-in time, which a
// password change's replacement token keeps, so a device signed in before
// the switch stays unrestricted.
func (h *handler) twoFactorRestricted(u metadb.User, tok metadb.Token) bool {
	if u.TwoFactorEnabled() {
		return false
	}
	if u.Role == metadb.RoleAdmin {
		return true
	}
	since, on := h.requireTwoFactorSince()
	return on && !tok.CreatedAt.Before(since)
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
