package api

import "net/http"

// What a web session cookie may call. The cookie is the web client's
// credential on the app origin, so an /api route that answers uploaded
// bytes there would serve them first-party to whatever page holds the
// session, and a route that mints or answers a bearer token would hand a
// browser the long-lived credential it is never meant to hold. h.auth
// therefore judges a cookie caller by the route's class, read from the
// matched mux pattern, before it looks the session up: only cookieJSON
// takes the session, and the other two answer 401 web-session-refused.
//
// POST /api/web/session also reads the known-browser cookie
// (__Host-hd_known, knownbrowser.go), which grants nothing but a lane: it
// picks the sign-in lane the attempt counts on, and no route takes it as a
// credential.
//
// cookieroutes_test.go walks api.go and fails on an /api route with no
// entry and on an entry naming no route. A route with no entry reads as
// cookieNever, the zero class, so a missing entry refuses rather than
// serves.
type cookieClass int

const (
	// cookieNever: the route mints or answers a bearer token, or exists
	// for installed apps alone (device links, push, console activity, the
	// relay of a Live Share, the LAN shortcut, the binary and web bundle
	// uploads, the code an app opens the web client with).
	cookieNever cookieClass = iota
	// cookieBytes: the route answers file bytes or other non-JSON content
	// on the app origin.
	cookieBytes
	// cookieJSON: the route answers JSON the web client may call.
	cookieJSON
)

// cookieRoutes classifies every /api route api.go registers, keyed by its
// mux pattern. The unauthenticated routes never read the cookie; they are
// classified so the walk is complete.
var cookieRoutes = map[string]cookieClass{
	"GET /api/health":                  cookieJSON,
	"POST /api/auth/login":             cookieNever,
	"POST /api/auth/invite":            cookieNever,
	"POST /api/auth/device-link/claim": cookieNever,
	"POST /api/auth/device-link/poll":  cookieNever,
	"DELETE /api/auth/token":           cookieNever,

	"POST /api/web/session":         cookieJSON,
	"GET /api/web/session":          cookieJSON,
	"DELETE /api/web/session":       cookieJSON,
	"POST /api/web/session/elevate": cookieJSON,
	"POST /api/web/session/handoff": cookieJSON,
	"POST /api/web/handoff":         cookieNever,

	"GET /api/web/login-options":         cookieJSON,
	"POST /api/web/login/choose":         cookieJSON,
	"POST /api/web/login/code":           cookieJSON,
	"GET /api/web/login/device":          cookieJSON,
	"POST /api/web/login/device-confirm": cookieJSON,

	"POST /api/me/identities/{provider}/connect":     cookieJSON,
	"DELETE /api/me/identities/{provider}":           cookieJSON,
	"POST /api/users/{name}/identities":              cookieJSON,
	"DELETE /api/users/{name}/identities/{provider}": cookieJSON,

	"GET /api/login-providers":                                    cookieJSON,
	"POST /api/login-providers":                                   cookieJSON,
	"GET /api/login-providers/{id}":                               cookieJSON,
	"PATCH /api/login-providers/{id}":                             cookieJSON,
	"DELETE /api/login-providers/{id}":                            cookieJSON,
	"POST /api/login-providers/{id}/credentials":                  cookieJSON,
	"DELETE /api/login-providers/{id}/credentials":                cookieJSON,
	"POST /api/login-providers/{id}/directory":                    cookieJSON,
	"POST /api/login-providers/{id}/scim-token":                   cookieJSON,
	"DELETE /api/login-providers/{id}/scim-token":                 cookieJSON,
	"GET /api/login-providers/{id}/scim-people":                   cookieJSON,
	"POST /api/login-providers/{id}/scim-people/{scimId}/resolve": cookieJSON,
	"POST /api/login-providers/{id}/test":                         cookieJSON,
	"POST /api/login-providers/{id}/setup-link":                   cookieJSON,
	"GET /api/login-providers/{id}/members":                       cookieJSON,
	"GET /api/login-providers/{id}/picks":                         cookieJSON,
	"POST /api/login-providers/{id}/picks":                        cookieJSON,
	"POST /api/login-providers/{id}/picks/{subject}/message":      cookieJSON,
	"DELETE /api/login-providers/{id}/picks/{subject}":            cookieJSON,
	"GET /api/login-providers/{id}/announcement":                  cookieJSON,
	"GET /api/login-providers/{id}/usergroups":                    cookieJSON,
	"GET /api/web/login-setup/{token}":                            cookieJSON,
	"POST /api/web/login-setup/{token}":                           cookieJSON,

	"POST /api/web/phone-sign-in":            cookieJSON,
	"POST /api/web/phone-sign-in/poll":       cookieJSON,
	"POST /api/me/web-sign-ins/claim":        cookieNever,
	"POST /api/me/web-sign-ins/{id}/approve": cookieNever,
	"POST /api/me/web-sign-ins/{id}/deny":    cookieNever,

	"POST /api/auth/desktop-sign-in":             cookieNever,
	"POST /api/auth/desktop-sign-in/poll":        cookieNever,
	"POST /api/me/desktop-sign-ins/claim":        cookieNever,
	"POST /api/me/desktop-sign-ins/{id}/approve": cookieNever,
	"POST /api/me/desktop-sign-ins/{id}/deny":    cookieNever,
	"POST /api/me/desktop-sign-ins/expect":       cookieNever,
	"GET /api/me/desktop-sign-ins/{id}":          cookieNever,
	"POST /api/auth/desktop-sign-in/arrive":      cookieNever,

	"POST /api/auth/browser-sign-in":        cookieNever,
	"POST /api/auth/browser-sign-in/cancel": cookieNever,
	"POST /api/auth/browser-sign-in/poll":   cookieNever,

	"GET /api/me":                cookieJSON,
	"GET /api/local-addresses":   cookieNever,
	"GET /api/me/tokens":         cookieJSON,
	"DELETE /api/me/tokens/{id}": cookieJSON,

	"POST /api/me/agent-links":               cookieNever,
	"POST /api/me/device-links":              cookieNever,
	"GET /api/me/device-links/{id}":          cookieNever,
	"POST /api/me/device-links/{id}/renew":   cookieNever,
	"POST /api/me/device-links/{id}/approve": cookieNever,
	"POST /api/me/device-links/{id}/deny":    cookieNever,

	"PATCH /api/me/password":               cookieJSON,
	"GET /api/me/push":                     cookieNever,
	"PUT /api/me/push":                     cookieNever,
	"DELETE /api/me/push":                  cookieNever,
	"PUT /api/me/activity":                 cookieNever,
	"POST /api/me/positions":               cookieJSON,
	"GET /api/me/positions/{share}/{slug}": cookieJSON,
	"GET /api/me/presence":                 cookieJSON,

	"GET /api/me/totp":                  cookieJSON,
	"POST /api/me/totp":                 cookieJSON,
	"POST /api/me/totp/confirm":         cookieJSON,
	"DELETE /api/me/totp":               cookieJSON,
	"POST /api/me/totp/recovery":        cookieJSON,
	"POST /api/me/totp/replace":         cookieJSON,
	"POST /api/me/totp/replace/confirm": cookieJSON,
	"DELETE /api/users/{name}/totp":     cookieJSON,

	"POST /api/server/update":               cookieNever,
	"POST /api/server/update/latest":        cookieJSON,
	"GET /api/server/settings":              cookieJSON,
	"PATCH /api/server/settings":            cookieJSON,
	"POST /api/server/sharing-pause":        cookieJSON,
	"POST /api/server/who-sees-whom/answer": cookieJSON,
	"PUT /api/server/web":                   cookieNever,

	"POST /api/shares":        cookieJSON,
	"GET /api/shares":         cookieJSON,
	"GET /api/shares/watch":   cookieJSON,
	"GET /api/shares/changes": cookieJSON,
	"GET /api/shares/files":   cookieJSON,
	"POST /api/shares/delete": cookieJSON,
	"POST /api/shares/edit":   cookieJSON,
	"GET /api/shares/{id}":    cookieJSON,
	"GET /api/sources":        cookieJSON,
	"GET /api/sources/browse": cookieJSON,
	"GET /api/sources/file":   cookieBytes,

	"PUT /api/shares/{id}/files/{path...}":      cookieJSON,
	"DELETE /api/shares/{id}/files/{path...}":   cookieJSON,
	"POST /api/shares/{id}/move":                cookieJSON,
	"POST /api/shares/{id}/duplicate":           cookieJSON,
	"POST /api/shares/{id}/file-links":          cookieJSON,
	"DELETE /api/shares/{id}/file-links/{slug}": cookieJSON,
	"POST /api/shares/{id}/folders":             cookieJSON,
	"DELETE /api/shares/{id}/folders/{path...}": cookieJSON,
	"POST /api/shares/{id}/batch":               cookieJSON,
	"PUT /api/shares/{id}/poster":               cookieJSON,
	"DELETE /api/shares/{id}/poster":            cookieJSON,
	"POST /api/shares/{id}/thumbs":              cookieJSON,
	"PUT /api/shares/{id}/thumbs/{slug}":        cookieJSON,
	"PUT /api/shares/{id}/gallery":              cookieJSON,
	"GET /api/downloads":                        cookieJSON,
	"GET /api/shares/{id}/poster":               cookieBytes,
	"GET /api/shares/{id}/thumbs/{slug}":        cookieBytes,
	"GET /api/shares/{id}/text":                 cookieJSON,
	"GET /api/shares/{id}/content":              cookieJSON,
	"GET /api/shares/{id}/content/{path...}":    cookieJSON,
	"POST /api/shares/{id}/search":              cookieJSON,
	"GET /api/shares/{id}/uploads/{path...}":    cookieJSON,
	"PUT /api/shares/{id}/preparing/{path...}":  cookieJSON,
	"PATCH /api/shares/{id}":                    cookieJSON,
	"POST /api/shares/{id}/download-ticket":     cookieJSON,
	"POST /api/shares/{id}/preview-ticket":      cookieJSON,
	"POST /api/shares/{id}/open":                cookieJSON,
	"DELETE /api/shares/{id}":                   cookieJSON,

	"GET /api/shared-with-me":                      cookieJSON,
	"GET /api/shared-with-me/changes":              cookieJSON,
	"GET /api/people":                              cookieJSON,
	"GET /api/shares/{id}/people":                  cookieJSON,
	"POST /api/shares/{id}/people":                 cookieJSON,
	"PATCH /api/shares/{id}/people/{kind}/{name}":  cookieJSON,
	"DELETE /api/shares/{id}/people/{kind}/{name}": cookieJSON,
	"GET /api/shares/{id}/history":                 cookieJSON,
	"POST /api/shares/{id}/owner":                  cookieJSON,
	"GET /api/groups":                              cookieJSON,
	"POST /api/groups":                             cookieJSON,
	"GET /api/groups/{id}":                         cookieJSON,
	"PATCH /api/groups/{id}":                       cookieJSON,
	"DELETE /api/groups/{id}":                      cookieJSON,
	"PUT /api/groups/{id}/members/{name}":          cookieJSON,
	"DELETE /api/groups/{id}/members/{name}":       cookieJSON,
	"POST /api/groups/{id}/sync":                   cookieJSON,
	"GET /api/users/{name}/shares":                 cookieJSON,

	// An atomic publish is how a client pushes a build: the owner's bearer
	// only, since the web client has no publish surface.
	"POST /api/shares/{id}/publishes":              cookieNever,
	"POST /api/shares/{id}/publishes/{pid}/commit": cookieNever,
	"DELETE /api/shares/{id}/publishes/{pid}":      cookieNever,
	// The upload routes stage into a publish when the request names one
	// (?publish=): publishQueryRoutes.

	"POST /api/live-share":                  cookieNever,
	"GET /api/live-share/{id}/jobs":         cookieNever,
	"POST /api/live-share/jobs/{job}":       cookieNever,
	"POST /api/live-share/jobs/{job}/error": cookieNever,
	"PATCH /api/live-share/{id}":            cookieNever,
	"DELETE /api/live-share/{id}":           cookieNever,

	"GET /api/users":           cookieJSON,
	"POST /api/users":          cookieJSON,
	"GET /api/users/{name}":    cookieJSON,
	"PATCH /api/users/{name}":  cookieJSON,
	"DELETE /api/users/{name}": cookieJSON,
	"GET /api/usage":           cookieJSON,
	"GET /api/admin/log":       cookieBytes,
	"POST /api/speedtest":      cookieJSON,

	"GET /api/domain":                      cookieJSON,
	"PUT /api/domain":                      cookieJSON,
	"DELETE /api/domain/forwards/{domain}": cookieJSON,
	"GET /api/ddns":                        cookieJSON,
	"GET /api/connectivity":                cookieJSON,
	"PUT /api/connectivity":                cookieJSON,
	"POST /api/connectivity/check":         cookieJSON,
	"GET /api/ddns/available":              cookieJSON,
	"PUT /api/ddns":                        cookieJSON,
	"DELETE /api/ddns":                     cookieJSON,
	"GET /api/audit":                       cookieJSON,
	"POST /api/audit/export-ticket":        cookieJSON,
	"GET /api/audit/export":                cookieBytes,
}

// publishQueryRoutes are the cookieJSON routes that stage into an atomic
// publish, or read a staged upload, when the request names one
// (?publish=<pid>). A publish is the owner's bearer only, so a cookie caller
// naming one, even with an empty value, is judged cookieNever.
var publishQueryRoutes = map[string]bool{
	"PUT /api/shares/{id}/files/{path...}":   true,
	"POST /api/shares/{id}/batch":            true,
	"GET /api/shares/{id}/uploads/{path...}": true,
}

// cookieClassOf is a request's cookie class: its route's, and cookieNever
// for a publishQueryRoutes route whose query names a publish.
func cookieClassOf(r *http.Request) cookieClass {
	if publishQueryRoutes[r.Pattern] && r.URL.Query().Has("publish") {
		return cookieNever
	}
	return cookieRoutes[r.Pattern]
}
