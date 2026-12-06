package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/webapp"
)

// Setting a company login up: the server's own addresses the setup names
// (setupBase), what the provider's app is created with (its kind's), the
// texts sent to the people a login admits, and the paste page through which
// someone else hands over the app's credentials (loginSetupInfo,
// loginSetupSubmit). The sign-in address in a message or the announcement
// is built from the server's own address, never from a request. No secret,
// token or paste link is ever logged, and none is answered after its
// creation.

const (
	// setupCallTimeout bounds a route's calls to the provider together;
	// each call is held to its own 5 s by the provider package.
	setupCallTimeout = 20 * time.Second
	// setupValueMax bounds each credential a request carries.
	setupValueMax = 512
	// setupLinkMax bounds the paste link a request names; a longer one is
	// a guess that names no link.
	setupLinkMax = 128
	// setupGuessPrefix starts the key a paste page's wrong links count
	// under: the address key, apart from its password sign-ins, with the
	// same limit and block. An unknown, spent or expired link counts.
	setupGuessPrefix = "login-setup:"
	// setupGuessTarget is what a wrong link counts as a guess at.
	setupGuessTarget = "login-setup"
)

// The reasons a setup is refused for, beside provider-not-ready: no domain,
// the web client not served, a new redirect address no administrator's
// connect has come back through yet (redirectUntested), and no unlock code
// for the served domain (requireLoginUnlock).
const (
	notReadyDomain   = "domain"
	notReadyWeb      = "web"
	notReadyUntested = "untested"
	notReadyCode     = "code"
)

// setupNotReady refuses a setup the server cannot host now, naming what is
// missing: a domain to send the browser back to, the web client it lands
// in, or the unlock code a company login is started and widened with.
func setupNotReady(reason string) error {
	msg := "Give this server a domain first: the company login sends people back to it."
	switch reason {
	case notReadyWeb:
		msg = "Turn the web client on first: people sign in with the company login there."
	case notReadyCode:
		msg = "Sign in with Slack is by invitation: this server has no unlock code."
	}
	return &refusal{status: http.StatusConflict, code: "provider-not-ready", msg: msg, extra: map[string]any{"reason": reason}}
}

// redirectUntested refuses recording the new redirect address of the login
// labelled label before an administrator's own connect has come back
// through it.
func redirectUntested(label string) error {
	return &refusal{status: http.StatusConflict, code: "provider-not-ready",
		msg:   "Connect your own " + label + " account first: that tests the new address.",
		extra: map[string]any{"reason": notReadyUntested}}
}

// setupBase answers the origin the setup's addresses are built on:
// https://<served domain>, or Deployment.LoginRedirectBase when it is set.
// Without a domain, or with the web client not served, it is the
// provider-not-ready refusal naming which (setupNotReady).
func (h *handler) setupBase() (string, error) {
	base := h.loginBase()
	if base == "" {
		return "", setupNotReady(notReadyDomain)
	}
	if h.webState() != webapp.StateOn {
		return "", setupNotReady(notReadyWeb)
	}
	return base, nil
}

// setupAddresses answers the origin (setupBase) and the redirect address of
// the company login id.
func (h *handler) setupAddresses(id string) (base, redirect string, err error) {
	if base, err = h.setupBase(); err != nil {
		return "", "", err
	}
	if redirect, err = h.redirectURL(id); err != nil {
		return "", "", err
	}
	return base, redirect, nil
}

// serverName is how the setup's texts name this server: base's host.
func serverName(base string) string {
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		return u.Host
	}
	return base
}

// signInURL is the web client's sign-in page on base.
func signInURL(base string) string { return base + webPath(signInPage) }

// providerName is how the setup's texts name the login p: its label (the
// workspace's name), or its kind's own name before it has one.
func providerName(p metadb.LoginProvider) string {
	if p.Label != "" {
		return p.Label
	}
	return kindName(p)
}

// pickMessage is the message a picked person is sent: the sign-in link, the
// account it takes named by the workspace's label and the login's kind
// ("your Acme Slack account", or "your Slack account" for a login without a
// label), and how the apps sign in, by the button they show.
func pickMessage(name, server string, p metadb.LoginProvider, signIn string) string {
	greeting := "Hi"
	if name != "" {
		greeting += " " + name
	}
	kind := kindName(p)
	account := kind
	if p.Label != "" && p.Label != kind {
		account = p.Label + " " + kind
	}
	return greeting + ", you can now sign in to " + server + " with your " + account + " account: " + signIn +
		"\nIn the HyperDrop app on your phone or computer, enter " + server +
		" as the server address and choose Continue with " + kind + "."
}

// announcementText is what an administrator posts to the company when the
// login creates accounts on its own, naming the login by its kind as the
// sign-in button does.
func announcementText(server, kind, signIn string) string {
	return "Our HyperDrop server " + server + " now works with " + kind + ". Open " + signIn +
		" and choose Continue with " + kind + ". Already have a HyperDrop account? Choose I already have an account."
}

// setupRequest is the text an administrator sends whoever creates the
// provider's app: the link that creates it, and the paste link its
// credentials come back through.
func setupRequest(kind, server, createApp, paste string) string {
	return "I'm setting up sign-in with " + kind + " for our HyperDrop server " + server + ". Could you create the app for it?\n\n" +
		"1. Open this link, choose our workspace and create the app: " + createApp + "\n" +
		"2. Install the app to the workspace.\n" +
		"3. Paste its Client ID, Client Secret and Bot User OAuth Token here: " + paste + "\n\n" +
		"The paste link works once, for 7 days."
}

// providerFault is how a route answers a call to the provider that failed:
// the provider refusing (providerRefused) is refused, with the provider's
// own code in the message; anything else is logged with what and answered
// provider-unavailable.
func providerFault(err error, what string, refused func(code string) error) error {
	if code, ok := providerRefused(err); ok {
		return refused(code)
	}
	log.Printf("company login: %s: %v", what, err)
	return errProviderUnavailable
}

// admitSetupGuess admits a request to the paste page from the caller's
// address, or answers the lockout and reports false.
func (h *handler) admitSetupGuess(w http.ResponseWriter, r *http.Request, now time.Time) (*pwAttempt, bool) {
	att, until, ok := h.limits.login.admit(now, setupGuessPrefix+addrKey(clientIP(r)))
	if !ok {
		writeLoginLockedOut(w, until, now)
	}
	return att, ok
}

// setupLinkProvider answers the login the paste link raw opens. An
// unknown, spent or expired link is 410 login-expired, alike for each, and
// counts as a wrong guess on att.
func (h *handler) setupLinkProvider(att *pwAttempt, raw string, now time.Time) (metadb.LoginProvider, error) {
	if raw == "" || len(raw) > setupLinkMax {
		att.failed(setupGuessTarget)
		return metadb.LoginProvider{}, metadb.ErrLoginExpired
	}
	p, err := h.db.SetupLinkProvider(raw, now)
	if errors.Is(err, metadb.ErrLoginExpired) {
		att.failed(setupGuessTarget)
	}
	return p, err
}

// loginSetupInfo is GET /api/web/login-setup/{token}, the paste page's
// read: {"server", "name", "workspaceHint"}, the server's name, the
// provider kind's name and the workspace the login already names ("" for
// none). A link that is unknown, spent or expired is 410 login-expired,
// counted on the address's paste-page lockout (setupGuessPrefix). On a
// locked server (loginUnlocked) a valid link answers the same refusal,
// uncounted and unspent.
func (h *handler) loginSetupInfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// The paste page is the web client's own: a request any other page
	// makes a browser send is refused before it can count as a guess.
	if !h.loginStepAccepted(w, r) {
		return
	}
	now := time.Now()
	att, ok := h.admitSetupGuess(w, r, now)
	if !ok {
		return
	}
	defer att.abandon()
	p, err := h.setupLinkProvider(att, r.PathValue("token"), now)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if !h.loginUnlocked() {
		writeRefusal(w, metadb.ErrLoginExpired)
		return
	}
	base, err := h.setupBase()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"server": serverName(base), "name": kindName(p),
		"workspaceHint": p.Label})
}

// loginSetupSubmit is POST /api/web/login-setup/{token}
// {"clientId", "clientSecret", "rosterToken"}, the paste page's answer. The
// three values (each at most setupValueMax bytes) are verified with the
// provider (verifyCredentials: 400 invalid, 503 provider-unavailable) and
// then stored as the login's pending credentials, with the workspace they
// reach, which spends the link; an administrator sees that workspace and
// confirms them before they are used → {"workspace": "<the verified
// workspace's name>"}. The link's refusals are loginSetupInfo's, a valid
// link on a locked server is provider-not-ready with the reason "code"
// (requireLoginUnlock), and a refused or unverified paste leaves the link
// unspent.
func (h *handler) loginSetupSubmit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// The paste page is the web client's own: a request any other page
	// makes a browser send is refused before it can count as a guess.
	if !h.loginStepAccepted(w, r) {
		return
	}
	now := time.Now()
	att, ok := h.admitSetupGuess(w, r, now)
	if !ok {
		return
	}
	defer att.abandon()
	var req struct {
		ClientID     string `json:"clientId"`
		ClientSecret string `json:"clientSecret"`
		RosterToken  string `json:"rosterToken"`
	}
	if !decodeJSONBody(w, r, 16<<10, &req) {
		return
	}
	if !credentialsShaped(req.ClientID, req.ClientSecret, req.RosterToken) {
		writeErrorCode(w, http.StatusBadRequest, "invalid", `expected {"clientId", "clientSecret", "rosterToken"}`)
		return
	}
	raw := r.PathValue("token")
	p, err := h.setupLinkProvider(att, raw, now)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if err := h.requireLoginUnlock(); err != nil {
		writeRefusal(w, err)
		return
	}
	k, ok := kindOf(p.Kind)
	if !ok || k.paste == nil {
		writeRefusal(w, providerNotReady(p.Label))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), setupCallTimeout)
	defer cancel()
	ws, workspace, err := k.paste.verify(h, ctx, req.ClientID, req.ClientSecret, req.RosterToken)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if err := h.db.StorePendingCredentials(raw, metadb.PendingCredentials{ClientID: req.ClientID,
		ClientSecret: req.ClientSecret, RosterToken: req.RosterToken, Workspace: ws}, now); err != nil {
		writeRefusal(w, err)
		return
	}
	h.logins.forget(p.ID)
	writeJSON(w, http.StatusOK, map[string]string{"workspace": workspace})
}

// credentialsShaped reports whether the three credentials are each set and
// at most setupValueMax bytes.
func credentialsShaped(values ...string) bool {
	for _, v := range values {
		if v == "" || len(v) > setupValueMax {
			return false
		}
	}
	return true
}
