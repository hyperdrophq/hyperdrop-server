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
	// same limit and block. An unknown, spent or expired link counts, and
	// so does a paste whose body the link's kind refuses.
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

// setupRequest is the body of POST /api/web/login-setup/{token}: the
// details the provider's app was created with, the fields of every kind;
// the kind's shape refuses one it does not take.
type setupRequest struct {
	ClientID      string   `json:"clientId"`
	ClientSecret  string   `json:"clientSecret"`
	RosterToken   string   `json:"rosterToken"`
	Issuer        string   `json:"issuer"`
	TenantID      string   `json:"tenantId"`
	Domains       []string `json:"domains"`
	Label         string   `json:"label"`
	RequiredClaim string   `json:"requiredClaim"`
	RequiredValue string   `json:"requiredValue"`
}

// credentials is the paste as a credentials request, carrying no
// confirmation, workspaces or step-up.
func (s setupRequest) credentials() credentialsRequest {
	return credentialsRequest{ClientID: s.ClientID, ClientSecret: s.ClientSecret, RosterToken: s.RosterToken,
		Issuer: s.Issuer, TenantID: s.TenantID, Domains: s.Domains, Label: s.Label,
		RequiredClaim: s.RequiredClaim, RequiredValue: s.RequiredValue}
}

// startURL is where a browser starts a sign-in through the login id on
// base.
func startURL(base, id string) string { return base + "/login/" + url.PathEscape(id) + "/start" }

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
// read: {"server", "name", "kind"}, the server's name, how the login is
// named (kindName) and its kind, and for a kind whose paste page shows the
// addresses its app is created with (pasteSetup.addresses) "redirectUrl"
// and "startUrl", for any other "workspaceHint", the workspace the login
// already names ("" for none). It names nothing of the credentials the
// login holds or waits on. A link that is unknown, spent or expired is 410
// login-expired, counted on the address's paste-page lockout
// (setupGuessPrefix). On a locked server (loginUnlocked) a valid link
// answers the same refusal, uncounted and unspent.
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
	base, redirect, err := h.setupAddresses(p.ID)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := map[string]string{"server": serverName(base), "name": kindName(p), "kind": p.Kind}
	if k, ok := kindOf(p.Kind); ok && k.paste != nil && k.paste.addresses {
		out["redirectUrl"], out["startUrl"] = redirect, startURL(base, p.ID)
	} else {
		out["workspaceHint"] = p.Label
	}
	writeJSON(w, http.StatusOK, out)
}

// loginSetupSubmit is POST /api/web/login-setup/{token} (setupRequest), the
// paste page's answer, from whoever holds the link and no account. In
// order: the link's refusals are loginSetupInfo's, checked before anything
// else; a valid link on a locked server is provider-not-ready with the
// reason "code" (requireLoginUnlock); a login whose kind takes no paste is
// provider-not-ready. The body is decoded strictly and shaped by the kind
// (400 invalid, each value at most setupValueMax bytes, a field the kind
// does not take refused, with the kind's paste message when it has one:
// pasteSetup.refusal), a refusal counted as a wrong guess on the
// address's paste-page lockout; nothing is fetched before. The kind then
// reads the paste with its provider (pasteSetup.read: 400 invalid when the
// provider refuses it, 503 provider-unavailable when it does not answer,
// neither counted), and the credentials are stored, sealed, in the login's
// pending slot, replacing whatever waited there, which spends the link →
// 200 with the kind's answer. The login's live credentials, verification,
// on or off and built provider are untouched: the pasted credentials wait
// for an administrator, who confirms them or proves them by a test sign-in
// as the kind takes them. A refused paste leaves the link unspent, and no
// answer carries a pasted secret.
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
	if !ok || k.paste == nil || k.shape == nil {
		writeRefusal(w, providerNotReady(p.Label))
		return
	}
	var body setupRequest
	if !decodeJSONBody(w, r, 16<<10, &body) {
		att.failed(setupGuessTarget)
		return
	}
	req := body.credentials()
	if err := k.shape(h, &req); err != nil {
		att.failed(setupGuessTarget)
		if k.paste.refusal != "" {
			err = invalid(k.paste.refusal)
		}
		writeRefusal(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), setupCallTimeout)
	defer cancel()
	pc, answer, err := k.paste.read(h, ctx, p, req)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if err := h.db.StorePendingCredentials(raw, pc, now); err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, answer)
}

// credentialsShaped reports whether each value is set and at most
// setupValueMax bytes.
func credentialsShaped(values ...string) bool {
	for _, v := range values {
		if v == "" || len(v) > setupValueMax {
			return false
		}
	}
	return true
}
