package api

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"hyperdrop/server/internal/auditlog"
	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/slack"
	"hyperdrop/server/internal/metadb"
)

// The Slack kind: Sign in with Slack and the Slack app's bot token for a
// directory the server reads. An administrator creates the app from a
// manifest (slackManifest), or has someone else create it and paste its
// credentials through a paste link.

// slackAppNameMax is the longest app name Slack takes.
const slackAppNameMax = 35

// slackEndpoints is where the registry reaches Slack.
type slackEndpoints = slack.Endpoints

// slackEndpointsOr answers e, or Slack's own addresses when e is the zero
// value.
func slackEndpointsOr(e slackEndpoints) slackEndpoints {
	if e == (slack.Endpoints{}) {
		return slack.Production()
	}
	return e
}

// slackKind is the Slack kind's entry in loginKinds.
func slackKind() loginKind {
	return loginKind{
		name:                  "Slack",
		directory:             dirPull,
		groups:                true,
		messages:              true,
		picks:                 true,
		rosterWithCredentials: true,
		build:                 slackBuild,
		shape:                 slackShape,
		credentials:           slackCredentials,
		publish:               slackPublish,
		refused:               slackRefused,
		paste: &pasteSetup{request: slackSetupRequest, read: slackPasteRead,
			values: func(_, redirect, _ string) map[string]string {
				return map[string]string{"slackEventsUrl": slackEventsURL(redirect)}
			},
			refusal: `expected {"clientId", "clientSecret", "rosterToken"}`},
	}
}

// slackShape takes a Slack credentials request in one of its three shapes:
// the three typed values with optional Signing Secret, {"confirmPending": true}, or "tenants" alone,
// with at most tenantsMax workspaces, and none of the fields only the other
// kinds take. A Slack login's credentials are proven by its bot token when
// they are saved, so it takes no "test".
func slackShape(_ *handler, req *credentialsRequest) error {
	if req.Test {
		return refuse(http.StatusBadRequest, "invalid",
			"A Slack login's details are proven when they are saved, so there is no test to start.")
	}
	typed := req.ClientID != "" || req.ClientSecret != "" || req.RosterToken != ""
	if key := req.SlackSigningSecret; key != "" && (!typed || len(key) < 16 || len(key) > 256 || strings.ContainsAny(key, " \r\n\t") || key == req.ClientSecret || key == req.RosterToken) {
		return invalid("Use the Signing Secret from Basic Information, or leave it blank for scheduled checks.")
	}
	foreign := req.Issuer != "" || req.TenantID != "" || req.Label != "" || req.RequiredClaim != "" ||
		req.RequiredValue != "" || req.Domains != nil || samlFieldsIn(*req)
	if foreign || (typed && (req.ConfirmPending || !credentialsShaped(req.ClientID, req.ClientSecret, req.RosterToken))) ||
		(!typed && !req.ConfirmPending && len(req.Tenants) == 0) || !tenantsShaped(req.Tenants) {
		return refuse(http.StatusBadRequest, "invalid",
			`expected {"clientId", "clientSecret", "rosterToken"}, {"confirmPending": true} or {"tenants": [...]}`)
	}
	return nil
}

// slackBuild builds a login's Slack from c; one Slack is both its provider
// and its roster.
func slackBuild(r *loginRegistry, _ context.Context, c kindConfig) (companylogin.Provider, companylogin.Roster, error) {
	s := slack.New(slack.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, RosterToken: c.RosterToken,
		EnterpriseID: c.EnterpriseID, Tenants: c.Tenants, Endpoints: r.endpoints, Clock: r.clock})
	return s, s, nil
}

// slackRefused answers Slack's own error code when err is Slack refusing a
// call (a *slack.APIError).
func slackRefused(err error) (string, bool) {
	var apiErr *slack.APIError
	if errors.As(err, &apiErr) {
		return apiErr.Code, true
	}
	return "", false
}

func slackEventsURL(redirect string) string {
	return strings.TrimSuffix(redirect, "/callback") + "/slack-events"
}

// POST /login/{id}/slack-events is independent of browser authentication.
// The challenge can precede enablement. A signed event only schedules a
// Web API read. Commit that work before acknowledging Slack's delivery.
func (h *handler) slackEvent(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	if len(r.Header.Values("X-Slack-Signature")) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	p, err := h.db.LoginProvider(r.PathValue("id"))
	if err != nil && !errors.Is(err, metadb.ErrNoSuchProvider) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if p.Kind != "slack" || !p.HasSlackSigningSecret || p.VerifiedAt == nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	keys, err := h.db.ProviderSecrets(p.ID)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	msg, err := slack.ParseSignedEvent(r.Header, body, keys.SlackSigningSecret, time.Now())
	if errors.Is(err, slack.ErrEventSignature) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if msg.Type == "url_verification" {
		if msg.Challenge == "" || len(msg.Challenge) > 1024 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"challenge": msg.Challenge})
		return
	}
	if !p.Enabled || msg.Type != "event_callback" || msg.Event.Type != "user_change" {
		w.WriteHeader(http.StatusOK)
		return
	}
	if !slices.Contains(tenantIDs(p), msg.Team) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	subject := msg.Event.User.ID
	if len(subject) == 0 || len(subject) > 256 || len(msg.EventID) == 0 || len(msg.EventID) > 128 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	queued, err := h.db.QueueSlackCheck(p.ID, subject, msg.EventID, *p.VerifiedAt, time.Now())
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if queued {
		select {
		case h.slackEvents.wake <- struct{}{}:
		default:
		}
	}
	w.WriteHeader(http.StatusOK)
}

// slackPublish adds the app's manifest and the link that creates the app
// from it to out.
func slackPublish(_ *handler, p metadb.LoginProvider, base, redirect string, out *providerOut) {
	out.SlackEventsURL = slackEventsURL(redirect)
	out.HasSlackSigningSecret = p.HasSlackSigningSecret
	out.Manifest = slackManifest(serverName(base), redirect)
	out.CreateAppURL = slackCreateAppURL(out.Manifest)
}

// slackSetupRequest is the text an administrator sends whoever creates the
// Slack app of the login p on server: the link that creates it from its
// manifest, and the paste link its credentials come back through.
func slackSetupRequest(p metadb.LoginProvider, server, redirect, _, paste string) (string, error) {
	return "I'm setting up sign-in with " + kindName(p) + " for our HyperDrop server " + server + ". Could you create the app for it?\n\n" +
		"1. Open this link, choose our workspace and create the app: " + slackCreateAppURL(slackManifest(server, redirect)) + "\n" +
		"2. Install the app to the workspace.\n" +
		"3. For prompt membership checks, include the Signing Secret from Basic Information. Paste the Client ID, Client Secret and Bot User OAuth Token here: " + paste + "\n\n" +
		"The paste link works once, for 7 days. If you include the Signing Secret, copy the Request URL before closing the page. After I confirm the details, use that URL in Event Subscriptions and add user_change as a bot event.", nil
}

// slackPasteRead verifies a pasted client id, secret and bot token by the
// bot token (verifyCredentials) and answers them with the workspace it
// reaches, and {"workspace": "<its name>"}. They wait in the pending slot
// until an administrator confirms them (confirmPending).
func slackPasteRead(h *handler, ctx context.Context, p metadb.LoginProvider, req credentialsRequest) (metadb.PendingCredentials, map[string]any, error) {
	ws, _, err := h.verifyCredentials(ctx, p.Kind, req.RosterToken)
	if err != nil {
		return metadb.PendingCredentials{}, nil, err
	}
	pc := metadb.PendingCredentials{ClientID: req.ClientID, ClientSecret: req.ClientSecret, RosterToken: req.RosterToken, SlackSigningSecret: req.SlackSigningSecret,
		Workspace: metadb.PendingWorkspace{TeamID: ws.TeamID, Name: ws.Name, EnterpriseID: ws.EnterpriseID,
			EnterpriseName: ws.EnterpriseName}}
	return pc, map[string]any{"workspace": workspaceName(ws)}, nil
}

// slackManifest is the Slack app manifest (YAML) a company login on server
// is created with: its name, a bot named HyperDrop whose messages tab takes
// no replies, the one redirect address, the sign-in's user scopes and the
// directory's bot scopes (workspace details, members, emails, messages
// and the user groups), and installable across an organisation. It never
// turns PKCE on: Slack's PKCE makes the app a public client for good. A
// name past Slack's limit is HyperDrop alone.
func slackManifest(server, redirect string) string {
	name := "HyperDrop (" + server + ")"
	if len(name) > slackAppNameMax {
		name = "HyperDrop"
	}
	var b strings.Builder
	b.WriteString("display_information:\n  name: " + strconv.Quote(name) + "\n")
	b.WriteString("features:\n  app_home:\n    messages_tab_enabled: true\n    messages_tab_read_only_enabled: true\n")
	b.WriteString("  bot_user:\n    display_name: HyperDrop\n")
	b.WriteString("oauth_config:\n  redirect_urls:\n    - " + strconv.Quote(redirect) + "\n")
	b.WriteString("  scopes:\n    user:\n      - openid\n      - email\n      - profile\n")
	b.WriteString("    bot:\n      - users:read\n      - users:read.email\n      - chat:write\n      - usergroups:read\n      - team:read\n")
	b.WriteString("settings:\n  org_deploy_enabled: true\n")
	return b.String()
}

// slackCreateAppURL opens Slack's new-app page with the manifest filled in.
func slackCreateAppURL(manifest string) string {
	return "https://api.slack.com/apps?new_app=1&manifest_yaml=" + url.QueryEscape(manifest)
}

// verifyCredentials checks the bot token against Slack (slack.Verify) and
// answers what it is installed in: a token Slack refuses is 400 invalid, no
// answer provider-unavailable.
func (h *handler) verifyCredentials(ctx context.Context, kind, token string) (slack.Workspace, []slack.LoginTenantChoice, error) {
	ws, choices, err := slack.Verify(ctx, h.logins.endpoints, token)
	if err != nil {
		return ws, nil, providerFault(err, "verifying credentials", func(code string) error {
			if code == "missing_scope" {
				return refuse(http.StatusBadRequest, "invalid",
					"Slack needs permission to verify the workspace (missing_scope). In OAuth & Permissions, add team:read under Bot Token Scopes, reinstall the app, then paste the current Bot User OAuth Token.")
			}
			return refuse(http.StatusBadRequest, "invalid",
				loginKinds[kind].name+" refused these details ("+code+"). Check the bot token and try again.")
		})
	}
	return ws, choices, nil
}

// workspaceName is the name a verified install goes by: its workspace's, or
// its organisation's for an install across one.
func workspaceName(ws slack.Workspace) string {
	if ws.TeamID == "" {
		return ws.EnterpriseName
	}
	return ws.Name
}

// slackCredentials is postProviderCredentials for a Slack login p.
func slackCredentials(h *handler, w http.ResponseWriter, r *http.Request, p metadb.LoginProvider, req credentialsRequest) {
	id := p.ID
	typed := req.ClientID != "" || req.ClientSecret != "" || req.RosterToken != ""
	_, redirect, err := h.setupAddresses(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	clientID, secrets := req.ClientID, metadb.ProviderSecrets{ClientSecret: req.ClientSecret, RosterToken: req.RosterToken, SlackSigningSecret: req.SlackSigningSecret}
	var pasted *metadb.PendingWorkspace
	switch {
	case req.ConfirmPending:
		pc, err := h.db.PendingCredentials(id)
		if err != nil {
			writeRefusal(w, err)
			return
		}
		if pc.RosterToken == "" {
			writeErrorCode(w, http.StatusNotFound, "not-found", "No details are waiting for confirmation.")
			return
		}
		clientID, secrets = pc.ClientID, metadb.ProviderSecrets{ClientSecret: pc.ClientSecret, RosterToken: pc.RosterToken, SlackSigningSecret: pc.SlackSigningSecret}
		pasted = &pc.Workspace
	case !typed:
		if !p.HasCredentials {
			writeRefusal(w, providerNotReady(p.Label))
			return
		}
		if secrets, err = h.db.ProviderSecrets(id); err != nil {
			writeRefusal(w, err)
			return
		}
		clientID = p.ClientID
	}
	ctx, cancel := context.WithTimeout(r.Context(), setupCallTimeout)
	defer cancel()
	ws, choices, err := h.verifyCredentials(ctx, p.Kind, secrets.RosterToken)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if pasted != nil && (pasted.TeamID != ws.TeamID || pasted.EnterpriseID != ws.EnterpriseID) {
		writeErrorCode(w, http.StatusBadRequest, "invalid",
			"These details reach another workspace than when they were pasted. Ask for them to be pasted again.")
		return
	}
	out := credentialsOut{Workspace: workspaceOut{ws.TeamID, workspaceName(ws), ws.EnterpriseID, ws.EnterpriseName}, Choices: []tenantOut{}}
	for _, c := range choices {
		out.Choices = append(out.Choices, tenantOut{c.TeamID, c.Name})
	}
	tenants, err := h.tickedTenants(ctx, ws, choices, req.Tenants, secrets.RosterToken)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if len(tenants) == 0 {
		writeJSON(w, http.StatusOK, out)
		return
	}
	if n, err := h.db.ProviderIdentityCount(id); err != nil {
		writeRefusal(w, err)
		return
	} else if n > 0 && metadb.TenantsMismatch(p, ws.EnterpriseID, tenants) {
		writeRefusal(w, metadb.ErrTenantMismatch)
		return
	}
	if !h.requireStepUp(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	defer h.logins.forget(id)
	label := out.Workspace.Name
	if label == "" {
		label = tenants[0].Label
	}
	if err := h.db.SetProviderCredentials(id, clientID, label, ws.EnterpriseID, tenants, secrets, redirect, time.Now()); err != nil {
		writeRefusal(w, err)
		return
	}
	saved, err := h.db.LoginProvider(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	h.auditLogin(r, auditlog.ActLoginCredentials, saved, nil)
	po, err := h.providerOut(saved)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out.Saved, out.Provider = true, &po
	writeJSON(w, http.StatusOK, out)
}

// tickedTenants answers the workspaces a verified install ws admits: a
// workspace install its one workspace, whatever was ticked (a tick outside
// it is 400 invalid); an organisation install the ticked ones, each one of
// the choices and answering the provider's team.info (400 invalid
// otherwise), none when none was ticked.
func (h *handler) tickedTenants(ctx context.Context, ws slack.Workspace, choices []slack.LoginTenantChoice, ticked []string,
	token string) ([]metadb.LoginTenant, error) {
	offered := map[string]string{}
	for _, c := range choices {
		offered[c.TeamID] = c.Name
	}
	for _, t := range ticked {
		if _, ok := offered[t]; !ok {
			return nil, refuse(http.StatusBadRequest, "invalid", "The workspace "+t+" is not one these details reach.")
		}
	}
	if ws.TeamID != "" {
		return []metadb.LoginTenant{{ID: ws.TeamID, Label: offered[ws.TeamID]}}, nil
	}
	var out []metadb.LoginTenant
	for _, t := range ticked {
		if slices.ContainsFunc(out, func(l metadb.LoginTenant) bool { return l.ID == t }) {
			continue
		}
		info, err := slack.TeamInfo(ctx, h.logins.endpoints, token, t)
		if err != nil {
			return nil, providerFault(err, "reading a workspace", func(code string) error {
				return refuse(http.StatusBadRequest, "invalid", "The workspace "+t+" does not answer ("+code+"). Add the app to it first.")
			})
		}
		out = append(out, metadb.LoginTenant{ID: t, Label: info.Name})
	}
	return out, nil
}
