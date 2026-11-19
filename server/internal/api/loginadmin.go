package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/slack"
	"hyperdrop/server/internal/metadb"
)

// The admin routes that set a company login up (/api/login-providers):
// create it, give it credentials (typed, or pasted by someone else through a
// one-use link and confirmed), tick an organisation's workspaces, decide who
// signs in (accounts created on their own, or people picked), and turn it on
// or off. Every route is an admin's on a Teams server; a write from the web
// needs the session elevated, and the ones that change who can sign in or
// hand out a way to configure the login take the caller's step-up, checked
// after every refusal the request would get anyway, so a refusal spends no
// code. Every write to a login forgets the provider the registry built from
// it (loginRegistry.forget). No answer carries a secret or a token.

const (
	// pickBatchMax bounds the people one request picks.
	pickBatchMax = 50
	// tenantsMax bounds the workspaces one request ticks.
	tenantsMax = 500
	// pickMessageEvery is how soon a picked person may be sent the sign-in
	// link again.
	pickMessageEvery = time.Minute
	// memberQueryMax bounds a member search.
	memberQueryMax = 100
	// memberCursorMax bounds the directory cursor a request carries.
	memberCursorMax = 1024
	// pickMessagesTimeout bounds the messages one pick request sends
	// together; a message past it is reported not sent.
	pickMessagesTimeout = 30 * time.Second
)

var (
	errMatchFirst = refuse(http.StatusConflict, "match-first",
		"Match the accounts this server already has to their people first, or skip that step.")
	errTeamsOffToEnable = refuse(http.StatusConflict, "teams-off", "Turn Teams on before turning a company login on.")
)

// tenantOut is one workspace a login admits, or one it could.
type tenantOut struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// providerOut is a company login as the admin screens read it: every stored
// field but the secrets, how many accounts sign in with it alone
// (accounts, the ones turning it off signs out), and, while the server can
// host the setup, its redirect address, its app's manifest and the link that
// creates the app (notReady names what is missing otherwise).
type providerOut struct {
	ID                  string      `json:"id"`
	Kind                string      `json:"kind"`
	Name                string      `json:"name"`
	Label               string      `json:"label"`
	Issuer              string      `json:"issuer"`
	ClientID            string      `json:"clientId"`
	EnterpriseID        string      `json:"enterpriseId"`
	AutoCreate          bool        `json:"autoCreate"`
	Enabled             bool        `json:"enabled"`
	DefaultQuotaBytes   int64       `json:"defaultQuotaBytes"`
	CreatedAt           time.Time   `json:"createdAt"`
	VerifiedAt          *time.Time  `json:"verifiedAt"`
	HasCredentials      bool        `json:"hasCredentials"`
	HasPending          bool        `json:"hasPending"`
	NeedsRedirect       string      `json:"needsRedirect"`
	UnknownSince        *time.Time  `json:"unknownSince"`
	Tenants             []tenantOut `json:"tenants"`
	VerifiedRedirectURL string      `json:"verifiedRedirectURL"`
	MatchDone           bool        `json:"matchDone"`
	Accounts            int         `json:"accounts"`
	RedirectURL         string      `json:"redirectURL,omitempty"`
	Manifest            string      `json:"manifest,omitempty"`
	CreateAppURL        string      `json:"createAppURL,omitempty"`
	NotReady            string      `json:"notReady,omitempty"`
}

func (h *handler) providerOut(p metadb.LoginProvider) (providerOut, error) {
	out := providerOut{ID: p.ID, Kind: p.Kind, Name: providerKindNames[p.Kind], Label: p.Label, Issuer: p.Issuer,
		ClientID: p.ClientID, EnterpriseID: p.EnterpriseID, AutoCreate: p.AutoCreate, Enabled: p.Enabled,
		DefaultQuotaBytes: p.DefaultQuotaBytes, CreatedAt: p.CreatedAt, VerifiedAt: p.VerifiedAt,
		HasCredentials: p.HasCredentials, HasPending: p.HasPending, NeedsRedirect: p.NeedsRedirect,
		UnknownSince: p.UnknownSince, Tenants: []tenantOut{}, VerifiedRedirectURL: p.RedirectURL, MatchDone: p.MatchDone}
	for _, t := range p.Tenants {
		out.Tenants = append(out.Tenants, tenantOut{t.ID, t.Label})
	}
	n, err := h.db.ProviderAccountCount(p.ID)
	if err != nil {
		return out, err
	}
	out.Accounts = n
	base, redirect, err := h.setupAddresses(p.ID)
	var rf *refusal
	switch {
	case errors.As(err, &rf):
		out.NotReady, _ = rf.extra["reason"].(string)
	case err != nil:
		return out, err
	case p.Kind == "slack":
		out.RedirectURL = redirect
		out.Manifest = slackManifest(serverName(base), redirect)
		out.CreateAppURL = slackCreateAppURL(out.Manifest)
	}
	return out, nil
}

// writeProvider answers the login id as providerOut, with extra fields
// beside it.
func (h *handler) writeProvider(w http.ResponseWriter, status int, id string, extra map[string]any) {
	p, err := h.db.LoginProvider(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out, err := h.providerOut(p)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if len(extra) == 0 {
		writeJSON(w, status, out)
		return
	}
	writeJSON(w, status, struct {
		providerOut
		SignedOut any `json:"signedOut,omitempty"`
	}{out, extra["signedOut"]})
}

// listLoginProviders is GET /api/login-providers → {"providers": [...]}.
func (h *handler) listLoginProviders(w http.ResponseWriter, r *http.Request) {
	list, err := h.db.LoginProviders()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := []providerOut{}
	for _, p := range list {
		o, err := h.providerOut(p)
		if err != nil {
			writeRefusal(w, err)
			return
		}
		out = append(out, o)
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": out})
}

// getLoginProvider is GET /api/login-providers/{id} → providerOut.
func (h *handler) getLoginProvider(w http.ResponseWriter, r *http.Request) {
	h.writeProvider(w, http.StatusOK, r.PathValue("id"), nil)
}

// createLoginProvider is POST /api/login-providers {"kind",
// "defaultQuotaBytes"}: a kind this server names and a quota of at least 0
// (400 invalid otherwise). The server must be able to host the setup
// (setupBase: provider-not-ready naming the domain or the web client). The
// login is stored off, without credentials (409 provider-exists while one
// exists) → 201 providerOut.
func (h *handler) createLoginProvider(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind              string `json:"kind"`
		DefaultQuotaBytes *int64 `json:"defaultQuotaBytes"`
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	if providerKindNames[req.Kind] == "" || req.DefaultQuotaBytes == nil || *req.DefaultQuotaBytes < 0 {
		writeErrorCode(w, http.StatusBadRequest, "invalid", `expected {"kind": "slack", "defaultQuotaBytes": <bytes, 0 for no limit>}`)
		return
	}
	if _, err := h.setupBase(); err != nil {
		writeRefusal(w, err)
		return
	}
	p, err := h.db.CreateLoginProvider(req.Kind, *req.DefaultQuotaBytes, time.Now())
	if err != nil {
		writeRefusal(w, err)
		return
	}
	h.logins.forget(p.ID)
	h.writeProvider(w, http.StatusCreated, p.ID, nil)
}

// patchLoginProvider is PATCH /api/login-providers/{id} {"autoCreate",
// "defaultQuotaBytes", "matchDone", "enabled", "currentPassword", "totp"},
// any of the first four. In order: a quota below 0 or nothing to change is
// 400 invalid; an unknown login 404; auto-create turned on while the match
// step is not done (matchDone, stored or sent) and an account of the
// Everyone group that is no administrator has no identity is 409
// match-first; "enabled": true is refused 409 teams-off while Teams is off
// and provider-not-ready without verified credentials or with the server
// unable to host the login (setupBase). A change of "enabled" then takes the
// step-up. Turning the login off signs out every account that signs in with
// it alone (never an administrator); the answer is providerOut, with
// "signedOut" (how many) when "enabled" was sent false.
func (h *handler) patchLoginProvider(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AutoCreate        *bool  `json:"autoCreate"`
		DefaultQuotaBytes *int64 `json:"defaultQuotaBytes"`
		MatchDone         *bool  `json:"matchDone"`
		Enabled           *bool  `json:"enabled"`
		stepUpCreds
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	if (req.AutoCreate == nil && req.DefaultQuotaBytes == nil && req.MatchDone == nil && req.Enabled == nil) ||
		(req.DefaultQuotaBytes != nil && *req.DefaultQuotaBytes < 0) {
		writeErrorCode(w, http.StatusBadRequest, "invalid",
			`expected any of {"autoCreate": bool, "defaultQuotaBytes": <bytes>, "matchDone": bool, "enabled": bool}`)
		return
	}
	id := r.PathValue("id")
	p, err := h.db.LoginProvider(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	matchDone := p.MatchDone
	if req.MatchDone != nil {
		matchDone = *req.MatchDone
	}
	if req.AutoCreate != nil && *req.AutoCreate && !p.AutoCreate && !matchDone {
		n, err := h.db.UnmatchedTeamAccounts()
		if err != nil {
			writeRefusal(w, err)
			return
		}
		if n > 0 {
			writeRefusal(w, errMatchFirst)
			return
		}
	}
	if req.Enabled != nil && *req.Enabled {
		if !h.teamsOnNow() {
			writeRefusal(w, errTeamsOffToEnable)
			return
		}
		if !p.HasCredentials || p.VerifiedAt == nil {
			writeRefusal(w, providerNotReady(p.Label))
			return
		}
		if _, _, err := h.setupAddresses(id); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if req.Enabled != nil && !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	defer h.logins.forget(id)
	if req.MatchDone != nil {
		if err := h.db.SetProviderMatchDone(id, *req.MatchDone); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if req.AutoCreate != nil || req.DefaultQuotaBytes != nil {
		auto, quota := p.AutoCreate, p.DefaultQuotaBytes
		if req.AutoCreate != nil {
			auto = *req.AutoCreate
		}
		if req.DefaultQuotaBytes != nil {
			quota = *req.DefaultQuotaBytes
		}
		if err := h.db.SetProviderAdmission(id, auto, quota); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	var extra map[string]any
	if req.Enabled != nil {
		signedOut, err := h.db.SetProviderEnabled(id, *req.Enabled)
		switch {
		case errors.Is(err, metadb.ErrTeamsOff):
			err = errTeamsOffToEnable
		case errors.Is(err, metadb.ErrProviderNotReady):
			err = providerNotReady(p.Label)
		}
		if err != nil {
			writeRefusal(w, err)
			return
		}
		if !*req.Enabled {
			extra = map[string]any{"signedOut": signedOut}
		}
	}
	h.writeProvider(w, http.StatusOK, id, extra)
}

// writeSignedOut answers how many accounts a write signed out, as
// {"signedOut": n}; 0 is written too.
func writeSignedOut(w http.ResponseWriter, n int) {
	writeJSON(w, http.StatusOK, map[string]int{"signedOut": n})
}

// deleteLoginProvider is DELETE /api/login-providers/{id}
// {"currentPassword", "totp"}: an unknown login is 404, one that accounts
// are bound to 409 provider-in-use (before the step-up), then the step-up,
// then the login and its picks and paste link are gone → 204.
func (h *handler) deleteLoginProvider(w http.ResponseWriter, r *http.Request) {
	var req stepUpCreds
	if !decodeOptionalJSONBody(w, r, 64<<10, &req) {
		return
	}
	id := r.PathValue("id")
	if _, err := h.db.LoginProvider(id); err != nil {
		writeRefusal(w, err)
		return
	}
	if n, err := h.db.ProviderIdentityCount(id); err != nil {
		writeRefusal(w, err)
		return
	} else if n > 0 {
		writeRefusal(w, metadb.ErrProviderInUse)
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	defer h.logins.forget(id)
	if err := h.db.DeleteLoginProvider(id); err != nil {
		writeRefusal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// workspaceOut is what a bot token is installed in.
type workspaceOut struct {
	TeamID         string `json:"teamId,omitempty"`
	Name           string `json:"name"`
	EnterpriseID   string `json:"enterpriseId,omitempty"`
	EnterpriseName string `json:"enterpriseName,omitempty"`
}

// credentialsOut answers a credentials request: whether they were saved,
// what the token is installed in, the workspaces whose members could sign
// in, and the login once saved.
type credentialsOut struct {
	Saved     bool         `json:"saved"`
	Workspace workspaceOut `json:"workspace"`
	Choices   []tenantOut  `json:"choices"`
	Provider  *providerOut `json:"provider,omitempty"`
}

// postProviderCredentials is POST /api/login-providers/{id}/credentials,
// with the step-up, in one of three shapes: the three typed values
// {"clientId", "clientSecret", "rosterToken"}, the pending values a paste
// link brought {"confirmPending": true}, or the stored values, with
// "tenants" alone. "tenants" ticks an organisation's workspaces; a
// workspace install admits its one workspace. In order: a malformed
// request is 400 invalid; an unknown login 404; the server unable to host
// the login provider-not-ready (setupAddresses); nothing pending 404
// not-found; nothing stored for "tenants" alone provider-not-ready. The bot
// token is then verified with the provider (400 credentials-refused, 503
// provider-unavailable). An organisation install without a tick answers 200
// {"saved": false} with the choices and stores nothing; each ticked
// workspace must be one of the choices and answer the provider (400
// invalid). Then the step-up, and the credentials, the ticked workspaces and
// the redirect address they were verified with are stored (409
// tenant-mismatch for another workspace than the one bound accounts belong
// to), dropping any pending ones → 200 {"saved": true, ...}.
func (h *handler) postProviderCredentials(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientID       string   `json:"clientId"`
		ClientSecret   string   `json:"clientSecret"`
		RosterToken    string   `json:"rosterToken"`
		ConfirmPending bool     `json:"confirmPending"`
		Tenants        []string `json:"tenants"`
		stepUpCreds
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	typed := req.ClientID != "" || req.ClientSecret != "" || req.RosterToken != ""
	if (typed && (req.ConfirmPending || !credentialsShaped(req.ClientID, req.ClientSecret, req.RosterToken))) ||
		(!typed && !req.ConfirmPending && len(req.Tenants) == 0) || !tenantsShaped(req.Tenants) {
		writeErrorCode(w, http.StatusBadRequest, "invalid",
			`expected {"clientId", "clientSecret", "rosterToken"}, {"confirmPending": true} or {"tenants": [...]}`)
		return
	}
	id := r.PathValue("id")
	p, err := h.db.LoginProvider(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if p.Kind != "slack" {
		writeRefusal(w, providerNotReady(p.Label))
		return
	}
	_, redirect, err := h.setupAddresses(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	clientID, secrets := req.ClientID, metadb.ProviderSecrets{ClientSecret: req.ClientSecret, RosterToken: req.RosterToken}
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
		clientID, secrets = pc.ClientID, metadb.ProviderSecrets{ClientSecret: pc.ClientSecret, RosterToken: pc.RosterToken}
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
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	defer h.logins.forget(id)
	label := out.Workspace.Name
	if label == "" {
		label = tenants[0].Label
	}
	if err := h.db.SetProviderCredentials(id, clientID, label, ws.EnterpriseID, tenants, secrets, time.Now()); err != nil {
		writeRefusal(w, err)
		return
	}
	if err := h.db.SetProviderRedirectURL(id, redirect); err != nil {
		writeRefusal(w, err)
		return
	}
	saved, err := h.db.LoginProvider(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	po, err := h.providerOut(saved)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out.Saved, out.Provider = true, &po
	writeJSON(w, http.StatusOK, out)
}

// tenantsShaped reports whether the ticked workspaces are at most
// tenantsMax ids, each set and at most 64 bytes.
func tenantsShaped(ids []string) bool {
	if len(ids) > tenantsMax {
		return false
	}
	for _, id := range ids {
		if id == "" || len(id) > 64 {
			return false
		}
	}
	return true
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

// deleteProviderCredentials is DELETE /api/login-providers/{id}/credentials
// {"currentPassword", "totp"}: after the step-up the login's credentials,
// pending ones and verified redirect address are dropped, keeping the
// workspaces its accounts belong to, and every account that signs in with
// it alone (never an administrator) is signed out → {"signedOut": n}.
func (h *handler) deleteProviderCredentials(w http.ResponseWriter, r *http.Request) {
	var req stepUpCreds
	if !decodeOptionalJSONBody(w, r, 64<<10, &req) {
		return
	}
	id := r.PathValue("id")
	if _, err := h.db.LoginProvider(id); err != nil {
		writeRefusal(w, err)
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	defer h.logins.forget(id)
	n, err := h.db.ClearProviderCredentials(id)
	if err == nil {
		err = h.db.SetProviderRedirectURL(id, "")
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeSignedOut(w, n)
}

// postSetupLink is POST /api/login-providers/{id}/setup-link
// {"currentPassword", "totp"}: with the server able to host the login
// (setupAddresses) and after the step-up, a new paste link, valid 7 days and
// replacing the previous one → {"url":
// "https://<domain>/app/login-setup/<link>", "request": "<the text to send
// whoever creates the app>"}. The link is answered here alone.
func (h *handler) postSetupLink(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req stepUpCreds
	if !decodeOptionalJSONBody(w, r, 64<<10, &req) {
		return
	}
	id := r.PathValue("id")
	p, err := h.db.LoginProvider(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if p.Kind != "slack" {
		writeRefusal(w, providerNotReady(p.Label))
		return
	}
	base, redirect, err := h.setupAddresses(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	defer h.logins.forget(id)
	raw, err := h.db.MintSetupLink(id, time.Now())
	if err != nil {
		writeRefusal(w, err)
		return
	}
	link := base + webPath("/login-setup/"+raw)
	server := serverName(base)
	writeJSON(w, http.StatusOK, map[string]string{"url": link,
		"request": setupRequest(providerKindNames[p.Kind], server, slackCreateAppURL(slackManifest(server, redirect)), link)})
}

// memberOut is one person of the directory, with whether they have an
// account here (state account, with its name), are picked, or neither.
type memberOut struct {
	Subject     string `json:"subject"`
	DisplayName string `json:"displayName"`
	RealName    string `json:"realName"`
	Email       string `json:"email"`
	Tenant      string `json:"tenant"`
	State       string `json:"state"`
	Account     string `json:"account,omitempty"`
}

// providerMembers is GET /api/login-providers/{id}/members?q=&cursor=&tenant=:
// one page of the directory of the workspace tenant (the login's first when
// none is named; one it does not admit is 400 invalid) from cursor, holding
// only the people the membership rule admits (no guests, bots, invites or
// deactivated people), narrowed to those whose names or email contain q
// (any case) → {"members": [...], "nextCursor"}. A login without
// credentials is provider-not-ready; no answer from the directory 503
// provider-unavailable.
func (h *handler) providerMembers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	query, cursor := strings.ToLower(strings.TrimSpace(q.Get("q"))), q.Get("cursor")
	if len(query) > memberQueryMax || len(cursor) > memberCursorMax {
		writeErrorCode(w, http.StatusBadRequest, "invalid", "the search or the cursor is too long")
		return
	}
	p, err := h.db.LoginProvider(r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	s, err := h.setupSlack(p)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	tenant := q.Get("tenant")
	if tenant == "" && len(p.Tenants) > 0 {
		tenant = p.Tenants[0].ID
	}
	if !slices.Contains(tenantIDs(p), tenant) {
		writeErrorCode(w, http.StatusBadRequest, "invalid", "this login does not admit that workspace")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), setupCallTimeout)
	defer cancel()
	members, next, err := s.List(ctx, tenant, cursor)
	if err != nil {
		writeRefusal(w, providerFault(err, "listing members", func(string) error { return errProviderUnavailable }))
		return
	}
	bound, err := h.db.ProviderSubjects(p.ID)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	picks, err := h.db.Picks(p.ID)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := []memberOut{}
	for _, m := range members {
		if query != "" && !strings.Contains(strings.ToLower(m.DisplayName+"\n"+m.RealName+"\n"+m.Email), query) {
			continue
		}
		row := memberOut{Subject: m.Subject, DisplayName: m.DisplayName, RealName: m.RealName, Email: m.Email, Tenant: m.Tenant, State: "none"}
		if name, ok := bound[m.Subject]; ok {
			row.State, row.Account = "account", name
		} else if slices.ContainsFunc(picks, func(k metadb.Pick) bool { return k.Subject == m.Subject }) {
			row.State = "picked"
		}
		out = append(out, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": out, "nextCursor": next})
}

// pickOut is a pick as the admin screens read it.
type pickOut struct {
	Subject     string     `json:"subject"`
	DisplayName string     `json:"displayName"`
	Email       string     `json:"email"`
	QuotaBytes  int64      `json:"quotaBytes"`
	PickedBy    string     `json:"pickedBy"`
	PickedAt    time.Time  `json:"pickedAt"`
	MessagedAt  *time.Time `json:"messagedAt"`
}

// listPicks is GET /api/login-providers/{id}/picks → {"picks": [...]},
// oldest first.
func (h *handler) listPicks(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := h.db.LoginProvider(id); err != nil {
		writeRefusal(w, err)
		return
	}
	picks, err := h.db.Picks(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := []pickOut{}
	for _, k := range picks {
		out = append(out, pickOut{k.Subject, k.DisplayName, k.Email, k.QuotaBytes, k.PickedBy, k.PickedAt, k.MessagedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"picks": out})
}

// pickResult is what a pick request did for one person.
type pickResult struct {
	Subject  string `json:"subject"`
	Result   string `json:"result"`
	Account  string `json:"account,omitempty"`
	Messaged *bool  `json:"messaged,omitempty"`
}

// addPicks is POST /api/login-providers/{id}/picks {"subjects": [...],
// "quotaBytes"}: one to pickBatchMax people, each picked with the one quota
// (at least 0; 400 invalid otherwise). The login needs credentials
// (provider-not-ready) and the server its sign-in page (setupBase). Each
// person is answered "has-account" when an account is bound to them,
// "not-a-member" when the directory does not call them a member now, and
// "picked" otherwise; the directory not answering about anyone is 503
// provider-unavailable and picks nobody. Every picked person is then sent the
// sign-in link (pickMessage); "messaged" says whether it went, and a pick
// whose message failed stays → {"results": [...], "notMessaged": [subjects],
// "signInURL"}.
func (h *handler) addPicks(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Subjects   []string `json:"subjects"`
		QuotaBytes *int64   `json:"quotaBytes"`
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	if len(req.Subjects) == 0 || len(req.Subjects) > pickBatchMax || req.QuotaBytes == nil || *req.QuotaBytes < 0 ||
		slices.ContainsFunc(req.Subjects, func(s string) bool { return s == "" || len(s) > linkSubjectMax }) {
		writeErrorCode(w, http.StatusBadRequest, "invalid",
			`expected {"subjects": ["<the person's id at the login>", ...], "quotaBytes": <bytes, 0 for no limit>}, at most `+
				strconv.Itoa(pickBatchMax)+` people`)
		return
	}
	p, err := h.db.LoginProvider(r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	s, err := h.setupSlack(p)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	base, err := h.setupBase()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	bound, err := h.db.ProviderSubjects(p.ID)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), setupCallTimeout)
	defer cancel()
	seen := map[string]bool{}
	results := []pickResult{}
	var picked []metadb.Pick
	now := time.Now()
	for _, subject := range req.Subjects {
		if seen[subject] {
			continue
		}
		seen[subject] = true
		if name, ok := bound[subject]; ok {
			results = append(results, pickResult{Subject: subject, Result: "has-account", Account: name})
			continue
		}
		m, status, err := s.Person(ctx, subject)
		if status == companylogin.StatusUnknown {
			log.Printf("company login %s: the directory did not answer at a pick: %v", p.ID, err)
			writeRefusal(w, errProviderUnavailable)
			return
		}
		if status != companylogin.StatusMember {
			results = append(results, pickResult{Subject: subject, Result: "not-a-member"})
			continue
		}
		name := m.RealName
		if name == "" {
			name = m.DisplayName
		}
		picked = append(picked, metadb.Pick{ProviderID: p.ID, Subject: subject, DisplayName: name, Email: m.Email,
			QuotaBytes: *req.QuotaBytes, PickedBy: reqUser(r).Username, PickedAt: now})
		results = append(results, pickResult{Subject: subject, Result: "picked"})
	}
	for _, k := range picked {
		if err := h.db.PutPick(k); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	signIn, server := signInURL(base), serverName(base)
	// The picks are stored, so their messages go even when the caller has
	// gone; each answers in the result whether it went.
	mctx, mcancel := context.WithTimeout(context.WithoutCancel(r.Context()), pickMessagesTimeout)
	defer mcancel()
	notMessaged := []string{}
	for i := range results {
		if results[i].Result != "picked" {
			continue
		}
		k := picked[slices.IndexFunc(picked, func(k metadb.Pick) bool { return k.Subject == results[i].Subject })]
		sent := h.sendPickMessage(mctx, s, p, k, server, signIn) == nil
		results[i].Messaged = &sent
		if !sent {
			notMessaged = append(notMessaged, k.Subject)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results, "notMessaged": notMessaged, "signInURL": signIn})
}

// sendPickMessage sends the picked person k the sign-in link and records
// when; a failure is logged and answered.
func (h *handler) sendPickMessage(ctx context.Context, s *slack.Slack, p metadb.LoginProvider, k metadb.Pick, server, signIn string) error {
	if err := s.Message(ctx, k.Subject, pickMessage(k.DisplayName, server, providerName(p), signIn)); err != nil {
		log.Printf("company login %s: the sign-in message to a picked person was not sent: %v", p.ID, err)
		return err
	}
	if err := h.db.MarkPickMessaged(p.ID, k.Subject, time.Now()); err != nil {
		log.Printf("company login %s: recording a sent message: %v", p.ID, err)
	}
	return nil
}

// messagePick is POST /api/login-providers/{id}/picks/{subject}/message: the
// picked person is sent the sign-in link again. Someone not picked is 404
// not-found; within pickMessageEvery of the last message to them 429
// rate-limited with Retry-After; a message that does not go 503
// provider-unavailable → {"messaged": true}.
func (h *handler) messagePick(w http.ResponseWriter, r *http.Request) {
	p, err := h.db.LoginProvider(r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	k, err := h.db.PickOf(p.ID, r.PathValue("subject"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if k.MessagedAt != nil {
		if wait := k.MessagedAt.Add(pickMessageEvery).Sub(time.Now()); wait > 0 {
			writeRetry(w, http.StatusTooManyRequests, "rate-limited", "This person was just sent the link. Try again in a minute.",
				max(int(wait.Round(time.Second)/time.Second), 1))
			return
		}
	}
	s, err := h.setupSlack(p)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	base, err := h.setupBase()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), setupCallTimeout)
	defer cancel()
	if err := h.sendPickMessage(ctx, s, p, k, serverName(base), signInURL(base)); err != nil {
		writeErrorCode(w, http.StatusServiceUnavailable, "provider-unavailable",
			"The message was not sent. Copy the sign-in link to them instead.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"messaged": true})
}

// removePick is DELETE /api/login-providers/{id}/picks/{subject}: the pick
// is gone, and the person gets no account at their first sign-in
// → 204, also for someone not picked.
func (h *handler) removePick(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := h.db.LoginProvider(id); err != nil {
		writeRefusal(w, err)
		return
	}
	if err := h.db.DeletePick(id, r.PathValue("subject")); err != nil {
		writeRefusal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// providerAnnouncement is GET /api/login-providers/{id}/announcement: the
// text an administrator posts to the company when the login creates
// accounts on its own → {"text"}. The server must have its sign-in page
// (setupBase).
func (h *handler) providerAnnouncement(w http.ResponseWriter, r *http.Request) {
	p, err := h.db.LoginProvider(r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	base, err := h.setupBase()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"text": announcementText(serverName(base), providerName(p), signInURL(base))})
}
