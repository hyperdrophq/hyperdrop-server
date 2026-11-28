package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"hyperdrop/server/internal/login/slack"
	"hyperdrop/server/internal/metadb"
)

// The admin routes that set a company login up (/api/login-providers): create
// it, give it credentials (typed, or pasted by someone else through a one-use
// link and confirmed), tick an organisation's workspaces, decide who signs in
// (accounts created on their own, or people picked), and turn it on or off.
// Every route is an admin's; a write from the web needs the session elevated,
// and the ones that change who can sign in or hand out a way to configure the
// login take the caller's step-up, checked after every refusal the request
// would get anyway, so a refusal spends no code. Every write to a login
// forgets the provider the registry built from it (loginRegistry.forget). No
// answer carries a secret or a token.

// tenantsMax bounds the workspaces one request ticks.
const tenantsMax = 500

var (
	errMatchFirst = refuse(http.StatusConflict, "match-first",
		"Match the accounts this server already has to their people first, or skip that step.")
)

// tenantOut is one workspace a login admits, or one it could.
type tenantOut struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// providerOut is a company login as the admin screens read it: every stored
// field but the secrets, with needsRedirect the redirect address its
// provider's app must be given before it takes a sign-in again
// (newRedirect, worked out at each read), how many accounts sign in with it
// alone (accounts, the ones turning it off signs out), and, while the server can
// host the setup, its redirect address, its app's manifest and the link that
// creates the app (notReady names what is missing otherwise). While pasted
// credentials wait for the administrator, pendingWorkspace names the
// workspace they were verified to reach.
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
	LinkedWithPassword  int         `json:"linkedWithPassword"`
	RedirectURL         string      `json:"redirectURL,omitempty"`
	Manifest            string      `json:"manifest,omitempty"`
	CreateAppURL        string      `json:"createAppURL,omitempty"`
	NotReady            string      `json:"notReady,omitempty"`
	// DefaultGroups are the ids of the groups an account this login creates
	// joins besides Everyone; an empty list means none.
	DefaultGroups    *[]string            `json:"defaultGroups,omitempty"`
	PendingWorkspace *pendingWorkspaceOut `json:"pendingWorkspace,omitempty"`
	// DailyCheck is the newest finished run of the login's daily sync and
	// Syncs its newest syncHistoryShown runs, finished or not, newest
	// first (rostersync.go); both absent before the first run.
	DailyCheck *dailyCheckOut `json:"dailyCheck,omitempty"`
	Syncs      []syncRunOut   `json:"syncs,omitempty"`
}

// dailyCheckOut is a finished run of a login's daily sync as the admin
// screens show it: when it finished, whether it read the whole directory,
// the members it read (of a complete listing each member once, Slack's own
// bot left out; of an incomplete one the sum of its workspaces' members on
// the pages read), the people whose sign-ins that run ended, the picked
// people that listing found gone (a standing count, 0 when the run wrote
// nothing), and its error ("" for none).
type dailyCheckOut struct {
	At        time.Time `json:"at"`
	Complete  bool      `json:"complete"`
	Members   int       `json:"members"`
	SignedOut int       `json:"signedOut"`
	PicksLeft int       `json:"picksLeft"`
	Error     string    `json:"error"`
}

// syncRunOut is one run of a login's daily sync in its history: finishedAt
// is null while it runs, or when it never finished.
type syncRunOut struct {
	StartedAt  time.Time  `json:"startedAt"`
	FinishedAt *time.Time `json:"finishedAt"`
	Complete   bool       `json:"complete"`
	Members    int        `json:"members"`
	SignedOut  int        `json:"signedOut"`
	PicksLeft  int        `json:"picksLeft"`
	Error      string     `json:"error"`
}

// pendingWorkspaceOut is the workspace pending credentials reach: a workspace (id,
// name), of an organisation when enterpriseId is set, or an organisation
// alone (id empty, name the organisation's).
type pendingWorkspaceOut struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	EnterpriseID   string `json:"enterpriseId,omitempty"`
	EnterpriseName string `json:"enterpriseName,omitempty"`
}

func (h *handler) providerOut(p metadb.LoginProvider) (providerOut, error) {
	out := providerOut{ID: p.ID, Kind: p.Kind, Name: providerKindNames[p.Kind], Label: p.Label, Issuer: p.Issuer,
		ClientID: p.ClientID, EnterpriseID: p.EnterpriseID, AutoCreate: p.AutoCreate, Enabled: p.Enabled,
		DefaultQuotaBytes: p.DefaultQuotaBytes, CreatedAt: p.CreatedAt, VerifiedAt: p.VerifiedAt,
		HasCredentials: p.HasCredentials, HasPending: p.HasPending, NeedsRedirect: h.newRedirect(p),
		UnknownSince: p.UnknownSince, Tenants: []tenantOut{}, VerifiedRedirectURL: p.RedirectURL, MatchDone: p.MatchDone}
	for _, t := range p.Tenants {
		out.Tenants = append(out.Tenants, tenantOut{t.ID, t.Label})
	}
	groups := p.DefaultGroups
	if groups == nil {
		groups = []string{}
	}
	out.DefaultGroups = &groups
	n, err := h.db.ProviderAccountCount(p.ID)
	if err != nil {
		return out, err
	}
	out.Accounts = n
	if out.LinkedWithPassword, err = h.db.ProviderPasswordCount(p.ID); err != nil {
		return out, err
	}
	runs, err := h.db.SyncRuns(p.ID, syncHistoryShown)
	if err != nil {
		return out, err
	}
	for _, r := range runs {
		out.Syncs = append(out.Syncs, syncRunOut{r.StartedAt, r.FinishedAt, r.Complete, r.Members, r.SignedOut,
			r.PicksLeft, r.Error})
		if out.DailyCheck == nil && r.FinishedAt != nil {
			out.DailyCheck = &dailyCheckOut{*r.FinishedAt, r.Complete, r.Members, r.SignedOut, r.PicksLeft, r.Error}
		}
	}
	if p.HasPending {
		pc, err := h.db.PendingCredentials(p.ID)
		if err != nil {
			return out, err
		}
		ws := pc.Workspace
		name := ws.Name
		if ws.TeamID == "" {
			name = ws.EnterpriseName
		}
		out.PendingWorkspace = &pendingWorkspaceOut{ws.TeamID, name, ws.EnterpriseID, ws.EnterpriseName}
	}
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

// providerAnswer is providerOut with what a PATCH did beside it: how many
// accounts turning the login off signed out, and how many waiting picks
// turning it on sent the sign-in link, with the ones it did not reach.
type providerAnswer struct {
	providerOut
	SignedOut   *int     `json:"signedOut,omitempty"`
	Messaged    *int     `json:"messaged,omitempty"`
	NotMessaged []string `json:"notMessaged,omitempty"`
}

// writeProvider answers the login id as providerOut, with extra's fields
// beside it.
func (h *handler) writeProvider(w http.ResponseWriter, status int, id string, extra providerAnswer) {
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
	extra.providerOut = out
	writeJSON(w, status, extra)
}

// listLoginProviders is GET /api/login-providers → {"providers": [...]},
// with "locked": true beside it on a server that may not start or widen a
// company login (loginUnlocked); an unlocked server leaves the field out.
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
	writeJSON(w, http.StatusOK, struct {
		Providers []providerOut `json:"providers"`
		Locked    bool          `json:"locked,omitempty"`
	}{out, !h.loginUnlocked()})
}

// getLoginProvider is GET /api/login-providers/{id} → providerOut.
func (h *handler) getLoginProvider(w http.ResponseWriter, r *http.Request) {
	h.writeProvider(w, http.StatusOK, r.PathValue("id"), providerAnswer{})
}

// createLoginProvider is POST /api/login-providers {"kind",
// "defaultQuotaBytes"}: a kind this server names and a quota of at least 0
// (400 invalid otherwise). The server must be unlocked (requireLoginUnlock:
// provider-not-ready with the reason "code") and able to host the setup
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
	if err := h.requireLoginUnlock(); err != nil {
		writeRefusal(w, err)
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
	h.writeProvider(w, http.StatusCreated, p.ID, providerAnswer{})
}

// patchLoginProvider is PATCH /api/login-providers/{id} {"autoCreate",
// "defaultQuotaBytes", "matchDone", "enabled", "redirectDone",
// "defaultGroups", "currentPassword", "totp"}, any of the first six. In
// order: a quota below 0, "redirectDone" sent false or nothing to change is
// 400 invalid; an unknown login 404; turning on a login that is off, or
// auto-create on while it is off, on a locked server is provider-not-ready
// with the reason "code" (requireLoginUnlock); "defaultGroups" (the ids of the groups
// an account the login creates joins) naming a group that does not exist is
// 404 not-found; auto-create turned on while the match step is not done
// (matchDone, stored or sent) and an account that is no administrator has
// no identity is 409 match-first; "enabled": true is refused
// provider-not-ready without verified credentials or with the server unable
// to host the login
// (setupBase); "redirectDone" while the login owes its provider a new
// redirect address (newRedirect) that no administrator's connect has come
// back through since (proveRedirect) is provider-not-ready with the reason
// "untested". A change of "enabled" or "redirectDone" then takes the
// step-up. Turning the login off signs out every account that signs in with
// it alone (never an administrator); turning it on, once that is stored,
// sends the sign-in link to every pick not yet sent it
// (messageWaitingPicks; a failed message never undoes it). "redirectDone"
// records the proved address as the one the provider's app takes, which
// shows the login again, and clears the address told to the admins; with
// nothing owed it changes nothing. The answer is providerOut, with
// "signedOut" (how many) when "enabled" was sent false, and "messaged" (how
// many) and "notMessaged" (the subjects the link did not reach) when it was
// sent true.
func (h *handler) patchLoginProvider(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AutoCreate        *bool  `json:"autoCreate"`
		DefaultQuotaBytes *int64 `json:"defaultQuotaBytes"`
		MatchDone         *bool  `json:"matchDone"`
		Enabled           *bool  `json:"enabled"`
		RedirectDone      *bool  `json:"redirectDone"`
		// DefaultGroups are the group ids an account this login creates joins.
		DefaultGroups *[]string `json:"defaultGroups"`
		stepUpCreds
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	if (req.AutoCreate == nil && req.DefaultQuotaBytes == nil && req.MatchDone == nil && req.Enabled == nil &&
		req.RedirectDone == nil && req.DefaultGroups == nil) || (req.DefaultQuotaBytes != nil && *req.DefaultQuotaBytes < 0) ||
		(req.RedirectDone != nil && !*req.RedirectDone) {
		writeErrorCode(w, http.StatusBadRequest, "invalid",
			`expected any of {"autoCreate": bool, "defaultQuotaBytes": <bytes>, "matchDone": bool, "enabled": bool, "redirectDone": true, "defaultGroups": ["<group id>", ...]}`)
		return
	}
	id := r.PathValue("id")
	p, err := h.db.LoginProvider(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if (req.Enabled != nil && *req.Enabled && !p.Enabled) || (req.AutoCreate != nil && *req.AutoCreate && !p.AutoCreate) {
		if err := h.requireLoginUnlock(); err != nil {
			writeRefusal(w, err)
			return
		}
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
		if !p.HasCredentials || p.VerifiedAt == nil {
			writeRefusal(w, providerNotReady(p.Label))
			return
		}
		if _, _, err := h.setupAddresses(id); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	var defaults []string
	if req.DefaultGroups != nil {
		if defaults, err = h.groupIDs(*req.DefaultGroups); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	owed := ""
	if req.RedirectDone != nil {
		if owed = h.newRedirect(p); owed != "" && h.logins.provedRedirect(id) != owed {
			writeRefusal(w, redirectUntested(p.Label))
			return
		}
	}
	if (req.Enabled != nil || req.RedirectDone != nil) && !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	defer h.logins.forget(id)
	if req.DefaultGroups != nil {
		if err := h.db.SetProviderDefaultGroups(id, defaults); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if req.RedirectDone != nil && owed != "" {
		if err := h.db.SetProviderRedirect(id, owed); err != nil {
			writeRefusal(w, err)
			return
		}
		h.logins.dropProof(id)
	}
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
	var extra providerAnswer
	if req.Enabled != nil {
		signedOut, err := h.db.SetProviderEnabled(id, *req.Enabled)
		if errors.Is(err, metadb.ErrProviderNotReady) {
			err = providerNotReady(p.Label)
		}
		if err != nil {
			writeRefusal(w, err)
			return
		}
		if *req.Enabled {
			sent, failed := h.messageWaitingPicks(r.Context(), p)
			extra.Messaged, extra.NotMessaged = &sent, failed
		} else {
			extra.SignedOut = &signedOut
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
// request is 400 invalid; a locked server provider-not-ready with the
// reason "code" (requireLoginUnlock); an unknown login 404; the server unable to host
// the login provider-not-ready (setupAddresses); nothing pending 404
// not-found; nothing stored for "tenants" alone provider-not-ready. The bot
// token is then verified with the provider (400 invalid when it refuses it,
// 503 provider-unavailable when it does not answer); pending values must
// still reach the workspace they reached when they were pasted (400
// invalid). An organisation install without a tick answers 200
// {"saved": false} with the choices and stores nothing; each ticked
// workspace must be one of the choices and answer the provider (400
// invalid). While accounts are bound to the login, another workspace than
// the one they belong to is 409 tenant-mismatch (metadb.TenantsMismatch).
// Only then the step-up, and the credentials, the ticked workspaces and the
// redirect address they were verified with are stored in one write, which
// checks the workspace again and drops any pending values → 200
// {"saved": true, ...}.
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
	if err := h.requireLoginUnlock(); err != nil {
		writeRefusal(w, err)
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
		clientID, secrets = pc.ClientID, metadb.ProviderSecrets{ClientSecret: pc.ClientSecret, RosterToken: pc.RosterToken}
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
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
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
// pending ones and verified redirect address are dropped and the login is
// turned off, keeping the workspaces its accounts belong to, and every
// account that signs in with it alone (never an administrator) is signed
// out → {"signedOut": n}.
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
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeSignedOut(w, n)
}

// postSetupLink is POST /api/login-providers/{id}/setup-link
// {"currentPassword", "totp"}: with the server unlocked (requireLoginUnlock)
// and able to host the login (setupAddresses) and after the step-up, a new
// paste link, valid 7 days and
// replacing the previous one → {"url":
// "https://<domain>/app/login-setup/<link>", "request": "<the text to send
// whoever creates the app>"}. The link is answered here alone.
func (h *handler) postSetupLink(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req stepUpCreds
	if !decodeOptionalJSONBody(w, r, 64<<10, &req) {
		return
	}
	if err := h.requireLoginUnlock(); err != nil {
		writeRefusal(w, err)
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
