package api

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// The admin routes that set a company login up (/api/login-providers): create
// it, give it credentials (typed, or pasted by someone else through a one-use
// link and confirmed), tick an organisation's workspaces, decide who signs in
// (accounts created on their own, or people picked), and turn it on or off.
// Every route is an admin's; a write from the web needs the session elevated,
// and the ones that change who can sign in or hand out a way to configure the
// login take the caller's step-up, checked after every refusal the request
// would get anyway, so a refusal spends no code. Every write to what a
// login signs people in with forgets the provider the registry built from it
// (loginRegistry.forget); a save into its pending slot and a paste link
// change none of that, and leave it. No answer carries a secret or a token.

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
	ID                    string      `json:"id"`
	Kind                  string      `json:"kind"`
	Name                  string      `json:"name"`
	Label                 string      `json:"label"`
	Issuer                string      `json:"issuer"`
	ClientID              string      `json:"clientId"`
	EnterpriseID          string      `json:"enterpriseId"`
	AutoCreate            bool        `json:"autoCreate"`
	Enabled               bool        `json:"enabled"`
	DefaultQuotaBytes     int64       `json:"defaultQuotaBytes"`
	CreatedAt             time.Time   `json:"createdAt"`
	VerifiedAt            *time.Time  `json:"verifiedAt"`
	HasCredentials        bool        `json:"hasCredentials"`
	HasPending            bool        `json:"hasPending"`
	NeedsRedirect         string      `json:"needsRedirect"`
	UnknownSince          *time.Time  `json:"unknownSince"`
	Tenants               []tenantOut `json:"tenants"`
	VerifiedRedirectURL   string      `json:"verifiedRedirectURL"`
	MatchDone             bool        `json:"matchDone"`
	Accounts              int         `json:"accounts"`
	LinkedWithPassword    int         `json:"linkedWithPassword"`
	RedirectURL           string      `json:"redirectURL,omitempty"`
	Manifest              string      `json:"manifest,omitempty"`
	SlackEventsURL        string      `json:"slackEventsUrl,omitempty"`
	HasSlackSigningSecret bool        `json:"hasSlackSigningSecret,omitempty"`
	CreateAppURL          string      `json:"createAppURL,omitempty"`
	NotReady              string      `json:"notReady,omitempty"`
	// DefaultGroups are the ids of the groups an account this login creates
	// joins besides Everyone; an empty list means none.
	DefaultGroups    *[]string            `json:"defaultGroups,omitempty"`
	PendingWorkspace *pendingWorkspaceOut `json:"pendingWorkspace,omitempty"`
	// DailyCheck is the newest finished run of the login's daily sync and
	// Syncs its newest syncHistoryShown runs, finished or not, newest
	// first (rostersync.go); both absent before the first run.
	DailyCheck *dailyCheckOut `json:"dailyCheck,omitempty"`
	Syncs      []syncRunOut   `json:"syncs,omitempty"`
	// Capabilities are what the login can do besides signing people in, and
	// Directory what answers who is still in the company.
	Capabilities *capabilitiesOut `json:"capabilities,omitempty"`
	Directory    *directoryOut    `json:"directory,omitempty"`
	// SCIMMatch is the pushed attribute a SCIM directory's people are tied
	// to sign-ins by (metadb.SCIMMatchExternalID or SCIMMatchUserName), on
	// a login whose kind takes a SCIM directory alone.
	SCIMMatch string `json:"scimMatch,omitempty"`
	// SAMLProvider is the provider a SAML login is set up with, as the
	// administrator chose it (loginKind.providers); absent when none was.
	SAMLProvider string `json:"samlProvider,omitempty"`
	// SessionLimit is how long its sign-ins last while it is limited
	// (limited); absent otherwise.
	SessionLimit *sessionLimitOut `json:"sessionLimit,omitempty"`
	// Domains, TenantID, RequiredClaim and RequiredValue are the kind's own
	// settings of the live credentials: a Google login's domains, an Entra
	// login's tenant, an OpenID Connect login's required claim value.
	Domains       []string `json:"domains,omitempty"`
	TenantID      string   `json:"tenantId,omitempty"`
	RequiredClaim string   `json:"requiredClaim,omitempty"`
	RequiredValue string   `json:"requiredValue,omitempty"`
	// StartURL is where a browser starts a sign-in through the login, while
	// the server can host it.
	StartURL string `json:"startUrl,omitempty"`
	// EntityID and ACSURL are the service provider's entity id and
	// assertion consumer service a SAML login's app is created with, and
	// SPMetadataURL where its metadata is served, while the server can host
	// the login; SAML is its identity provider as its live details read.
	EntityID      string   `json:"entityId,omitempty"`
	ACSURL        string   `json:"acsUrl,omitempty"`
	SPMetadataURL string   `json:"spMetadataUrl,omitempty"`
	SAML          *samlOut `json:"saml,omitempty"`
	// Pending is what waits in the pending slot for its test sign-in, no
	// secret among it; absent for a login whose kind tests nothing.
	Pending *pendingLoginOut `json:"pending,omitempty"`
}

// pendingLoginOut is the credentials waiting for their test sign-in, as the
// admin screens read them.
type pendingLoginOut struct {
	// ID is the digest of the save that stored what waits
	// (metadb.PendingSlot), which a test names (POST …/test); it tells
	// nothing of what is sealed.
	ID       string   `json:"id,omitempty"`
	Issuer   string   `json:"issuer"`
	ClientID string   `json:"clientId"`
	Label    string   `json:"label"`
	Domains  []string `json:"domains,omitempty"`
	TenantID string   `json:"tenantId,omitempty"`
	// RequiredClaim and RequiredValue are the claim and its value an
	// OpenID Connect login's waiting details let people in by, named as
	// the live record names them; absent when the details carry none.
	RequiredClaim string `json:"requiredClaim,omitempty"`
	RequiredValue string `json:"requiredValue,omitempty"`
	// Pasted says the details came through a paste link, whose holder
	// chose the provider's address; absent for the administrator's own.
	Pasted bool `json:"pasted,omitempty"`
	// SAML is a SAML login's waiting identity provider.
	SAML *samlOut `json:"saml,omitempty"`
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
	HasSlackSigningSecret bool   `json:"hasSlackSigningSecret,omitempty"`
	ID                    string `json:"id"`
	Name                  string `json:"name"`
	EnterpriseID          string `json:"enterpriseId,omitempty"`
	EnterpriseName        string `json:"enterpriseName,omitempty"`
}

func (h *handler) providerOut(p metadb.LoginProvider) (providerOut, error) {
	out := providerOut{ID: p.ID, Kind: p.Kind, Name: kindName(p), Label: p.Label, Issuer: p.Issuer,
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
	k, known := kindOf(p.Kind)
	var pending *metadb.PendingCredentials
	var digest string
	if p.HasPending {
		pc, d, err := h.db.PendingSlot(p.ID)
		if err != nil {
			return out, err
		}
		pending, digest = &pc, d
		if ws := pc.Workspace; ws != (metadb.PendingWorkspace{}) {
			name := ws.Name
			if ws.TeamID == "" {
				name = ws.EnterpriseName
			}
			out.PendingWorkspace = &pendingWorkspaceOut{pc.SlackSigningSecret != "", ws.TeamID, name, ws.EnterpriseID, ws.EnterpriseName}
		}
	}
	if known {
		caps := capabilitiesOf(k)
		out.Capabilities = &caps
		if k.describe != nil {
			k.describe(p, pending, &out)
		}
		if out.Pending != nil {
			out.Pending.ID = digest
		}
	}
	dir := h.directoryOf(p)
	if known && k.scim {
		out.SCIMMatch = metadb.SCIMMatchOf(p.Settings)
		if err := h.scimDirectory(p, &dir); err != nil {
			return out, err
		}
	}
	out.Directory = &dir
	if h.limited(p) {
		limit := sessionLimit()
		out.SessionLimit = &limit
	}
	base, redirect, err := h.setupAddresses(p.ID)
	var rf *refusal
	switch {
	case errors.As(err, &rf):
		out.NotReady, _ = rf.extra["reason"].(string)
	case err != nil:
		return out, err
	default:
		out.RedirectURL = redirect
		out.StartURL = startURL(base, p.ID)
		if known && k.publish != nil {
			k.publish(h, p, base, redirect, &out)
		}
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
// (400 invalid otherwise, the message listing the kinds, kindNames). The server must be unlocked (requireLoginUnlock:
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
	if _, ok := kindOf(req.Kind); !ok || req.DefaultQuotaBytes == nil || *req.DefaultQuotaBytes < 0 {
		writeErrorCode(w, http.StatusBadRequest, "invalid",
			`expected {"kind": `+kindNames()+`, "defaultQuotaBytes": <bytes, 0 for no limit>}`)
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
	h.auditLogin(r, auditlog.ActLoginCreated, p, nil)
	h.logins.forget(p.ID)
	h.writeProvider(w, http.StatusCreated, p.ID, providerAnswer{})
}

// directoryMatchRefusal is how passing the match step of the login p's SCIM
// directory, refused by metadb.SetSCIMMatchDone with err, is answered: 400
// invalid for a login with no directory, 409 conflict for a directory that
// has sent nobody yet.
func directoryMatchRefusal(p metadb.LoginProvider, err error) error {
	switch {
	case errors.Is(err, metadb.ErrNoSCIMToken):
		return invalid(loginName(p) + " holds no SCIM directory.")
	case errors.Is(err, metadb.ErrSCIMNobodyPushed):
		return refuse(http.StatusConflict, "conflict", loginName(p)+" has sent nobody yet.")
	}
	return err
}

// patchLoginProvider is PATCH /api/login-providers/{id} {"autoCreate",
// "defaultQuotaBytes", "matchDone", "enabled", "redirectDone",
// "defaultGroups", "directoryMatchDone", "samlProvider", "currentPassword",
// "totp"}, any of the first eight. In order: a quota below 0, "redirectDone"
// or "directoryMatchDone" sent false, a "samlProvider" no kind takes or
// nothing to change is 400 invalid; an unknown login 404; "samlProvider" on
// a login whose kind takes no provider choice is 400 invalid, and one
// setting another SCIM match than the login's while it holds a SCIM token
// 409 conflict (samlMatchFixed); "samlProvider" on a login holding details,
// in use or waiting, takes the step-up, after every refusal above and
// below; "autoCreate": true while the login's
// directory is pushed and active is 409 conflict, since the directory's
// assignments are then the only way in; turning on a login that is off, or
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
// nothing owed it changes nothing. "directoryMatchDone" passes the match step
// of the login's SCIM directory, the one activating it waits for, before
// any other change is written: a login with no directory is 400 invalid and
// a directory that has sent nobody 409 conflict (directoryMatchRefusal). The
// login's own "matchDone" never passes it. "samlProvider" then stores the
// provider choice with the SCIM match it sets (loginKind.providers) in the
// details in use and those waiting alike, which a paste link made
// afterwards fills the login with, keeping every other setting
// (metadb.SetSAMLProvider, which judges the token again in its write); the
// audit log records the choice and, when it moves, the match. The answer is providerOut, with
// "signedOut" (how many) when "enabled" was sent false, and "messaged" (how
// many) and "notMessaged" (the subjects the link did not reach) when it was
// sent true.
func (h *handler) patchLoginProvider(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AutoCreate        *bool  `json:"autoCreate"`
		DefaultQuotaBytes *int64 `json:"defaultQuotaBytes"`
		MatchDone         *bool  `json:"matchDone"`
		// DirectoryMatchDone passes the match step of the login's SCIM
		// directory (metadb.SetSCIMMatchDone).
		DirectoryMatchDone *bool `json:"directoryMatchDone"`
		Enabled            *bool `json:"enabled"`
		RedirectDone       *bool `json:"redirectDone"`
		// DefaultGroups are the group ids an account this login creates joins.
		DefaultGroups *[]string `json:"defaultGroups"`
		// SAMLProvider is the provider a SAML login is set up with
		// (loginKind.providers).
		SAMLProvider *string `json:"samlProvider"`
		stepUpCreds
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	knownProvider := req.SAMLProvider == nil
	if req.SAMLProvider != nil {
		_, knownProvider = samlProviders[*req.SAMLProvider]
	}
	if (req.AutoCreate == nil && req.DefaultQuotaBytes == nil && req.MatchDone == nil && req.Enabled == nil &&
		req.RedirectDone == nil && req.DefaultGroups == nil && req.DirectoryMatchDone == nil &&
		req.SAMLProvider == nil) ||
		(req.DefaultQuotaBytes != nil && *req.DefaultQuotaBytes < 0) || (req.RedirectDone != nil && !*req.RedirectDone) ||
		(req.DirectoryMatchDone != nil && !*req.DirectoryMatchDone) || !knownProvider {
		writeErrorCode(w, http.StatusBadRequest, "invalid",
			`expected any of {"autoCreate": bool, "defaultQuotaBytes": <bytes>, "matchDone": bool, "enabled": bool, "redirectDone": true, "defaultGroups": ["<group id>", ...], "directoryMatchDone": true, "samlProvider": "okta" | "entra" | "google" | "other"}`)
		return
	}
	id := r.PathValue("id")
	p, err := h.db.LoginProvider(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	var choiceMatch string
	if req.SAMLProvider != nil {
		k, _ := kindOf(p.Kind)
		var ok bool
		if choiceMatch, ok = k.providers[*req.SAMLProvider]; !ok {
			writeRefusal(w, invalid(loginName(p)+" takes no provider choice."))
			return
		}
		if err := samlChoiceRefusal(p, choiceMatch); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if dir := h.directoryOf(p); req.AutoCreate != nil && *req.AutoCreate && dir.Kind == dirPush && dir.State == dirStateActive {
		writeErrorCode(w, http.StatusConflict, "conflict",
			"People come from "+p.Label+"'s assignments while its directory is active.")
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
	choiceStepUp := req.SAMLProvider != nil && (p.HasCredentials || p.HasPending)
	if (req.Enabled != nil || req.RedirectDone != nil || choiceStepUp) &&
		!h.requireStepUp(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	defer h.logins.forget(id)
	if req.DirectoryMatchDone != nil {
		if err := h.db.SetSCIMMatchDone(id); err != nil {
			writeRefusal(w, directoryMatchRefusal(p, err))
			return
		}
		if h.auditOn() {
			h.auditLoginSetting(r, p, "directoryMatchDone", strconv.FormatBool(p.SCIMMatchDone), "true")
		}
	}
	if req.SAMLProvider != nil {
		if err := h.db.SetSAMLProvider(id, *req.SAMLProvider, choiceMatch); err != nil {
			writeRefusal(w, err)
			return
		}
		h.auditLoginSetting(r, p, "samlProvider", p.Settings.SAMLProvider, *req.SAMLProvider)
		h.auditLoginSetting(r, p, "scimMatch", metadb.SCIMMatchOf(p.Settings),
			metadb.SCIMMatchOf(metadb.ProviderSettings{SCIMMatch: choiceMatch}))
	}
	if req.DefaultGroups != nil {
		if err := h.db.SetProviderDefaultGroups(id, defaults); err != nil {
			writeRefusal(w, err)
			return
		}
		h.auditLoginGroups(r, p, defaults)
	}
	if req.RedirectDone != nil && owed != "" {
		if err := h.db.SetProviderRedirect(id, owed); err != nil {
			writeRefusal(w, err)
			return
		}
		h.logins.dropProof(id)
		h.auditLoginSetting(r, p, "redirect", p.RedirectURL, owed)
	}
	if req.MatchDone != nil {
		if err := h.db.SetProviderMatchDone(id, *req.MatchDone); err != nil {
			writeRefusal(w, err)
			return
		}
		if h.auditOn() {
			h.auditLoginSetting(r, p, "matchDone", strconv.FormatBool(p.MatchDone), strconv.FormatBool(*req.MatchDone))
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
		if h.auditOn() {
			h.auditLoginSetting(r, p, "autoCreate", strconv.FormatBool(p.AutoCreate), strconv.FormatBool(auto))
			h.auditLoginSetting(r, p, "defaultQuotaBytes", strconv.FormatInt(p.DefaultQuotaBytes, 10), strconv.FormatInt(quota, 10))
		}
	}
	var extra providerAnswer
	if req.Enabled != nil {
		signedOut, err := h.db.SetProviderEnabled(id, *req.Enabled, h.limited, time.Now())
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
			if !p.Enabled && h.auditOn() {
				h.auditLogin(r, auditlog.ActLoginEnabled, p, auditlog.Messaged{N: sent})
			}
		} else {
			extra.SignedOut = &signedOut
			if p.Enabled && h.auditOn() {
				h.auditLogin(r, auditlog.ActLoginDisabled, p, auditlog.SignedOut{N: signedOut})
			}
		}
	}
	h.writeProvider(w, http.StatusOK, id, extra)
}

// samlChoiceRefusal is the early answer to a provider choice that sets the
// login p's SCIM match to match: 409 conflict while p holds a SCIM token
// and match is another than its own (samlMatchFixed); nil otherwise.
func samlChoiceRefusal(p metadb.LoginProvider, match string) error {
	moves := metadb.SCIMMatchOf(metadb.ProviderSettings{SCIMMatch: match}) != metadb.SCIMMatchOf(p.Settings)
	if p.SCIMTokenAt != nil && moves {
		return refuse(http.StatusConflict, "conflict", samlMatchFixed)
	}
	return nil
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
	p, err := h.db.LoginProvider(id)
	if err != nil {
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
	if !h.requireStepUp(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	defer h.logins.forget(id)
	if err := h.db.DeleteLoginProvider(id); err != nil {
		writeRefusal(w, err)
		return
	}
	h.auditLogin(r, auditlog.ActLoginDeleted, p, nil)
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

// credentialsRequest is the body of POST
// /api/login-providers/{id}/credentials (postProviderCredentials).
type credentialsRequest struct {
	ClientID           string   `json:"clientId"`
	ClientSecret       string   `json:"clientSecret"`
	RosterToken        string   `json:"rosterToken"`
	SlackSigningSecret string   `json:"slackSigningSecret"`
	ConfirmPending     bool     `json:"confirmPending"`
	Tenants            []string `json:"tenants"`
	// Issuer is an Okta or OpenID Connect login's issuer address, TenantID
	// an Entra login's directory (tenant) id and Domains a Google login's
	// domains; Label names the login, and RequiredClaim and RequiredValue an
	// OpenID Connect login's one required claim value.
	Issuer        string   `json:"issuer"`
	TenantID      string   `json:"tenantId"`
	Label         string   `json:"label"`
	RequiredClaim string   `json:"requiredClaim"`
	RequiredValue string   `json:"requiredValue"`
	Domains       []string `json:"domains"`
	// MetadataURL and MetadataXML are a SAML login's identity provider's
	// metadata, by its address or as the document; EmailAttribute and
	// NameAttribute the attributes its email and name are read from; and
	// SCIMMatch the pushed attribute its SCIM directory's people are tied
	// to sign-ins by, nil when the request names none.
	MetadataURL    string  `json:"metadataUrl"`
	MetadataXML    string  `json:"metadataXml"`
	EmailAttribute string  `json:"emailAttribute"`
	NameAttribute  string  `json:"nameAttribute"`
	SCIMMatch      *string `json:"scimMatch"`
	// Test asks a kind whose credentials are proven by test to start the
	// test sign-in of the credentials it saves, in the same request.
	Test bool `json:"test"`
	stepUpCreds
}

// samlFieldsIn reports whether req carries any field only the SAML kind
// takes.
func samlFieldsIn(req credentialsRequest) bool {
	return req.MetadataURL != "" || req.MetadataXML != "" || req.EmailAttribute != "" || req.NameAttribute != "" ||
		(req.SCIMMatch != nil && *req.SCIMMatch != "")
}

// postProviderCredentials is POST /api/login-providers/{id}/credentials,
// with the step-up. An unknown login is 404, before the body is read; the
// body is then read within the kind's bound (loginKind.bodyOr); a request
// the login's kind cannot take is 400 invalid (its shape); a locked server is
// provider-not-ready with the reason "code" (requireLoginUnlock); the kind
// then answers. The kinds other than Slack take typed credentials into the
// pending slot (oidcCredentials, with samlPending for a SAML login). A Slack
// login takes one of three shapes: the three typed values
// {"clientId", "clientSecret", "rosterToken"}, the pending values a paste
// link brought {"confirmPending": true}, or the stored values, with
// "tenants" alone. "tenants" ticks an organisation's workspaces; a
// workspace install admits its one workspace. In order: the server unable
// to host the login provider-not-ready (setupAddresses); nothing pending 404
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
//
// "test" is taken only by a kind whose credentials are proven by test
// (provesByTest; any other: 400 invalid, its shape's refusal first). With
// it, once the server is unlocked, the caller must be a web session, as
// the test route's caller must (400 web-session-only), the answer is not
// stored (Cache-Control: no-store), and the kind's save starts the test
// sign-in of the credentials it stored (oidcCredentials).
func (h *handler) postProviderCredentials(w http.ResponseWriter, r *http.Request) {
	p, err := h.db.LoginProvider(r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	k, ok := kindOf(p.Kind)
	var req credentialsRequest
	if !decodeJSONBody(w, r, k.bodyOr(64<<10), &req) {
		return
	}
	if ok && k.shape != nil {
		if err := k.shape(h, &req); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if req.Test && !k.provesByTest {
		writeRefusal(w, invalid("This login takes no test."))
		return
	}
	if err := h.requireLoginUnlock(); err != nil {
		writeRefusal(w, err)
		return
	}
	if req.Test {
		w.Header().Set("Cache-Control", "no-store")
		if !h.webSessionOnly(w, r) {
			return
		}
	}
	if !ok || k.credentials == nil {
		writeRefusal(w, providerNotReady(p.Label))
		return
	}
	k.credentials(h, w, r, p, req)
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

// deleteProviderCredentials is DELETE /api/login-providers/{id}/credentials
// {"currentPassword", "totp"}: after the step-up the login's credentials,
// pending ones and verified redirect address are dropped and the login is
// turned off, keeping the workspaces its accounts belong to, and every
// account that signs in with it alone (never an administrator) is signed
// out → {"signedOut": n}. Its SCIM token is revoked with them, the groups
// its directory pushed become ordinary groups, and its directory goes to
// none (metadb.ClearProviderCredentials). The audit log records the
// discard, the token's revoke when the login held one, and the directory's
// state going to none when it was another.
func (h *handler) deleteProviderCredentials(w http.ResponseWriter, r *http.Request) {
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
	if !h.requireStepUp(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	defer h.logins.forget(id)
	n, err := h.db.ClearProviderCredentials(id, time.Now())
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if h.auditOn() {
		h.auditLogin(r, auditlog.ActLoginCredentialsDiscarded, p, auditlog.SignedOut{N: n})
		if p.SCIMTokenAt != nil {
			h.auditLogin(r, auditlog.ActSCIMTokenRevoked, p, nil)
		}
		h.auditLoginSetting(r, p, "directory", h.directoryOf(p).State, dirStateNone)
	}
	writeSignedOut(w, n)
}

// postSetupLink is POST /api/login-providers/{id}/setup-link
// {"currentPassword", "totp"}: with the server unlocked (requireLoginUnlock),
// the login's kind taking a paste link (loginKind.paste; provider-not-ready
// otherwise) and the server able to host the login (setupAddresses, and the
// kind's text able to name the login's addresses: pasteSetup.request), and
// after the step-up, a new paste link, valid 7 days and replacing the
// previous one → {"url": "https://<domain>/app/login-setup/<link>",
// "request": "<the text to send whoever creates the app>"}, the text the
// kind's (pasteSetup.request). The link is answered here alone.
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
	k, ok := kindOf(p.Kind)
	if !ok || k.paste == nil {
		writeRefusal(w, providerNotReady(p.Label))
		return
	}
	base, redirect, err := h.setupAddresses(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	text := func(link string) (string, error) {
		return k.paste.request(p, serverName(base), redirect, startURL(base, id), link)
	}
	// The kind's text is composed once before anything is minted, so a
	// redirect address it cannot name its addresses from mints no link.
	if _, err := text(""); err != nil {
		writeRefusal(w, err)
		return
	}
	if !h.requireStepUp(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	raw, err := h.db.MintSetupLink(id, time.Now())
	if err != nil {
		writeRefusal(w, err)
		return
	}
	h.auditLogin(r, auditlog.ActLoginSetupLink, p, nil)
	link := base + webPath("/login-setup/"+raw)
	request, err := text(link)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": link, "request": request})
}
