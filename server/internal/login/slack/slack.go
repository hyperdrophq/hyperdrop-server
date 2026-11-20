// Package slack is the Slack company login: Sign in with Slack (OpenID Connect) for the sign-in,
// and the Web API, with the app's bot token, for the directory.
package slack

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"hyperdrop/server/internal/login"
)

// Config is one Slack provider: the app's client id and secret (the sign-in), its bot token (the
// directory), the Enterprise organisation it is installed in ("" for a plain workspace), the
// team IDs whose members count, and where Slack is. Clock is the time a sweep's paced calls read
// and wait on; nil is login.SystemClock.
type Config struct {
	ClientID, ClientSecret, RosterToken, EnterpriseID string
	Tenants                                           []string
	Endpoints                                         Endpoints
	Clock                                             login.Clock
}

// Slack signs people in with Slack and reads its directory and user groups. It is a
// login.Provider, a login.Roster, a login.Directory and a login.UserGroups.
type Slack struct {
	cfg    Config
	client *http.Client
	keys   *oidc.RemoteKeySet
	api    webAPI
	clock  login.Clock
	pace   pacer
}

var (
	_ login.Provider   = (*Slack)(nil)
	_ login.Roster     = (*Slack)(nil)
	_ login.Directory  = (*Slack)(nil)
	_ login.UserGroups = (*Slack)(nil)
)

// The claims of Slack's ID token that name the person's workspace and user.
const (
	claimTeamID = "https://slack.com/team_id"
	claimUserID = "https://slack.com/user_id"
)

// New answers the provider c describes. Its signing keys are fetched when a sign-in first needs
// them and kept for the provider's life.
func New(c Config) *Slack {
	client := c.Endpoints.client()
	clock := c.Clock
	if clock == nil {
		clock = login.SystemClock
	}
	return &Slack{
		cfg:    c,
		client: client,
		keys:   oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), client), c.Endpoints.JWKSURL),
		api:    webAPI{base: c.Endpoints.APIBase, client: client, token: c.RosterToken},
		clock:  clock,
	}
}

func (s *Slack) oauth(redirectURL string) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     s.cfg.ClientID,
		ClientSecret: s.cfg.ClientSecret,
		Endpoint: oauth2.Endpoint{
			AuthURL:   s.cfg.Endpoints.AuthURL,
			TokenURL:  s.cfg.Endpoints.TokenURL,
			AuthStyle: oauth2.AuthStyleInParams,
		},
		RedirectURL: redirectURL,
		Scopes:      []string{oidc.ScopeOpenID, "email", "profile"},
	}
}

// Begin answers Slack's authorize address for st: the code flow, with st's state and nonce and no
// response_mode, so Slack sends the browser back with a GET carrying the code in the query. It
// names the workspace (team) only when the provider is an Enterprise one with exactly one tenant.
// A PKCE challenge goes with it only when st carries a verifier.
func (s *Slack) Begin(st login.Start) string {
	opts := []oauth2.AuthCodeOption{oidc.Nonce(st.Nonce)}
	if s.cfg.EnterpriseID != "" && len(st.Tenants) == 1 {
		opts = append(opts, oauth2.SetAuthURLParam("team", st.Tenants[0]))
	}
	if st.PKCEVerifier != "" {
		opts = append(opts, oauth2.S256ChallengeOption(st.PKCEVerifier))
	}
	return s.oauth(st.RedirectURL).AuthCodeURL(st.State, opts...)
}

// Finish exchanges the code Slack sent back for an ID token and answers the person it proves.
// The callback's state must be st's, the token must verify against Slack's signing keys, issuer
// and the app's client id, carry st's nonce, and name one of st's tenants; otherwise
// ResultBadProof, as is the token endpoint refusing the code (refusesTheCode). A cancel at Slack
// is ResultDenied. Slack unreachable, slow past callTimeout on a request, limiting the rate,
// failing on its side, refusing the app's credentials, or answering something unreadable is
// ResultUnknown.
func (s *Slack) Finish(ctx context.Context, st login.Start, callback url.Values) (login.Identity, login.Result) {
	if e := callback.Get("error"); e != "" {
		if e == "access_denied" {
			return login.Identity{}, login.ResultDenied
		}
		return login.Identity{}, login.ResultUnknown
	}
	if st.State == "" || !same(callback.Get("state"), st.State) || callback.Get("code") == "" {
		return login.Identity{}, login.ResultBadProof
	}

	xctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, s.client), callTimeout)
	defer cancel()
	var opts []oauth2.AuthCodeOption
	if st.PKCEVerifier != "" {
		opts = append(opts, oauth2.VerifierOption(st.PKCEVerifier))
	}
	tok, err := s.oauth(st.RedirectURL).Exchange(xctx, callback.Get("code"), opts...)
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && refusesTheCode(re) {
			return login.Identity{}, login.ResultBadProof
		}
		return login.Identity{}, login.ResultUnknown
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return login.Identity{}, login.ResultUnknown
	}

	vctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	keys := &watchedKeys{remote: s.keys}
	idt, err := oidc.NewVerifier(s.cfg.Endpoints.Issuer, keys, &oidc.Config{ClientID: s.cfg.ClientID}).Verify(vctx, raw)
	if err != nil {
		if keys.unreachable {
			return login.Identity{}, login.ResultUnknown
		}
		return login.Identity{}, login.ResultBadProof
	}
	if st.Nonce == "" || !same(idt.Nonce, st.Nonce) {
		return login.Identity{}, login.ResultBadProof
	}
	var claims struct {
		TeamID string `json:"https://slack.com/team_id"`
		UserID string `json:"https://slack.com/user_id"`
		Email  string `json:"email"`
		Name   string `json:"name"`
	}
	if err := idt.Claims(&claims); err != nil || claims.UserID == "" || claims.TeamID == "" {
		return login.Identity{}, login.ResultBadProof
	}
	if !slices.Contains(st.Tenants, claims.TeamID) {
		return login.Identity{}, login.ResultBadProof
	}
	return login.Identity{Subject: claims.UserID, Tenant: claims.TeamID, Email: claims.Email, DisplayName: claims.Name}, login.ResultOK
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// notARefusal holds the token endpoint's error codes that say nothing about the code: Slack
// failing or limiting the rate (transient), or the app's credentials being wrong (a fault of the
// provider's configuration, not of the sign-in).
var notARefusal = map[string]bool{
	"ratelimited": true, "internal_error": true, "fatal_error": true, "service_unavailable": true,
	"request_timeout": true, "bad_client_secret": true, "invalid_client_id": true,
}

// refusesTheCode reports whether the token endpoint's error answer refuses this code: an error
// code under a status below 500 other than 429, and not one of notARefusal.
func refusesTheCode(re *oauth2.RetrieveError) bool {
	if re.ErrorCode == "" || re.Response == nil || notARefusal[re.ErrorCode] {
		return false
	}
	status := re.Response.StatusCode
	return status < 500 && status != http.StatusTooManyRequests
}

// watchedKeys is the provider's key set, noting whether a verification failed because the keys
// could not be fetched rather than because the signature is wrong.
type watchedKeys struct {
	remote      *oidc.RemoteKeySet
	unreachable bool
}

func (k *watchedKeys) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	payload, err := k.remote.VerifySignature(ctx, jwt)
	if err != nil && fetchFailed(err) {
		k.unreachable = true
	}
	return payload, err
}

// fetchFailed reports whether a key set error is a failure to fetch the keys (no answer, a
// timeout, an answer past maxBody, not HTTP 200, not a key set) rather than a signature no key
// verifies. RemoteKeySet prefixes every fetch failure with "fetching keys"; a network error, a
// deadline and the body cap are also recognised by the error chain.
func fetchFailed(err error) bool {
	var ue *url.Error
	return strings.HasPrefix(err.Error(), "fetching keys") || errors.As(err, &ue) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errTooLarge)
}

// LoginTenantChoice is one workspace whose members may be allowed to sign in.
type LoginTenantChoice struct {
	TeamID, Name string
}

// Workspace is what a bot token is installed in: a workspace (TeamID, Name), which belongs to an
// Enterprise organisation when EnterpriseID is set, or, for an install across an organisation,
// the organisation alone (TeamID empty).
type Workspace struct {
	TeamID, Name, EnterpriseID, EnterpriseName string
}

// Verify checks botToken against Slack (auth.test, team.info) and answers what it is installed
// in, with the workspaces whose members could sign in: the one workspace, or, for an install
// across an Enterprise organisation, every workspace of the organisation the app has been added
// to (auth.teams.list).
func Verify(ctx context.Context, e Endpoints, botToken string) (Workspace, []LoginTenantChoice, error) {
	api := webAPI{base: e.APIBase, client: e.client(), token: botToken}
	var auth struct {
		TeamID              string `json:"team_id"`
		EnterpriseID        string `json:"enterprise_id"`
		IsEnterpriseInstall bool   `json:"is_enterprise_install"`
	}
	if err := api.call(ctx, "auth.test", nil, &auth); err != nil {
		return Workspace{}, nil, err
	}
	params := url.Values{}
	if auth.TeamID != "" {
		params.Set("team", auth.TeamID)
	}
	var info struct {
		Team struct {
			ID             string `json:"id"`
			Name           string `json:"name"`
			EnterpriseID   string `json:"enterprise_id"`
			EnterpriseName string `json:"enterprise_name"`
		} `json:"team"`
	}
	if err := api.call(ctx, "team.info", params, &info); err != nil {
		return Workspace{}, nil, err
	}
	t := info.Team

	if auth.IsEnterpriseInstall {
		if auth.EnterpriseID == "" {
			return Workspace{}, nil, errors.New("slack: auth.test names an organisation install without its id")
		}
		ws := Workspace{EnterpriseID: auth.EnterpriseID, EnterpriseName: t.EnterpriseName}
		if ws.EnterpriseName == "" && t.ID == auth.EnterpriseID {
			ws.EnterpriseName = t.Name
		}
		choices, err := orgWorkspaces(ctx, api)
		if err != nil {
			return Workspace{}, nil, err
		}
		return ws, choices, nil
	}
	if t.ID == "" || (auth.TeamID != "" && t.ID != auth.TeamID) {
		return Workspace{}, nil, errors.New("slack: team.info does not name the token's workspace")
	}
	enterprise := t.EnterpriseID
	if enterprise == "" {
		enterprise = auth.EnterpriseID
	}
	ws := Workspace{TeamID: t.ID, Name: t.Name, EnterpriseID: enterprise, EnterpriseName: t.EnterpriseName}
	return ws, []LoginTenantChoice{{TeamID: t.ID, Name: t.Name}}, nil
}

// TeamInfo asks team.info, with botToken, about the workspace teamID and answers its name: a
// workspace the token cannot reach is the API's refusal (*APIError).
func TeamInfo(ctx context.Context, e Endpoints, botToken, teamID string) (LoginTenantChoice, error) {
	api := webAPI{base: e.APIBase, client: e.client(), token: botToken}
	var info struct {
		Team struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"team"`
	}
	if err := api.call(ctx, "team.info", url.Values{"team": {teamID}}, &info); err != nil {
		return LoginTenantChoice{}, err
	}
	if info.Team.ID != teamID {
		return LoginTenantChoice{}, errors.New("slack: team.info answered about another workspace")
	}
	return LoginTenantChoice{TeamID: teamID, Name: info.Team.Name}, nil
}

// maxTeamPages bounds how many pages of auth.teams.list are read.
const maxTeamPages = 100

// orgWorkspaces reads every page of auth.teams.list.
func orgWorkspaces(ctx context.Context, api webAPI) ([]LoginTenantChoice, error) {
	var out []LoginTenantChoice
	cursor := ""
	for range maxTeamPages {
		params := url.Values{"limit": {"200"}}
		if cursor != "" {
			params.Set("cursor", cursor)
		}
		var page struct {
			Teams []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"teams"`
			Meta struct {
				NextCursor string `json:"next_cursor"`
			} `json:"response_metadata"`
		}
		if err := api.call(ctx, "auth.teams.list", params, &page); err != nil {
			return nil, err
		}
		for _, t := range page.Teams {
			if t.ID == "" {
				return nil, errors.New("slack: auth.teams.list names a workspace without its id")
			}
			out = append(out, LoginTenantChoice{TeamID: t.ID, Name: t.Name})
		}
		if page.Meta.NextCursor == "" {
			return out, nil
		}
		cursor = page.Meta.NextCursor
	}
	return nil, errors.New("slack: auth.teams.list has too many pages")
}

// Message posts text to the user's direct messages with the app (chat.postMessage to the user
// ID), as the app's bot.
func (s *Slack) Message(ctx context.Context, userID, text string) error {
	var out struct{}
	return s.api.call(ctx, "chat.postMessage", url.Values{"channel": {userID}, "text": {text}}, &out)
}
