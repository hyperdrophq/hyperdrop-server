package api

import (
	"context"
	"net/http"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// The kinds of company login this server runs: what each is called, which
// directory it can have, and the few steps only it knows (building its
// provider, taking its credentials, publishing its setup). The flow code asks
// this table and the login interfaces; only a kind's own file names its
// provider package.

// The directory a kind of login can have: none, one the server reads
// (pull), or one the company's directory writes to the server (push).
const (
	dirNone = "none"
	dirPull = "pull"
	dirPush = "push"
)

// loginKind is one kind of company login.
type loginKind struct {
	name      string // the name shown; "" = the login's label
	directory string // the directory this kind can have
	pkce      bool
	scim      bool
	// build answers the login's provider and roster from c.
	build func(r *loginRegistry, ctx context.Context, c kindConfig) (companylogin.Provider, companylogin.Roster, error)
	// credentials answers POST /api/login-providers/{id}/credentials for the
	// login p once the request req is read and shaped, the server unlocked
	// and p loaded; nil: the kind takes no credentials there.
	credentials func(h *handler, w http.ResponseWriter, r *http.Request, p metadb.LoginProvider, req credentialsRequest)
	// publish adds to out what an administrator creates the provider's app
	// with, when the server can host the login's setup.
	publish func(h *handler, p metadb.LoginProvider, out *providerOut)
	// refused answers the provider's own code when err is the provider
	// refusing a call, and false for any other error.
	refused func(err error) (code string, ok bool)
	// paste is the paste link through which someone else hands over the
	// app's credentials; nil: the kind takes no paste link.
	paste *pasteSetup
}

// pasteSetup is what a kind with a paste link knows: the address that
// creates the provider's app for server with the redirect address redirect,
// and how the three pasted values are verified, answering the workspace
// they reach and its name.
type pasteSetup struct {
	createApp func(server, redirect string) string
	verify    func(h *handler, ctx context.Context, clientID, clientSecret, rosterToken string) (metadb.PendingWorkspace, string, error)
}

// kindConfig is what a kind's build reads: a login's stored credentials, or
// pending ones.
type kindConfig struct {
	ClientID, ClientSecret, RosterToken, Issuer, EnterpriseID string
	Tenants                                                   []string
}

// loginKinds is every kind this server runs, by its stored name.
var loginKinds map[string]loginKind

// init fills loginKinds: a kind's functions read the table, which a
// package-level initializer may not.
func init() {
	loginKinds = map[string]loginKind{"slack": slackKind()}
}

// kindOf answers the kind named kind, with false for one this server does
// not run.
func kindOf(kind string) (loginKind, bool) {
	k, ok := loginKinds[kind]
	return k, ok
}

// kindName is how the login p is named where clients word its button
// ("Continue with <name>"): its kind's name, else its label.
func kindName(p metadb.LoginProvider) string {
	if k, ok := kindOf(p.Kind); ok && k.name != "" {
		return k.name
	}
	return p.Label
}

// providerRefused answers the provider's own code when err is a provider of
// any kind refusing a call, and false otherwise.
func providerRefused(err error) (string, bool) {
	for _, k := range loginKinds {
		if k.refused == nil {
			continue
		}
		if code, ok := k.refused(err); ok {
			return code, true
		}
	}
	return "", false
}

// readiness is how far a login must be set up for assemble to build it.
type readiness int

const (
	// needCredentials: it holds credentials, verified or not, on or off.
	needCredentials readiness = iota
	// needVerified: it holds verified credentials, on or off.
	needVerified
	// needOn: it is on, with verified credentials.
	needOn
)

// ready reports whether p is set up as far as need asks.
func (need readiness) ready(p metadb.LoginProvider) bool {
	switch {
	case !p.HasCredentials:
		return false
	case need >= needVerified && p.VerifiedAt == nil:
		return false
	case need >= needOn && !p.Enabled:
		return false
	}
	return true
}
