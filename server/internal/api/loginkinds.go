package api

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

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
	vendor    string // the product the setup texts name ("Keycloak"); "" = kindName, else "OpenID Connect"
	directory string // the directory this kind can have
	pkce      bool
	scim      bool
	// groups, messages and picks are what a login of this kind can do
	// besides signing people in: groups follow its user groups, the server
	// sends its people messages, and an administrator picks who signs in
	// from its member list.
	groups, messages, picks bool
	// rosterWithCredentials: the credentials that sign people in also read
	// the directory, so a login with verified credentials has an active one.
	rosterWithCredentials bool
	// provesByTest: the credentials saved for a login of this kind wait in
	// its pending slot until an administrator's test sign-in proves them
	// (logintest.go).
	provesByTest bool
	// build answers the login's provider and roster from c.
	build func(r *loginRegistry, ctx context.Context, c kindConfig) (companylogin.Provider, companylogin.Roster, error)
	// shape checks, and may tidy, a credentials request for a login of this
	// kind before anything else is asked of it: a request it cannot take is
	// a 400 invalid refusal naming what is wrong.
	shape func(h *handler, req *credentialsRequest) error
	// credentials answers POST /api/login-providers/{id}/credentials for the
	// login p once the request req is read and shaped, the server unlocked
	// and p loaded; nil: the kind takes no credentials there.
	credentials func(h *handler, w http.ResponseWriter, r *http.Request, p metadb.LoginProvider, req credentialsRequest)
	// describe adds to out the kind's own fields of the login p, and of the
	// credentials pc waiting in its pending slot (nil for none); nil: the
	// kind has none.
	describe func(p metadb.LoginProvider, pc *metadb.PendingCredentials, out *providerOut)
	// publish adds to out what an administrator creates the provider's app
	// with, when the server can host the login's setup at base, the
	// provider sending the browser back to redirect.
	publish func(h *handler, p metadb.LoginProvider, base, redirect string, out *providerOut)
	// refused answers the provider's own code when err is the provider
	// refusing a call, and false for any other error.
	refused func(err error) (code string, ok bool)
	// paste is the paste link through which someone else hands over the
	// app's credentials; nil: the kind takes no paste link.
	paste *pasteSetup
	// postBinding names the form fields the provider posts its answer and
	// the start's state in; nil: the provider answers on the callback's
	// address.
	postBinding *postBinding
	// bodyMax bounds the body of the credentials route and the paste
	// submit for a login of this kind; 0 leaves each route's own bound.
	bodyMax int64
	// spMetadata answers the metadata the server publishes for the login p
	// to its provider; nil: the kind publishes none (404).
	spMetadata func(h *handler, p metadb.LoginProvider) ([]byte, error)
	// providers maps each provider a login of this kind is set up with, as
	// the administrator chooses it (PATCH samlProvider), to the SCIM match
	// that choice sets (metadb.ProviderSettings.SCIMMatch); nil: the kind
	// takes no provider choice.
	providers map[string]string
	// refresh reads again what the login p's details were read from and
	// stores what changed, answering whether anything did; nil: the kind
	// has nothing to refresh.
	refresh func(h *handler, ctx context.Context, p metadb.LoginProvider, now time.Time) (changed bool, err error)
}

// postBinding is the form a provider posts its answer in: the field holding
// the answer and the one holding the start's state, and the most bytes the
// checked result of an answer may hold (checkedAnswer.size).
type postBinding struct {
	answer, state string
	resultMax     int64
}

// bodyOr is the bound on a credentials or paste body for a login of the
// kind k: its own (bodyMax), else def.
func (k loginKind) bodyOr(def int64) int64 {
	if k.bodyMax > 0 {
		return k.bodyMax
	}
	return def
}

// pasteSetup is what a kind with a paste link knows. The paste is shaped by
// the kind's shape, as a credentials request carrying the pasted fields
// alone, before read is asked.
type pasteSetup struct {
	// request is the text an administrator sends whoever creates the
	// provider's app for the login p on server: what to create it with (the
	// redirect address redirect, the start address start) and the paste
	// link paste its details come back through. An error is a redirect
	// address the kind cannot name its own addresses from, which the server
	// cannot host the login on; the text does not depend on paste for it.
	request func(p metadb.LoginProvider, server, redirect, start, paste string) (string, error)
	// refusal is what a paste the kind's shape refuses is answered with,
	// as 400 invalid, when the shape's own message names what only the
	// administrator's route takes; "" answers the shape's own.
	refusal string
	// addresses: the paste page answers the redirect and start addresses,
	// which the person holding the link enters in the provider's app;
	// otherwise it answers the workspace the login already names.
	addresses bool
	// read takes the shaped paste req for the login p to the provider and
	// answers the pending credentials to store and the paste's answer. A
	// provider that does not answer is provider-unavailable; nothing here
	// stores anything.
	read func(h *handler, ctx context.Context, p metadb.LoginProvider, req credentialsRequest) (metadb.PendingCredentials, map[string]any, error)
	// spaced: read fetches an address the paste names, so a read that
	// failed holds the link's next one back (pasteReadBook).
	spaced bool
	// values answers the addresses the paste page shows, when addresses is
	// set, for a login on base whose redirect and start addresses are
	// redirect and start: added to redirectUrl and startUrl; nil adds none.
	values func(base, redirect, start string) map[string]string
}

// kindConfig is what a kind's build reads: a login's stored credentials, or
// pending ones.
type kindConfig struct {
	ClientID, ClientSecret, RosterToken, Issuer, EnterpriseID string
	Tenants                                                   []string
	// RequiredClaim and RequiredValue name one claim value a sign-in must
	// carry; "" is none.
	RequiredClaim, RequiredValue string
	// ProviderID is the login's id.
	ProviderID string
	// PushDirectory: the login holds a SCIM token and its directory is
	// active, so the rows the company's directory pushed are its roster
	// (scimRoster). A build from pending credentials leaves it false.
	PushDirectory bool
	// Settings are the kind's own options the credentials were saved with.
	Settings metadb.ProviderSettings
}

// loginKinds is every kind this server runs, by its stored name.
var loginKinds map[string]loginKind

// init fills loginKinds: a kind's functions read the table, which a
// package-level initializer may not.
func init() {
	loginKinds = map[string]loginKind{"slack": slackKind()}
	for kind, k := range oidcKinds() {
		loginKinds[kind] = k
	}
	loginKinds["saml"] = samlKind()
}

// kindOf answers the kind named kind, with false for one this server does
// not run.
func kindOf(kind string) (loginKind, bool) {
	k, ok := loginKinds[kind]
	return k, ok
}

// kindNames answers the stored names of every kind this server runs, in
// sorted order, each quoted and joined by " | ", as a refusal lists them.
func kindNames() string {
	names := make([]string, 0, len(loginKinds))
	for kind := range loginKinds {
		names = append(names, strconv.Quote(kind))
	}
	slices.Sort(names)
	return strings.Join(names, " | ")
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

// The directory's states: nothing answers who is still in the company
// (none), a directory is set up and filling (connecting), or it is the
// authority on who is a member (active).
const (
	dirStateNone       = "none"
	dirStateConnecting = "connecting"
	dirStateActive     = "active"
)

// directoryOut is a login's directory as the admin screens read it: the
// kind it is (dirNone, dirPull, dirPush) and its state. A login holding a
// SCIM token also answers the endpoint's address (URL, absent while the
// server serves no domain), when the token was minted (TokenAt), the last
// request it was presented with (LastRequestAt, absent before the first),
// what activating would do now (Counts) and the names of at most 100 of
// the people it would sign out (SignOutNames, absent when it signs out
// nobody), and whether an administrator has passed its match step
// (MatchDone, metadb.SetSCIMMatchDone); every one of those is absent on any
// other login (scimDirectory).
type directoryOut struct {
	Kind          string           `json:"kind"`
	State         string           `json:"state"`
	URL           string           `json:"url,omitempty"`
	TokenAt       *time.Time       `json:"tokenAt,omitempty"`
	LastRequestAt *time.Time       `json:"lastRequestAt,omitempty"`
	Counts        *directoryCounts `json:"counts,omitempty"`
	SignOutNames  []string         `json:"signOutNames,omitempty"`
	MatchDone     bool             `json:"matchDone,omitempty"`
}

// directoryCounts is what activating a login's SCIM directory would do now
// (metadb.SCIMPreview): the people pushed, those with a usable id, those
// of them already bound to an account, the accounts it would make, the
// people in conflict, and the accounts it would sign out.
type directoryCounts struct {
	Pushed    int `json:"pushed"`
	Usable    int `json:"usable"`
	Matched   int `json:"matched"`
	ToMake    int `json:"toMake"`
	Conflicts int `json:"conflicts"`
	SignOut   int `json:"signOut"`
}

// directoryOf answers the directory of the login p: the kind of directory
// its kind can have, and its state. A kind whose credentials read the
// directory has an active one once they are verified. A push kind's is
// active exactly when the rows its directory pushed are its roster
// (pushesDirectory), so it is never active without a SCIM token or on a
// kind that takes no SCIM: a stored active state short of that reads as
// connecting, and the login's sign-ins end on a schedule (limited). Any
// other login's state is the one stored on it
// (metadb.LoginProvider.DirectoryState), none when none is.
func (h *handler) directoryOf(p metadb.LoginProvider) directoryOut {
	k, ok := kindOf(p.Kind)
	if !ok {
		return directoryOut{Kind: dirNone, State: dirStateNone}
	}
	if k.rosterWithCredentials && needVerified.ready(p) {
		return directoryOut{Kind: k.directory, State: dirStateActive}
	}
	switch {
	case p.DirectoryState == "":
		return directoryOut{Kind: k.directory, State: dirStateNone}
	case k.directory == dirPush && !pushesDirectory(k, p):
		return directoryOut{Kind: k.directory, State: dirStateConnecting}
	case p.DirectoryState == metadb.DirectoryActive:
		return directoryOut{Kind: k.directory, State: dirStateActive}
	}
	return directoryOut{Kind: k.directory, State: dirStateConnecting}
}

// askDirectory reports whether the flow asks the directory roster, a
// login's built roster, about a person: a login with no directory to ask
// has a nil roster, and then the provider's own answer at a sign-in is the
// membership (memberNow), the confirm of an app's sign-in goes on from that
// answer (memberAtYes), and no background pass asks about anyone
// (recheckLogin, syncIfDue).
func (h *handler) askDirectory(roster companylogin.Roster) bool { return roster != nil }

// kindReadsDirectory reports whether the credentials of the login p's kind
// read a directory (rosterWithCredentials): a login of any other kind has
// no directory to list, read or message through, which is known without
// building it.
func kindReadsDirectory(p metadb.LoginProvider) bool {
	k, ok := kindOf(p.Kind)
	return ok && k.rosterWithCredentials
}

// limited reports whether the sign-ins of the login p end on a schedule
// (metadb.LimitedWebFor, metadb.LimitedWebIdle, metadb.LimitedDeviceFor):
// its directory is not active and its kind's credentials do not read one.
// Every mint of a sign-in the login vouched for, and every bind that drops
// an account's password, asks it of the login as its own transaction reads
// it (metadb.LimitedBy), and the store writes the answer on the sign-ins'
// rows.
func (h *handler) limited(p metadb.LoginProvider) bool {
	k, ok := kindOf(p.Kind)
	return h.directoryOf(p).State != dirStateActive && !(ok && k.rosterWithCredentials)
}

// capabilitiesOut is what a login can do besides signing people in, as the
// admin screens read it (loginKind).
type capabilitiesOut struct {
	Groups   bool `json:"groups"`
	Messages bool `json:"messages"`
	Picks    bool `json:"picks"`
	SCIM     bool `json:"scim"`
}

// capabilitiesOf answers what a login of the kind k can do.
func capabilitiesOf(k loginKind) capabilitiesOut {
	return capabilitiesOut{Groups: k.groups, Messages: k.messages, Picks: k.picks, SCIM: k.scim}
}

// sessionLimitOut is how long, in seconds, a sign-in through a limited
// login lasts.
type sessionLimitOut struct {
	Web     int64 `json:"web"`
	WebIdle int64 `json:"webIdle"`
	Apps    int64 `json:"apps"`
}

// sessionLimit answers the limits a limited login's sign-ins are held to.
func sessionLimit() sessionLimitOut {
	return sessionLimitOut{Web: int64(metadb.LimitedWebFor / time.Second), WebIdle: int64(metadb.LimitedWebIdle / time.Second),
		Apps: int64(metadb.LimitedDeviceFor / time.Second)}
}
