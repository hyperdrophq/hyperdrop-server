package api

import (
	"net/url"
	"strings"
	"sync"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/slack"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/webapp"
)

// loginRegistry builds each company login's provider from its stored
// secrets and keeps it while the provider's credentials stay the ones it
// was built from (its client id and when they were verified).
type loginRegistry struct {
	db        *metadb.DB
	endpoints slack.Endpoints
	// clock is the time a provider's paced directory reads (the daily
	// sync's sweep) read and wait on; nil is the real time.
	clock companylogin.Clock

	mu    sync.Mutex
	built map[string]builtLogin
	// proved holds, per login, the redirect address an administrator's own
	// connect last came back through while the login owed its provider that
	// address (proveRedirect), in memory only.
	proved map[string]string
}

type builtLogin struct {
	clientID   string
	verifiedAt time.Time
	slack      *slack.Slack
}

// newLoginRegistry answers a registry over db reaching Slack at e, or at
// slack.Production() when e is the zero value.
func newLoginRegistry(db *metadb.DB, e slack.Endpoints) *loginRegistry {
	if e == (slack.Endpoints{}) {
		e = slack.Production()
	}
	return &loginRegistry{db: db, endpoints: e, built: map[string]builtLogin{}, proved: map[string]string{}}
}

// provider answers the company login id as a provider and a roster, with
// its stored record. A login that is off, holds no verified credentials or
// is of a kind this server cannot run answers its record and
// metadb.ErrProviderNotReady; an unknown id, metadb.ErrNoSuchProvider.
func (r *loginRegistry) provider(id string) (companylogin.Provider, companylogin.Roster, metadb.LoginProvider, error) {
	p, err := r.db.LoginProvider(id)
	if err != nil {
		return nil, nil, p, err
	}
	prov, roster, err := r.providerFor(p)
	return prov, roster, p, err
}

// providerFor is provider for the record p its caller has just read.
func (r *loginRegistry) providerFor(p metadb.LoginProvider) (companylogin.Provider, companylogin.Roster, error) {
	id := p.ID
	if !p.Enabled || !p.HasCredentials || p.VerifiedAt == nil || p.Kind != "slack" {
		return nil, nil, metadb.ErrProviderNotReady
	}
	r.mu.Lock()
	b, ok := r.built[id]
	r.mu.Unlock()
	if ok && b.clientID == p.ClientID && b.verifiedAt.Equal(*p.VerifiedAt) {
		return b.slack, b.slack, nil
	}
	secrets, err := r.db.ProviderSecrets(id)
	if err != nil {
		return nil, nil, err
	}
	s := slack.New(slack.Config{ClientID: p.ClientID, ClientSecret: secrets.ClientSecret, RosterToken: secrets.RosterToken,
		EnterpriseID: p.EnterpriseID, Tenants: tenantIDs(p), Endpoints: r.endpoints, Clock: r.clock})
	r.mu.Lock()
	r.built[id] = builtLogin{clientID: p.ClientID, verifiedAt: *p.VerifiedAt, slack: s}
	r.mu.Unlock()
	return s, s, nil
}

// forget drops the provider built for id, so the next sign-in builds it
// from what is stored, for a write to the provider to call.
func (r *loginRegistry) forget(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.built, id)
}

// tenantIDs are the ids of the tenants p admits.
func tenantIDs(p metadb.LoginProvider) []string {
	out := make([]string, 0, len(p.Tenants))
	for _, t := range p.Tenants {
		out = append(out, t.ID)
	}
	return out
}

// redirectURL is the address the provider sends the browser back to for
// the company login providerID: <loginOrigin>/login/<id>/callback.
func (h *handler) redirectURL(providerID string) (string, error) {
	base, err := h.loginOrigin()
	if err != nil {
		return "", err
	}
	return base + "/login/" + url.PathEscape(providerID) + "/callback", nil
}

// loginOrigin is the origin a company login's start and callback are
// served on: https://<served domain>, or Deployment.LoginRedirectBase when
// it is set. It answers metadb.ErrProviderNotReady while the web client is
// not served or the server serves no domain, since the browser would come
// back to nothing.
func (h *handler) loginOrigin() (string, error) {
	if h.webState() != webapp.StateOn {
		return "", metadb.ErrProviderNotReady
	}
	base := h.loginBase()
	if base == "" {
		return "", metadb.ErrProviderNotReady
	}
	return base, nil
}

// loginBase is the origin company login addresses are built on:
// Deployment.LoginRedirectBase when it is set, else https://<served domain>,
// "" when the server serves no domain.
func (h *handler) loginBase() string {
	if base := strings.TrimSuffix(h.dep.LoginRedirectBase, "/"); base != "" {
		return base
	}
	if d := h.advertisedDomain(); d != "" {
		return "https://" + d
	}
	return ""
}

// proveRedirect records that a round trip through the provider of the login
// id came back through the redirect address url: the provider's app takes
// it.
func (r *loginRegistry) proveRedirect(id, url string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.proved[id] = url
}

// provedRedirect answers the redirect address a round trip last proved for
// the login id, "" for none.
func (r *loginRegistry) provedRedirect(id string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.proved[id]
}

// dropProof forgets the address proved for the login id.
func (r *loginRegistry) dropProof(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.proved, id)
}

// newRedirect answers the redirect address the provider's app must be given
// before the login p takes a sign-in again: the server's redirect address
// now (redirectURL), when p's credentials were verified with another one.
// It is "" when they were verified with this one, when they were saved
// with no address recorded (nothing to compare with until they are saved
// again), and when the server has no redirect address now, which hides the
// login on its own. It is worked out wherever a login is read, so every
// way the address changes is covered, whether or not it went through the
// address routes.
func (h *handler) newRedirect(p metadb.LoginProvider) string {
	if p.RedirectURL == "" {
		return ""
	}
	cur, err := h.redirectURL(p.ID)
	if err != nil || cur == p.RedirectURL {
		return ""
	}
	return cur
}
