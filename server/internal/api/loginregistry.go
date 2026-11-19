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

	mu    sync.Mutex
	built map[string]builtLogin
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
	return &loginRegistry{db: db, endpoints: e, built: map[string]builtLogin{}}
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
	if !p.Enabled || !p.HasCredentials || p.VerifiedAt == nil || p.Kind != "slack" {
		return nil, nil, p, metadb.ErrProviderNotReady
	}
	r.mu.Lock()
	b, ok := r.built[id]
	r.mu.Unlock()
	if ok && b.clientID == p.ClientID && b.verifiedAt.Equal(*p.VerifiedAt) {
		return b.slack, b.slack, p, nil
	}
	secrets, err := r.db.ProviderSecrets(id)
	if err != nil {
		return nil, nil, p, err
	}
	s := slack.New(slack.Config{ClientID: p.ClientID, ClientSecret: secrets.ClientSecret, RosterToken: secrets.RosterToken,
		EnterpriseID: p.EnterpriseID, Tenants: tenantIDs(p), Endpoints: r.endpoints})
	r.mu.Lock()
	r.built[id] = builtLogin{clientID: p.ClientID, verifiedAt: *p.VerifiedAt, slack: s}
	r.mu.Unlock()
	return s, s, p, nil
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
// the company login providerID: https://<served domain>/login/<id>/callback,
// or under Deployment.LoginRedirectBase when it is set. It answers
// metadb.ErrProviderNotReady while the web client is not served or the
// server serves no domain, since the browser would come back to nothing.
func (h *handler) redirectURL(providerID string) (string, error) {
	if h.webState() != webapp.StateOn {
		return "", metadb.ErrProviderNotReady
	}
	base := strings.TrimSuffix(h.dep.LoginRedirectBase, "/")
	if base == "" {
		d := h.advertisedDomain()
		if d == "" {
			return "", metadb.ErrProviderNotReady
		}
		base = "https://" + d
	}
	return base + "/login/" + url.PathEscape(providerID) + "/callback", nil
}
