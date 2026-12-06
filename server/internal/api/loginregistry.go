package api

import (
	"context"
	"errors"
	"hyperdrop/server/internal/login/outbound"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/webapp"
)

// loginRegistry builds each company login's provider from its stored
// secrets through its kind (loginKinds) and keeps a login that is on while
// the provider's credentials stay the ones it was built from (its client id
// and when they were verified).
type loginRegistry struct {
	db        *metadb.DB
	endpoints slackEndpoints
	// oidcBases is where Google's and Microsoft's issuers are.
	oidcBases OIDCBases
	// clock is the time a provider's paced directory reads (the daily
	// sync's sweep) read and wait on; nil is the real time.
	clock companylogin.Clock
	// outbound fetches a provider's documents; it checks the address it
	// dials (outbound.New).
	outbound *http.Client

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
	provider   companylogin.Provider
	roster     companylogin.Roster
}

// newLoginRegistry answers a registry over db reaching Slack at e, or at
// Slack's own addresses when e is the zero value.
func newLoginRegistry(db *metadb.DB, e slackEndpoints) *loginRegistry {
	return &loginRegistry{db: db, endpoints: slackEndpointsOr(e), oidcBases: oidcBasesOr(OIDCBases{}),
		built: map[string]builtLogin{}, proved: map[string]string{}, outbound: outbound.New(outbound.PolicyFromEnv(os.Getenv))}
}

// provider answers the company login id as a provider and a roster, with
// its stored record: assemble with needOn.
func (r *loginRegistry) provider(ctx context.Context, id string) (companylogin.Provider, companylogin.Roster, metadb.LoginProvider, error) {
	p, err := r.db.LoginProvider(id)
	if err != nil {
		return nil, nil, p, err
	}
	prov, roster, err := r.assemble(ctx, p, needOn)
	return prov, roster, p, err
}

// assemble builds the login p, whose record its caller has just read,
// through its kind from its stored credentials, once p is set up as far as
// need asks. A login not set up that far, or of a kind this server does not
// run, is metadb.ErrProviderNotReady for needOn and the provider-not-ready
// refusal naming its label (providerNotReady) otherwise. With needOn the
// login is kept, and answered again while its client id and verification
// time stay the same; a build that fails, companylogin.ErrUnreachable
// among them, is never kept.
func (r *loginRegistry) assemble(ctx context.Context, p metadb.LoginProvider, need readiness) (companylogin.Provider, companylogin.Roster, error) {
	k, ok := kindOf(p.Kind)
	if !ok || !need.ready(p) {
		if need == needOn {
			return nil, nil, metadb.ErrProviderNotReady
		}
		return nil, nil, providerNotReady(p.Label)
	}
	if need == needOn {
		r.mu.Lock()
		b, ok := r.built[p.ID]
		r.mu.Unlock()
		if ok && b.clientID == p.ClientID && b.verifiedAt.Equal(*p.VerifiedAt) {
			return b.provider, b.roster, nil
		}
	}
	secrets, err := r.db.ProviderSecrets(p.ID)
	if err != nil {
		return nil, nil, err
	}
	prov, roster, err := k.build(r, ctx, kindConfig{ClientID: p.ClientID, ClientSecret: secrets.ClientSecret,
		RosterToken: secrets.RosterToken, Issuer: p.Issuer, EnterpriseID: p.EnterpriseID, Tenants: tenantIDs(p),
		RequiredClaim: p.Settings.RequiredClaim, RequiredValue: p.Settings.RequiredValue})
	if err != nil {
		return nil, nil, err
	}
	if need == needOn {
		r.mu.Lock()
		r.built[p.ID] = builtLogin{clientID: p.ClientID, verifiedAt: *p.VerifiedAt, provider: prov, roster: roster}
		r.mu.Unlock()
	}
	return prov, roster, nil
}

// errNothingPending is a login whose pending slot holds nothing.
var errNothingPending = refuse(http.StatusNotFound, "not-found", "No details are waiting for their test.")

// pending builds the login p, whose record its caller has just read,
// through its kind from the credentials in its pending slot (pendingSlot,
// then buildPending), whether the login is on or verified or not, and
// answers them beside the provider. It is never kept.
func (r *loginRegistry) pending(ctx context.Context, p metadb.LoginProvider) (companylogin.Provider, metadb.PendingCredentials, error) {
	pc, _, err := r.pendingSlot(p)
	if err != nil {
		return nil, metadb.PendingCredentials{}, err
	}
	prov, err := r.buildPending(ctx, p, pc)
	if err != nil {
		return nil, metadb.PendingCredentials{}, err
	}
	return prov, pc, nil
}

// pendingSlot reads the pending slot of the login p, whose record its
// caller has just read, once: the credentials and the digest of the save
// that stored them (metadb.DB.PendingSlot). A login with nothing pending is
// errNothingPending, and one of a kind this server does not run the
// provider-not-ready refusal naming its label.
func (r *loginRegistry) pendingSlot(p metadb.LoginProvider) (metadb.PendingCredentials, string, error) {
	if _, ok := kindOf(p.Kind); !ok {
		return metadb.PendingCredentials{}, "", providerNotReady(p.Label)
	}
	if !p.HasPending {
		return metadb.PendingCredentials{}, "", errNothingPending
	}
	pc, digest, err := r.db.PendingSlot(p.ID)
	if err != nil {
		return metadb.PendingCredentials{}, "", err
	}
	if pc.ClientID == "" {
		return metadb.PendingCredentials{}, "", errNothingPending
	}
	return pc, digest, nil
}

// buildPending builds the login p through its kind from pc, credentials its
// pending slot held; a build that fails is its error,
// companylogin.ErrUnreachable among them. Nothing it builds is kept.
func (r *loginRegistry) buildPending(ctx context.Context, p metadb.LoginProvider, pc metadb.PendingCredentials) (companylogin.Provider, error) {
	k, ok := kindOf(p.Kind)
	if !ok {
		return nil, providerNotReady(p.Label)
	}
	prov, _, err := k.build(r, ctx, kindConfig{ClientID: pc.ClientID, ClientSecret: pc.ClientSecret,
		RosterToken: pc.RosterToken, Issuer: pc.Issuer, EnterpriseID: pc.Workspace.EnterpriseID, Tenants: pendingTenantIDs(pc),
		RequiredClaim: pc.Settings.RequiredClaim, RequiredValue: pc.Settings.RequiredValue})
	return prov, err
}

// unavailableIfUnreachable answers errProviderUnavailable for a build that
// failed with companylogin.ErrUnreachable, and err otherwise.
func unavailableIfUnreachable(err error) error {
	if errors.Is(err, companylogin.ErrUnreachable) {
		return errProviderUnavailable
	}
	return err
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
