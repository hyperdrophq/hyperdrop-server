package api

import (
	"context"
	"errors"
	"fmt"
	"hyperdrop/server/internal/login/outbound"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/webapp"
)

// loginRegistry builds each company login's provider from its stored
// secrets through its kind (loginKinds) and keeps a login that is on while
// what it was built from stays the same (builtKey).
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

	// now is the time a failed build is remembered by; nil is the real
	// time.
	now func() time.Time
	// scimRead, when set, is called before each read of a login's pushed
	// rows through a roster the registry built (scimRoster).
	scimRead func()

	mu    sync.Mutex
	built map[string]builtLogin
	// building holds, per login, the build of it running now, which every
	// caller arriving meanwhile waits for.
	building map[string]*loginBuild
	// failed holds, per login, the build that last failed, which answers in
	// its place until loginBuildRetry after it.
	failed map[string]failedBuild
	// proved holds, per login, the redirect address an administrator's own
	// connect last came back through while the login owed its provider that
	// address (proveRedirect), in memory only.
	proved map[string]string
}

// loginBuildRetry is how long a failed build of a login answers in place
// of a new one.
const loginBuildRetry = 10 * time.Second

// loginBuildTimeout bounds a build of a login that is on: its discovery
// fetch, which the outbound client bounds too.
const loginBuildTimeout = 2 * outbound.Timeout

// builtKey is what a kept or failed build of a login was built from: its
// client id, when its credentials were verified, its directory's state and
// when its SCIM token was set (zero for none), so a new token, an
// activation or a deactivation builds it anew.
type builtKey struct {
	clientID       string
	verifiedAt     time.Time
	directoryState string
	scimTokenAt    time.Time
}

func keyOf(p metadb.LoginProvider) builtKey {
	k := builtKey{clientID: p.ClientID, verifiedAt: *p.VerifiedAt, directoryState: p.DirectoryState}
	if p.SCIMTokenAt != nil {
		k.scimTokenAt = *p.SCIMTokenAt
	}
	return k
}

// same reports whether k and o name one build: the same values, the times
// compared as instants.
func (k builtKey) same(o builtKey) bool {
	return k.clientID == o.clientID && k.verifiedAt.Equal(o.verifiedAt) && k.directoryState == o.directoryState &&
		k.scimTokenAt.Equal(o.scimTokenAt)
}

// loginBuild is a build of a login running now: done closes once provider,
// roster and err hold its outcome.
type loginBuild struct {
	key      builtKey
	done     chan struct{}
	provider companylogin.Provider
	roster   companylogin.Roster
	err      error
}

// failedBuild is a build that failed with err, answered in place of
// another until until.
type failedBuild struct {
	key   builtKey
	until time.Time
	err   error
}

type builtLogin struct {
	key      builtKey
	provider companylogin.Provider
	roster   companylogin.Roster
}

// newLoginRegistry answers a registry over db reaching Slack at e, or at
// Slack's own addresses when e is the zero value.
func newLoginRegistry(db *metadb.DB, e slackEndpoints) *loginRegistry {
	return &loginRegistry{db: db, endpoints: slackEndpointsOr(e), oidcBases: oidcBasesOr(OIDCBases{}),
		built: map[string]builtLogin{}, building: map[string]*loginBuild{}, failed: map[string]failedBuild{},
		proved: map[string]string{}, outbound: outbound.New(outbound.PolicyFromEnv(os.Getenv))}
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
// build is shared (shared): the provider is kept and answered again while
// what it was built from stays the same (builtKey), at most one build of
// a login runs at a time, and a build that fails is logged once and is
// companylogin.ErrUnreachable, answered in place of another for
// loginBuildRetry (run). A build for
// any other need is the caller's alone and never kept.
func (r *loginRegistry) assemble(ctx context.Context, p metadb.LoginProvider, need readiness) (companylogin.Provider, companylogin.Roster, error) {
	k, ok := kindOf(p.Kind)
	if !ok || !need.ready(p) {
		if need == needOn {
			return nil, nil, metadb.ErrProviderNotReady
		}
		return nil, nil, providerNotReady(p.Label)
	}
	if need == needOn {
		return r.shared(ctx, k, p)
	}
	return r.build(ctx, k, p)
}

// build builds the login p of kind k from its stored credentials.
func (r *loginRegistry) build(ctx context.Context, k loginKind, p metadb.LoginProvider) (companylogin.Provider, companylogin.Roster, error) {
	secrets, err := r.db.ProviderSecrets(p.ID)
	if err != nil {
		return nil, nil, err
	}
	return k.build(r, ctx, kindConfig{ClientID: p.ClientID, ClientSecret: secrets.ClientSecret,
		RosterToken: secrets.RosterToken, Issuer: p.Issuer, EnterpriseID: p.EnterpriseID, Tenants: tenantIDs(p),
		RequiredClaim: p.Settings.RequiredClaim, RequiredValue: p.Settings.RequiredValue, ProviderID: p.ID,
		PushDirectory: pushesDirectory(k, p), Settings: p.Settings})
}

// pushesDirectory reports whether the rows the company's directory pushed
// are the login p's roster: its kind takes SCIM, it holds a SCIM token and
// its directory is active.
func pushesDirectory(k loginKind, p metadb.LoginProvider) bool {
	return k.scim && p.SCIMTokenAt != nil && p.DirectoryState == metadb.DirectoryActive
}

// directoryReader answers the roster an administrator's match step reads
// the login p's people from, once p is set up as far as need asks (the
// provider-not-ready refusal naming its label otherwise): for a kind whose
// credentials read a directory, the roster its build answers (assemble);
// for a kind taking SCIM that holds a SCIM token, the rows the company's
// directory pushed (scimRoster), which is what its build answers once
// that directory is active and what the match step reads while it fills;
// nil when there is none to read.
func (r *loginRegistry) directoryReader(ctx context.Context, p metadb.LoginProvider, need readiness) (companylogin.Roster, error) {
	k, ok := kindOf(p.Kind)
	if !ok || !need.ready(p) {
		return nil, providerNotReady(p.Label)
	}
	if k.rosterWithCredentials {
		_, roster, err := r.assemble(ctx, p, need)
		return roster, err
	}
	if k.scim && p.SCIMTokenAt != nil {
		return r.scimRoster(p.ID, firstTenantOf(tenantIDs(p))), nil
	}
	return nil, nil
}

// firstTenantOf is the first of tenants, "" for none.
func firstTenantOf(tenants []string) string {
	if len(tenants) == 0 {
		return ""
	}
	return tenants[0]
}

// shared answers the login p of kind k, a login that is on, as assemble
// describes for needOn. A caller waits for the build running now at most as
// long as ctx lets it, and is then answered as by a provider that cannot be
// reached; the build itself runs on, bounded by loginBuildTimeout, whoever
// is still waiting.
func (r *loginRegistry) shared(ctx context.Context, k loginKind, p metadb.LoginProvider) (companylogin.Provider, companylogin.Roster, error) {
	key := keyOf(p)
	r.mu.Lock()
	if b, ok := r.built[p.ID]; ok && b.key.same(key) {
		r.mu.Unlock()
		return b.provider, b.roster, nil
	}
	if f, ok := r.failed[p.ID]; ok && f.key.same(key) && r.timeNow().Before(f.until) {
		r.mu.Unlock()
		return nil, nil, f.err
	}
	b, ok := r.building[p.ID]
	if !ok || !b.key.same(key) {
		b = &loginBuild{key: key, done: make(chan struct{})}
		r.building[p.ID] = b
		go r.run(context.WithoutCancel(ctx), k, p, b)
	}
	r.mu.Unlock()
	select {
	case <-b.done:
		return b.provider, b.roster, b.err
	case <-ctx.Done():
		return nil, nil, fmt.Errorf("%w: %w", companylogin.ErrUnreachable, ctx.Err())
	}
}

// run builds the login p of kind k for b, keeps its provider or remembers
// its failure unless the login was forgotten meanwhile, and closes b.done.
// A failure of any cause (an issuer that cannot be reached, a discovery
// document that reports another issuer or is incomplete or malformed, a
// panic) is logged here, once per build, and answered as
// companylogin.ErrUnreachable wrapping it, so every caller reading it, now
// or from the memory, reads a provider that is unavailable and logs nothing.
func (r *loginRegistry) run(ctx context.Context, k loginKind, p metadb.LoginProvider, b *loginBuild) {
	ctx, cancel := context.WithTimeout(ctx, loginBuildTimeout)
	defer cancel()
	b.provider, b.roster, b.err = r.buildRecovering(ctx, k, p)
	if b.err != nil {
		log.Printf("login %s: building its provider failed: %s", p.ID, logCause(b.err))
		if !errors.Is(b.err, companylogin.ErrUnreachable) {
			b.err = fmt.Errorf("%w: %w", companylogin.ErrUnreachable, b.err)
		}
	}
	r.mu.Lock()
	if r.building[p.ID] == b {
		delete(r.building, p.ID)
		if b.err != nil {
			r.failed[p.ID] = failedBuild{key: b.key, until: r.timeNow().Add(loginBuildRetry), err: b.err}
		} else {
			delete(r.failed, p.ID)
			r.built[p.ID] = builtLogin{key: b.key, provider: b.provider, roster: b.roster}
		}
	}
	r.mu.Unlock()
	close(b.done)
}

// buildRecovering is build with a panic in the kind's code answered as a
// build that failed with companylogin.ErrUnreachable, naming the panic's
// value, which run logs: a shared build runs on a goroutine of its own,
// where a panic would end the process.
func (r *loginRegistry) buildRecovering(ctx context.Context, k loginKind, p metadb.LoginProvider) (prov companylogin.Provider, roster companylogin.Roster, err error) {
	defer func() {
		if v := recover(); v != nil {
			prov, roster, err = nil, nil, fmt.Errorf("%w: building its provider panicked: %v", companylogin.ErrUnreachable, v)
		}
	}()
	return r.build(ctx, k, p)
}

// timeNow is the registry's time now.
func (r *loginRegistry) timeNow() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// errNothingPending is a login whose pending slot holds nothing.
var errNothingPending = refuse(http.StatusNotFound, "not-found", "No details are waiting for their test.")

// pendingSlot reads the pending slot of the login p, whose record its
// caller has just read, once: the credentials and the digest of the save
// that stored them (metadb.DB.PendingSlot). A login with nothing pending,
// or whose slot holds neither a client id nor an issuer, is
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
	if pc.ClientID == "" && pc.Issuer == "" {
		return metadb.PendingCredentials{}, "", errNothingPending
	}
	return pc, digest, nil
}

// buildPending builds the login p through its kind from pc, credentials its
// pending slot held; a build that fails is its error,
// companylogin.ErrUnreachable among them. Nothing it builds is kept, and it
// never reads the pushed rows: a test sign-in asks the provider alone.
func (r *loginRegistry) buildPending(ctx context.Context, p metadb.LoginProvider, pc metadb.PendingCredentials) (companylogin.Provider, error) {
	k, ok := kindOf(p.Kind)
	if !ok {
		return nil, providerNotReady(p.Label)
	}
	prov, _, err := k.build(r, ctx, kindConfig{ClientID: pc.ClientID, ClientSecret: pc.ClientSecret,
		RosterToken: pc.RosterToken, Issuer: pc.Issuer, EnterpriseID: pc.Workspace.EnterpriseID, Tenants: pendingTenantIDs(pc),
		RequiredClaim: pc.Settings.RequiredClaim, RequiredValue: pc.Settings.RequiredValue, ProviderID: p.ID,
		Settings: pc.Settings})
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

// forget drops the provider built for id and a failed build of it, and
// detaches a build of it running now, so the next sign-in builds it from
// what is stored, for a write to the provider to call.
func (r *loginRegistry) forget(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.built, id)
	delete(r.failed, id)
	delete(r.building, id)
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

// logCauseMax is the most bytes of an error's text logCause keeps.
const logCauseMax = 512

// logCause renders err for a log line when its text may have been chosen by
// a company's identity provider: at most logCauseMax bytes of it (cut on a
// rune boundary, the cut marked with "(cut)"), quoted so that newlines and
// control characters cannot start another line.
func logCause(err error) string {
	if err == nil {
		return "<nil>"
	}
	s, cut := err.Error(), false
	if len(s) > logCauseMax {
		n := logCauseMax
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s, cut = s[:n], true
	}
	q := strconv.Quote(s)
	if cut {
		q += " (cut)"
	}
	return q
}
