package native

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"hyperdrop/core/apibase"
	"hyperdrop/core/dnssetup"
	"hyperdrop/core/provision"
	"hyperdrop/core/randpass"
	"hyperdrop/core/serverbin"
	"hyperdrop/core/serversig"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/serverdl"
	"hyperdrop/servermanagement/servers"
)

// scriptSteps is how many HYPERDROP-STEP lines the provisioning script
// prints: preflight, install, schema, service, health.
const scriptSteps = 5

// Provision installs the newest released server on the box the form names,
// then signs in as its admin with the password it seeded. The order is the
// one that touches nothing on a refusal: the domain, the download's
// eligibility and the downgrade guard are all settled before the first dial.
//
// An install that succeeded but could not be signed in to answers the
// Installed it has (address, login and password, no token) together with a
// signin-failed error, so the password is never lost.
func (a *Actions) Provision(ctx context.Context, f flow.InstallForm, onEvent func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error) {
	verdict := provision.ClassifyAddress(f.Host, "", f.Domain, false)
	if !verdict.OK {
		return flow.Installed{}, addressError(verdict, f.Host)
	}
	// The SSH host doubles as the public address the A records point at and
	// the server's certificate covers, so it must be an IPv4 literal: a name
	// would become a record value and a certificate nobody can issue.
	if ip, err := netip.ParseAddr(verdict.PublicAddress); err != nil || !ip.Is4() {
		return flow.Installed{}, &flow.CodedError{Code: "no-public-address",
			Message: fmt.Sprintf("%s is not an IPv4 address, and HyperDrop needs this server's public IPv4 for the domain's records and its certificate: connect to the box by its public IPv4 address, not a name", f.Host)}
	}
	rel, err := a.Downloads.Latest(ctx)
	if err != nil {
		var out *serverdl.OutdatedError
		if errors.As(err, &out) {
			return flow.Installed{}, &flow.CodedError{Code: "server-management-outdated", Message: out.Error()}
		}
		return flow.Installed{}, err
	}
	// The box itself is probed, on its address, whose IP certificate it
	// serves: the domain typed may not point at it yet, or at all. This is
	// an early answer only: a box whose HTTPS does not answer is still
	// guarded, by the version its installed binary reports over SSH
	// (replaceGuard).
	if h, ok := a.probe(ctx, "https://"+verdict.PublicAddress); ok && versionNewer(h.Version, rel.Version) {
		return flow.Installed{}, &flow.CodedError{Code: "server-newer",
			Message: fmt.Sprintf("this server already runs HyperDrop Server %s, newer than the %s released now; nothing was changed", h.Version, rel.Version)}
	}
	auth, err := a.auth(f.ConnectForm)
	if err != nil {
		return flow.Installed{}, err
	}
	records, err := dnssetup.Records(verdict.Domain, verdict.PublicAddress, 300)
	if err != nil {
		return flow.Installed{}, err
	}
	onEvent(flow.Event{Kind: "phase", Label: "dns-record"})
	for _, r := range records {
		onEvent(flow.Event{Kind: "record", Record: &flow.Record{Type: r.Type, Host: r.Host, Value: r.Value, TTL: r.TTL}})
	}
	target := targetKey(f.Host, f.Port)
	password, err := a.seedPassword(target)
	if err != nil {
		return flow.Installed{}, err
	}
	// The password is noted before the box sees it, so a job hides it from
	// whatever the box prints back.
	flow.NoteSecret(ctx, password)
	// The row is recorded before the box is touched, so a run that fails on
	// the box still leaves a trace of the attempt rather than nothing at all;
	// on a listed box it keeps the identity the row already records.
	a.recordAttempt(onEvent, servers.Row{
		Host: f.Host, Port: f.Port, User: f.User, Auth: f.Auth, KeyPath: f.KeyPath,
		Domain: verdict.Domain, AdminUser: f.AdminUser, State: "unknown", Since: time.Now(),
	})
	var existing provision.ExistingInstall
	keepDomain := false
	var learnedHostKey string
	plan, err := a.plan(f.ConnectForm, func(fp string) {
		learnedHostKey = fp
		onEvent(flow.Event{Kind: "hostkey", Line: fp})
	}, false)
	if err != nil {
		return flow.Installed{}, err
	}
	// payloadVersion is the signed version of the build loaded for the box,
	// which the downgrade guard compares with the installed server's.
	var payloadVersion string
	p := &provision.Provisioner{
		Ctx:    ctx,
		Dialer: a.dialer(plan),
		ServerBinary: func(arch string) ([]byte, error) {
			gz, v, err := a.serverBinary(ctx, rel, arch, onEvent)
			payloadVersion = v
			return gz, err
		},
	}
	auditLog := f.AuditLog
	req := provision.Request{Host: f.Host, Port: f.Port, User: f.User, Auth: auth,
		AdminPassword: password, AdminUser: f.AdminUser, ResetAdmin: f.ResetAdmin, AutoUpdate: f.AutoUpdate, AuditLog: &auditLog,
		OnExisting: func(e provision.ExistingInstall) error {
			existing = e
			return replaceGuard(e, payloadVersion)
		},
		OnExistingAdmin: func(cur provision.ExistingInstall) (provision.ExistingAdminAnswer, error) {
			changing := cur.Domain != "" && !strings.EqualFold(cur.Domain, verdict.Domain)
			switch ask(flow.Question{Kind: "admin-exists", Admins: cur.Admins, CurrentDomain: cur.Domain, DomainChanging: changing}) {
			case "reset":
				return provision.ExistingAdminAnswer{Reset: true}, nil
			case "reset-keep-domain":
				keepDomain = true
				return provision.ExistingAdminAnswer{Reset: true, KeepDomain: true}, nil
			}
			return provision.ExistingAdminAnswer{}, nil
		},
		PublicAddress: verdict.PublicAddress, Domain: verdict.Domain,
		AcmeCA: a.Getenv("HYPERDROP_ACME_CA")}
	if err := p.Provision(req, func(e provision.Event) {
		onEvent(flow.Event{Kind: e.Kind, N: e.N, Of: scriptSteps, Label: e.Label, Line: e.Line, Done: e.Done, Total: e.Total})
	}); err != nil {
		return flow.Installed{}, provisionError(err, plan)
	}
	// The domain the server serves: the one it already had when the owner
	// chose to keep it, else the one typed.
	domain := verdict.Domain
	if keepDomain && existing.Domain != "" {
		domain = existing.Domain
	}
	user := loginUser(f.AdminUser, existing.Admins)
	// The host key recorded is whichever this run actually has: one it just
	// learned on first contact, else the one the form pinned.
	hostKey := learnedHostKey
	if hostKey == "" {
		hostKey = f.HostKey
	}
	// The records were just announced, so the domain cannot be trusted to
	// resolve yet; the server's IP certificate answers now.
	signedInAt := "https://" + verdict.PublicAddress
	base := "https://" + domain
	if f.FreeName && !keepDomain {
		// A free name serves once it is claimed; until then the server is
		// reached on its address, which its certificate covers.
		base = signedInAt
	}
	// The post-install sign-in skips the compatibility check SignIn makes:
	// it talks to the box just installed over SSH from a verified release,
	// which may be newer than the contract this Server Management was built for.
	token, me, err := a.login(ctx, signedInAt, user, password, ask)
	if err != nil {
		var ce *flow.CodedError
		if errors.As(err, &ce) && ce.Code == "admin-password-mismatch" {
			return flow.Installed{}, err
		}
		message := "the server is installed, but Server Management could not sign in to it (" + err.Error() +
			"). Save the admin password shown here, then sign in from HyperDrop Desktop as " + user + " with it once the server answers."
		if f.FreeName && !keepDomain {
			// The claim needs the sign-in that just failed, so the free
			// name typed on the domain screen was never installed.
			message += " The free name " + domain + " is not claimed yet: choose it again in HyperDrop Desktop under Settings, Servers, Domain."
		}
		// The server is installed; only its identity is unknown, so the row
		// keeps the one it records.
		a.recordAttempt(onEvent, servers.Row{
			Host: f.Host, Port: f.Port, User: f.User, Auth: f.Auth, KeyPath: f.KeyPath, HostKey: hostKey,
			Domain: domain, AdminUser: user, State: "installed", Since: time.Now(),
		})
		return flow.Installed{BaseURL: base, APIBase: signedInAt, Username: user, Password: password},
			&flow.CodedError{Code: "signin-failed", Message: message}
	}
	flow.NoteSecret(ctx, token)
	a.forgetPassword(target)
	// The identity is read at the address just signed in to: the domain may
	// still not resolve, and this box already answered.
	identity, _ := a.probe(ctx, signedInAt)
	auditSwitch := a.auditLogSwitch(ctx, signedInAt, token)
	pending := a.awaitLive(ctx, f.FreeName && !keepDomain, domain, verdict.PublicAddress, onEvent)
	// A reinstall that learned no host key, or whose identity probe did not
	// answer, keeps what the listed row already records.
	a.recordAttempt(onEvent, servers.Row{
		Host: f.Host, Port: f.Port, User: f.User, Auth: f.Auth, KeyPath: f.KeyPath, HostKey: hostKey,
		Domain: domain, AdminUser: user, ServerID: identity.ServerID, Version: identity.Version,
		State: "installed", Since: time.Now(),
	})
	return flow.Installed{BaseURL: base, APIBase: signedInAt, Username: me.Username, Password: password, Token: token,
		DNSPending: pending, KeptDomain: keepDomain && existing.Domain != "",
		ServerID: identity.ServerID, Version: identity.Version, AuditLog: auditSwitch}, nil
}

// auditLogSwitch reads the audit log's switch from the server at baseURL
// with the run's sign-in, within ProbeWait; nil when it does not answer.
func (a *Actions) auditLogSwitch(ctx context.Context, baseURL, token string) *bool {
	c, err := a.client(baseURL, token)
	if err != nil {
		return nil
	}
	sctx, cancel := context.WithTimeout(ctx, a.ProbeWait)
	defer cancel()
	s, err := c.ServerSettings(sctx)
	if err != nil {
		return nil
	}
	on := s.AuditLog
	return &on
}

// addressError is ClassifyAddress's refusal in the wizard's words: the
// wizard connects to the box over SSH on the address its records name, and
// has no separate public-address setting.
func addressError(v provision.AddressVerdict, host string) error {
	switch v.Code {
	case "no-public-address", "public-address-private":
		return &flow.CodedError{Code: v.Code, Message: fmt.Sprintf("%s is a private address, so the domain cannot point at it for anyone outside your network: connect to the box by its public IPv4 address", host)}
	}
	return &flow.CodedError{Code: v.Code, Message: v.Message}
}

// probe reads the /api/health of baseURL within ProbeWait; ok is false when
// it did not answer in time or is not a HyperDrop server. A probe that
// ignores its context is abandoned rather than waited for.
func (a *Actions) probe(ctx context.Context, baseURL string) (apibase.HealthInfo, bool) {
	pctx, cancel := context.WithTimeout(ctx, a.ProbeWait)
	defer cancel()
	type result struct {
		h   apibase.HealthInfo
		err error
	}
	ch := make(chan result, 1)
	go func() {
		h, err := a.Health(pctx, baseURL)
		ch <- result{h, err}
	}()
	select {
	case r := <-ch:
		return r.h, r.err == nil
	case <-pctx.Done():
		return apibase.HealthInfo{}, false
	}
}

// targetKey names a box by its SSH address.
func targetKey(host string, port int) string {
	if port == 0 {
		port = 22
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// seedPassword is the admin password an install on target seeds: the one
// an earlier run in this process seeded there and never signed in with,
// since that run may still be going on the box and will create the admin
// with it, else a new one. It lives in memory only.
func (a *Actions) seedPassword(target string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if pw, ok := a.pending[target]; ok {
		return pw, nil
	}
	pw, err := randpass.Admin()
	if err != nil {
		return "", err
	}
	if a.pending == nil {
		a.pending = map[string]string{}
	}
	a.pending[target] = pw
	return pw, nil
}

// forgetPassword drops target's seeded password once an install there has
// signed in with it.
func (a *Actions) forgetPassword(target string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.pending, target)
}

// serverBinary is the release's verified download for arch, or the file
// HYPERDROP_SERVER_BIN_<ARCH> names on a development machine, which must
// carry a release signature beside it that this Server Management's keys accept,
// signed as the release's own version: the release already passed the
// download floor, so the override passes it too, and what the downgrade
// guard compares is what is uploaded. It answers the build with its signed
// version. The install names the local file it uploads.
func (a *Actions) serverBinary(ctx context.Context, rel serverdl.Release, arch string, onEvent func(flow.Event)) ([]byte, string, error) {
	env := "HYPERDROP_SERVER_BIN_" + strings.ToUpper(arch)
	path := a.Getenv(env)
	if path == "" {
		// Binary refuses a download not signed as rel.Version.
		gz, err := a.Downloads.Binary(ctx, rel, arch)
		return gz, rel.Version, err
	}
	gz, err := serverbin.LocateServerBinary(a.Getenv, arch)
	if err != nil {
		return nil, "", err
	}
	sig, err := serverbin.LocateServerSignature(a.Getenv, arch, gz)
	if err != nil {
		return nil, "", fmt.Errorf("%s names %s, which has no release signature beside it: %w", env, path, err)
	}
	raw, err := serversig.Raw(gz)
	if err != nil {
		return nil, "", fmt.Errorf("%s names %s, which cannot be read: %w", env, path, err)
	}
	v, err := serversig.Verify(a.Downloads.Keys, sig, raw, arch)
	if err != nil {
		return nil, "", fmt.Errorf("%s names %s, which is refused: %w", env, path, err)
	}
	if v.Version != rel.Version {
		return nil, "", fmt.Errorf("%s names %s, which is signed as HyperDrop Server %s, not %s, the release this Server Management installs; refusing it", env, path, v.Version, rel.Version)
	}
	onEvent(flow.Event{Kind: "output", Line: fmt.Sprintf("Installing HyperDrop Server %s from %s (%s)", v.Version, path, env)})
	return gz, v.Version, nil
}

// replaceGuard decides whether the server the SSH probe found on the box may
// be replaced by the build of version installing. A fresh box (no server
// binary) may; an installed server newer than installing is refused
// server-newer; one whose version cannot be read is refused version-unknown,
// since whether the install would move it backwards cannot be known.
func replaceGuard(e provision.ExistingInstall, installing string) error {
	if !e.Installed {
		return nil
	}
	if semver(e.Version) == nil {
		return &flow.CodedError{Code: "version-unknown",
			Message: fmt.Sprintf("HyperDrop Server is already installed on this box, but its version could not be read, so Server Management cannot tell whether installing %s would move it backwards; nothing was changed. To install anyway, remove HyperDrop from this server in Server Management first, leaving \"Delete every share and the service user\" off to keep the shares, then install again and choose to set a new admin password when asked (the kept shares' admin account keeps its old password otherwise)", installing)}
	}
	if versionNewer(e.Version, installing) {
		return &flow.CodedError{Code: "server-newer",
			Message: fmt.Sprintf("this server already has HyperDrop Server %s installed, newer than the %s released now; nothing was changed", e.Version, installing)}
	}
	return nil
}

// awaitLive waits for domain's records to resolve to publicAddress and its
// certificate to answer, reporting dns-pending when either outlasts its
// budget. A free name's records are the names service's, created at the
// claim, so its install waits only briefly.
func (a *Actions) awaitLive(ctx context.Context, free bool, domain, publicAddress string, onEvent func(flow.Event)) bool {
	budget := a.DNSWait
	if free {
		budget = 5 * time.Second
	}
	ip, err := netip.ParseAddr(publicAddress)
	if err != nil {
		return true
	}
	records, err := dnssetup.Records(domain, publicAddress, 300)
	if err != nil {
		return true
	}
	onEvent(flow.Event{Kind: "phase", Label: "dns-wait"})
	wctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	if err := dnssetup.Wait(wctx, a.Waiter, []string{records[0].FQDN, records[1].FQDN}, ip, nil); err == nil {
		onEvent(flow.Event{Kind: "phase", Label: "cert"})
		cctx, cancelCert := context.WithTimeout(ctx, a.CertWait)
		defer cancelCert()
		for {
			if _, err := a.Health(cctx, "https://"+domain); err == nil {
				return false
			}
			select {
			case <-cctx.Done():
				onEvent(flow.Event{Kind: "dns-pending"})
				return true
			case <-time.After(a.LoginPause):
			}
		}
	}
	onEvent(flow.Event{Kind: "dns-pending"})
	return true
}

// loginUser is the account the seeded password belongs to: the name the
// form chose, else the one admin a reinstall reset, else the server's
// default first-administrator name (provision.DefaultAdminUser, the
// HYPERDROP_ADMIN_USER default), the account an install that names none
// creates, and the one a reset on kept data whose admins nobody could list
// targets; it is used only when neither the form nor the box names one.
func loginUser(chosen string, existing []string) string {
	if chosen != "" {
		return chosen
	}
	if len(existing) == 1 {
		return existing[0]
	}
	return provision.DefaultAdminUser
}

// provisionError is a provisioning failure as the flow shows it: the SSH
// refusal on the credential, and each preflight refusal with its sentence.
func provisionError(err error, p dialPlan) error {
	var se *provision.ScriptError
	if errors.As(err, &se) {
		switch se.Label {
		case "admin-exists":
			return &flow.CodedError{Code: "admin-exists", Message: "this server already holds HyperDrop data with an admin account whose password a reinstall cannot change; run the install again and choose to set a new admin password. Your shares are kept either way."}
		case "admin-reset":
			return &flow.CodedError{Code: "admin-reset", Message: "the admin password could not be reset on the existing data; the server was left as it was"}
		case "app-outdated":
			return &flow.CodedError{Code: "app-outdated", Message: "this box holds data newer than the server being installed; update Server Management and try again"}
		}
	}
	return p.sshError(err)
}

// versionNewer reports whether running is a newer X.Y.Z than installing;
// anything unparseable orders nothing.
func versionNewer(running, installing string) bool {
	a, b := semver(running), semver(installing)
	if a == nil || b == nil {
		return false
	}
	for i := range 3 {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

func semver(v string) []int {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return nil
	}
	out := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil
		}
		out[i] = n
	}
	return out
}

var _ flow.Actions = (*Actions)(nil)
