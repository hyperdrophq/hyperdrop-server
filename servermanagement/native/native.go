// Package native is the flow's Actions over the core packages, run in this
// process: SSH through core/provision, the server's API through core/apibase,
// DNS through core/dnssetup and the server download through serverdl. A
// sign-in lives in memory for one run and nothing secret reaches a file.
package native

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"hyperdrop/core/apibase"
	"hyperdrop/core/compatwindow"
	"hyperdrop/core/dnssetup"
	"hyperdrop/core/joincode"
	"hyperdrop/core/provision"
	"hyperdrop/core/serversig"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/serverdl"
	"hyperdrop/servermanagement/servers"
)

// Actions carries everything the jobs depend on; tests replace the seams.
type Actions struct {
	ConfigDir string // known_hosts lives here
	Home      string // ~ in a key path, and ~/.ssh for SSHKeys
	Getenv    func(string) string
	// Dial is the SSH transport for one run, verifying host keys with hk.
	Dial      func(hk *provision.HostKeys) provision.Dialer
	Downloads serverdl.Source
	NamesBase string
	Waiter    *dnssetup.Waiter
	// Servers is the file-locked list of servers this Server Management installed
	// or added, at <ConfigDir>/servers.json.
	Servers servers.Store
	// LoginPause separates the sign-in attempts after an install. CertWait
	// bounds the wait for a certificate: the sign-in after an install
	// retries for up to it (the IP certificate may still be issuing), and
	// so does the wait for the domain's. DNSWait bounds the wait for DNS.
	LoginPause, CertWait, DNSWait time.Duration
	// Health reads a server's /api/health.
	Health func(ctx context.Context, baseURL string) (apibase.HealthInfo, error)
	// ProbeWait bounds the downgrade guard's probe of the box before an
	// install; a box that has not answered by then is installed onto.
	ProbeWait time.Duration

	// serverURL maps the address a run signs in at; tests point it at a
	// local server. nil signs in where the run names.
	serverURL func(string) string
	// httpClient is the client API calls use; nil is api's default.
	httpClient *http.Client

	// pending holds, per SSH target, the admin password an install seeded
	// and has not signed in with yet, in memory only (seedPassword).
	mu      sync.Mutex
	pending map[string]string
}

// New is Actions for a Server Management of build keeping its host keys in
// configDir. The download floor is the contract this Server Management was built
// for: a newest release older than that is refused rather than installed.
func New(configDir, home string, build int) *Actions {
	a := &Actions{
		ConfigDir: configDir, Home: home, Getenv: os.Getenv,
		Dial:       func(hk *provision.HostKeys) provision.Dialer { return provision.SSHDialer{HostKeys: hk} },
		Downloads:  serverdl.Source{HTTP: &http.Client{Timeout: 5 * time.Minute}, Base: serverdl.DefaultBase, Build: build, Keys: serversig.TrustedKeys, KeysMLDSA: serversig.TrustedKeysMLDSA, Floor: compatwindow.Contract},
		NamesBase:  apibase.NamesBaseURL,
		Waiter:     &dnssetup.Waiter{},
		Servers:    servers.Store{Path: filepath.Join(configDir, "servers.json")},
		LoginPause: 5 * time.Second, CertWait: 5 * time.Minute, DNSWait: 15 * time.Minute, ProbeWait: 10 * time.Second,
		Health: func(ctx context.Context, baseURL string) (apibase.HealthInfo, error) {
			c, err := apibase.New(baseURL, "")
			if err != nil {
				return apibase.HealthInfo{}, err
			}
			return c.Health(ctx)
		},
	}
	if v := os.Getenv("HYPERDROP_SERVER_DOWNLOADS"); v != "" {
		a.Downloads.Base = v
	}
	if v := os.Getenv("HYPERDROP_NAMES_URL"); v != "" {
		a.NamesBase = v
	}
	return a
}

// recordAttempt merges row into the server list (servers.Merge): a run that
// learns less than a listed row already records keeps that row's identity. A
// failure to read or write the list never fails the caller's job: it is
// reported as an output event line instead, so an SSH job never fails on a
// local file it does not need.
func (a *Actions) recordAttempt(onEvent func(flow.Event), row servers.Row) {
	if err := a.Servers.Update(func(rows []servers.Row) ([]servers.Row, error) {
		return servers.Merge(rows, row), nil
	}); err != nil {
		onEvent(flow.Event{Kind: "output", Line: "could not update the server list: " + err.Error()})
	}
}

// forgetRow removes the row for host and port from the server list, on the
// same never-fails terms as recordAttempt.
func (a *Actions) forgetRow(onEvent func(flow.Event), host string, port int) {
	if err := a.Servers.Update(func(rows []servers.Row) ([]servers.Row, error) {
		return servers.Remove(rows, host, port), nil
	}); err != nil {
		onEvent(flow.Event{Kind: "output", Line: "could not update the server list: " + err.Error()})
	}
}

func (a *Actions) PublicIP(ctx context.Context) (string, error) {
	got, err := apibase.DetectPublicIP(ctx, a.NamesBase)
	return got.IP, err
}

func (a *Actions) JoinCode(_ context.Context, server, user, password string) (string, string, error) {
	code, err := joincode.Encode(joincode.Credentials{Server: server, User: user, Password: password})
	if err != nil {
		return "", "", err
	}
	return code, joincode.Link(code), nil
}
