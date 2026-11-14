package main

import (
	"context"
	"errors"
	"log"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/caddyserver/certmagic"

	"hyperdrop/core/domainconn"
	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/housekeep"
	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/sharefs"
	"hyperdrop/server/internal/webapp"
)

// The serving process's phases, which main runs in this file's order. Each
// takes what it needs and answers what a later phase uses; a fatal inside one
// stops the boot at that point, as main's own would.

// openServingVolume opens the database and the share store under bc.DataDir,
// builds the linked roots, seeds the first administrator and runs the boot
// pass, so the volume is settled before anything else reads it. main closes
// the answer's database when it returns.
func openServingVolume(bc bootConfig) api.Backend {
	dataDir := bc.DataDir
	db, err := metadb.Open(dataDir)
	if err != nil {
		log.Fatalf("opening the database at %s: %v", dataDir, err)
	}
	store, err := sharefs.Open(dataDir)
	if err != nil {
		log.Fatalf("opening the data directory at %s: %v", dataDir, err)
	}
	store.AbandonedWindow = bc.AbandonedWindow
	roots, err := linked.NewRoots(bc.LinkedRoots, bc.LinkedScan, []string{dataDir})
	if err != nil {
		log.Fatalf("linked roots: %v", err)
	}
	if roots.Enabled() {
		names := []string{}
		for _, r := range roots.List() {
			names = append(names, r.Name)
		}
		log.Printf("linked roots: %s", strings.Join(names, ", "))
	}
	// Accounts live on the data volume beside the shares they own. The first
	// administrator is bootstrapped from HYPERDROP_ADMIN_USER (empty: "admin")
	// and HYPERDROP_ADMIN_PASSWORD on first boot; once any admin exists both
	// env values are ignored (renames and password changes win), and so is
	// HYPERDROP_AUTO_UPDATE, the new volume's automatic-update choice.
	if bc.AutoUpdateErr != nil {
		log.Fatalf("HYPERDROP_AUTO_UPDATE: %v", bc.AutoUpdateErr)
	}
	if err := seedAdmin(db, bc.AutoUpdate); err != nil {
		log.Fatalf("admin bootstrap: %v", err)
	}
	if bc.DiskReserveErr != nil {
		log.Fatalf("HYPERDROP_DISK_RESERVE: %v", bc.DiskReserveErr)
	}
	store.ReservePercent = bc.DiskReserve
	bootPass(db, store)
	return api.Backend{DB: db, FS: store, Roots: roots}
}

// bootPass lists shares/ once and removes what no row names, then reclaims
// stale staging and settles the publishes a crash or a failed rename stopped.
// Rows are the truth; a directory without one is a delete that crashed
// between its two halves.
func bootPass(db *metadb.DB, store *sharefs.FS) {
	ids, err := db.ShareIDs()
	if err != nil {
		log.Fatalf("listing shares: %v", err)
	}
	known := make(map[string]bool, len(ids))
	for _, id := range ids {
		known[id] = true
	}
	if removed, err := store.Orphans(func(id string) bool { return known[id] }); err != nil {
		log.Printf("boot pass: %v", err)
	} else if removed > 0 {
		log.Printf("boot pass: orphan share directories removed: %d", removed)
	}
	// A publish whose commit journal remains is a commit a crash or a failed
	// rename stopped: settled here, before the listener starts, so no
	// visitor reads rows naming bytes still in stage/.
	finished, reopened, err := bootPublishes(db, store)
	if err != nil {
		log.Printf("boot pass: publishes left for the next boot: %v", err)
	}
	if finished > 0 {
		log.Printf("boot pass: interrupted publish commits finished: %d", finished)
	}
	if reopened > 0 {
		log.Printf("boot pass: publishes reopened, their commits never written: %d", reopened)
	}
}

// upkeep is the status writer, the HTTPS listener's PROXY header record and
// the housekeeping pass, which startUpkeep builds and the API phase starts
// (startHousekeeping).
type upkeep struct {
	status       *statusWriter
	proxyHeaders *proxyWatch
	pass         *housekeep.Pass
	missingFiles *atomic.Int64
}

// startUpkeep records this process in the status file, starts the PROXY
// header record's minute tick and builds the housekeeping pass over vol,
// which it leaves unstarted.
func startUpkeep(bc bootConfig, vol api.Backend) upkeep {
	missingFiles := new(atomic.Int64)
	status := newStatusWriter(bc.StatusFile)
	status.Set(Status{Version: version, StartedAt: time.Now().Unix()})
	// The HTTPS listener's record of connections failing on the PROXY
	// header, kept in the status file and the health verdict.
	proxyHeaders := newProxyWatch(func(private []ProxySource, public int) {
		status.Update(func(s *Status) { s.ProxySources, s.PublicProxy = private, public })
	})
	go func() {
		for range time.Tick(time.Minute) {
			proxyHeaders.Tick()
		}
	}()
	pass := &housekeep.Pass{DB: vol.DB, FS: vol.FS, DataDir: bc.DataDir, MissingFiles: missingFiles}
	return upkeep{status: status, proxyHeaders: proxyHeaders, pass: pass, missingFiles: missingFiles}
}

// startHousekeeping runs the pass in the background, every
// housekeep.Interval, rather than ahead of the listener: every step is
// advisory cleanup that takes the same locks as a scheduled pass, and
// blocking the listener on it costs a minute of downtime per restart on a big
// volume. A pass logs a line for each thing it did or failed, and its timing
// only on the process's first pass or when it took a second or longer, so an
// idle server's later passes stay silent in the journal.
func (u upkeep) startHousekeeping() {
	go func() {
		for {
			res := u.pass.Run()
			for _, line := range res.Lines() {
				log.Print(line)
			}
			if t := res.Timing(); t != "" {
				log.Print(t)
			}
			if res.MissingChecked {
				n := int(u.missingFiles.Load())
				u.status.Update(func(s *Status) { s.MissingFiles = n })
			}
			time.Sleep(housekeep.Interval)
		}
	}()
}

// addressing is how the server is reached: the domain manager, the DDNS
// state, the names-service client and the updater, DSM's address requests,
// and the domain this boot serves.
type addressing struct {
	dom      *domain.Manager
	dstore   *ddns.Store
	names    *ddns.Client
	updater  *ddns.Updater
	requests *addressRequests // nil unless HYPERDROP_ADDRESS_REQUEST is set
	// domainName is the domain this boot serves: the persisted one, else
	// bc.Domain; "" on a development server.
	domainName string
}

// openAddressing loads the domain and the DDNS state, claims a desired free
// name and adopts the boot domain, so the A pair exists by the time ACME
// goes looking for it.
func openAddressing(ctx context.Context, bc bootConfig, vol api.Backend, status *statusWriter) addressing {
	db, store := vol.DB, vol.FS
	domainName := bc.Domain
	// The domain is persisted in the data volume and can be CHANGED at
	// runtime via PUT /api/domain, but it cannot be absent: see main's
	// HYPERDROP_DOMAIN check.
	dom, err := domain.Load(filepath.Join(bc.DataDir, "domain"), bc.PublicIP)
	if err != nil {
		log.Fatalf("reading domain state: %v", err)
	}
	// The Synology package's conf names the current address, whichever path
	// changes it.
	conf := &confAddress{path: bc.ConfFile}
	dom.Changed = conf.Sync
	dom.Moved = func(from, to string) {
		now := time.Now()
		if err := db.RecordDomainChange(domainconn.Change{From: from, To: to, At: now}, now); err != nil {
			log.Printf("domain change %s → %s not recorded: %v", from, to, err)
		}
	}
	// Installation environment is a seed. Runtime domain changes must
	// survive a restart, including switching a managed name to custom DDNS.
	if persisted := dom.Current(); persisted != "" {
		domainName = persisted
	}
	// The free-name address and a DDNS recipe. Both are absent on a server
	// with a domain of its own, the ordinary case: its updater's ticks then
	// send nothing anywhere, and the address and hostnames are checked only
	// when an administrator asks (POST /api/connectivity/check).
	dstore, err := ddns.Load(filepath.Join(bc.DataDir, "ddns"))
	if err != nil {
		log.Fatalf("reading ddns state: %v", err)
	}
	namesClient := &ddns.Client{BaseURL: bc.NamesURL}
	updater := ddns.NewUpdater(dstore, namesClient, func(ctx context.Context) (string, bool) {
		ip, err := namesClient.PublicIPv4(ctx)
		return ip, err == nil
	})
	dom.BehindNAT = bc.BehindNAT
	updater.Connected = func(string) error { return errors.New("certificate management is starting") }
	updater.Domain = dom.Current
	updater.PrivateRecipes = bc.DDNSAllowPrivate
	updater.ServerID = store.ServerID
	// A desired free name is claimed before the domain is adopted, so the A
	// pair exists by the time ACME goes looking for it. A refusal is logged
	// and carried in GET /api/ddns: the server still boots and serves over
	// its IP, it simply does not hold the name it was asked to.
	if bc.DDNSName != "" && (dom.Current() == "" || domainName == ddns.FQDN(bc.DDNSName)) {
		if err := bootTake(ctx, updater, bc.DDNSName, store.ServerID(), bootTakeLimit); err != nil {
			log.Printf("ddns: taking %s: %v", ddns.FQDN(bc.DDNSName), err)
		}
	}
	// A stored domain wins over HYPERDROP_DOMAIN; the variable seeds a server
	// that has none. Adopt rather than Set: Set verifies the domain already
	// resolves HERE, which cannot be true yet on a server that has not
	// started serving.
	if domainName != "" && dom.Current() != domainName {
		if err := dom.Adopt(domainName); err != nil {
			// A free name that could not be claimed must not stop the
			// server from booting: it serves over its IP and GET
			// /api/ddns explains why. An explicitly configured
			// HYPERDROP_DOMAIN is an operator error and stays fatal.
			if bc.DDNSName != "" {
				log.Printf("ddns: configuring domain %s: %v", domainName, err)
			} else {
				log.Fatalf("configuring domain %s: %v", domainName, err)
			}
		}
	}

	// The persisted domain wins over the conf's seed, so the conf may name an
	// older address until now.
	conf.Sync(dom.Current())
	// An address change asked for on DSM; unset, as on every server but the
	// Synology package, nothing is asked.
	var addressReqs *addressRequests
	if path := bc.AddressRequest; path != "" {
		addressReqs = &addressRequests{path: path, dom: dom, up: updater, st: status}
	}
	return addressing{dom: dom, dstore: dstore, names: namesClient, updater: updater,
		requests: addressReqs, domainName: domainName}
}

// webClient is the web client's install store, why it could not be opened
// ("" when it could), and the fetch that keeps it current; store and fetcher
// are nil when the store could not be opened.
type webClient struct {
	store   *webapp.Store
	failed  string
	fetcher *webapp.Fetcher
}

// prepareServices logs the push relay and the self-updater's release
// directory when either is malformed, and opens the web client's store.
func prepareServices(bc bootConfig) webClient {
	// Unset is the HyperDrop relay; set and empty turns push off. A malformed
	// value turns push off with a log line rather than refusing to boot: a
	// typo must not take the shares offline.
	if bc.PushRelayErr != nil {
		log.Printf("push notifications are off: %v", bc.PushRelayErr)
	}
	// The website directory the self-updater reads once a day. Unset: the
	// HyperDrop site; empty: never check (the box then gets no reminders
	// and installs nothing on its own); malformed: logged, never check.
	if bc.ReleasesErr != nil {
		log.Printf("HYPERDROP_SERVER_RELEASES: %v; this server will not check for updates", bc.ReleasesErr)
	}
	// The web client's installs under the data directory, and the fetch that
	// keeps them current from the web release manifest. A store that cannot
	// be opened leaves /app saying the web version is not installed rather
	// than keeping the shares offline, and the settings say why.
	wc := bc.Web
	if wc.BaseErr != nil {
		log.Printf("%v; this server will not fetch the web version", wc.BaseErr)
	}
	web, err := webapp.Open(bc.DataDir, wc.Keys, version)
	if err != nil {
		log.Printf("the web version is unavailable: %v", err)
		return webClient{failed: err.Error()}
	}
	if wc.DevDir != "" {
		log.Printf("serving the web version unsigned from %s (HYPERDROP_WEB_DEV_DIR)", wc.DevDir)
		web.UseDevDir(wc.DevDir)
	}
	return webClient{store: web, fetcher: webapp.NewFetcher(web, wc.Base, nil)}
}

// startAPI builds the API handler, then starts the web client's fetch, the
// self-update switch's watch, housekeeping and the sealed-password sweep, in
// that order.
func startAPI(ctx context.Context, bc bootConfig, vol api.Backend, up upkeep, addr addressing, web webClient) *api.Server {
	// The port /api/local-addresses joins onto the server's private
	// addresses. bc.HTTPSAddr is always host:port shaped (":443" default),
	// so the split cannot fail; plain-HTTP mode reports no candidates.
	_, localPort, _ := net.SplitHostPort(bc.HTTPSAddr)
	if addr.domainName == "" {
		localPort = ""
	}
	mux := api.NewServer(vol, version, addr.dom, addr.updater, api.Deployment{
		DataDir:      bc.DataDir,
		MissingFiles: up.missingFiles,
		ProxyHeaders: func() ([]api.ProxyHeaderSource, int) {
			private, public := up.proxyHeaders.Snapshot()
			out := make([]api.ProxyHeaderSource, len(private))
			for i, s := range private {
				out[i] = api.ProxyHeaderSource{Addr: s.Addr, Kind: s.Kind}
			}
			return out, public
		},
		AddressPending: func() (string, string) {
			if p := up.status.Current().AddressPending; p != nil {
				return p.Address, p.Reason
			}
			return "", ""
		},
		CertificatePending: certificatePending(addr.dom),
		AddressChange:      addr.requests.AppChange,
		// Set by the systemd unit provisioning writes, beside the root-owned
		// installer unit that watches it. Without it the binary belongs to a
		// container image or a package manager, so the update route stays off
		// and /api/health says so rather than accepting a binary nothing would
		// ever install.
		UpdateDir: bc.UpdateDir,
		Channel:   bc.Channel,
		LocalPort: localPort,
		Platform:  bc.Platform,

		LiveShareGrace: bc.LiveShareGrace,
		PushRelay:      bc.PushRelay,
		Releases:       bc.Releases,
		Official:       official == "true",
		Web:            web.store,
		WebFailed:      web.failed,
		WebFetcher:     web.fetcher,
	})
	if web.fetcher != nil {
		web.fetcher.Start(ctx)
	}
	up.pass.Alive = mux.PreparingReportedSince
	watchSelfUpdateSwitch(ctx, mux.RereadSelfUpdate)
	// The pass starts once the API exists, because its empty sweep asks the
	// API's preparing tracker whether a sender is still making a share's
	// bytes.
	up.startHousekeeping()
	// A readable password copy that no longer opens beside its row's hash
	// (the previous release changed or removed the hash, or the copy came
	// from another server's volume) is cleared once per boot, in the
	// background so it never delays the listener or the updater's health
	// wait: every read already treats such a copy as absent. It stops
	// between batches at shutdown.
	go func() {
		cleared, err := api.SweepSealed(ctx, vol.DB, vol.FS.Secret())
		if cleared > 0 {
			log.Printf("sealed passwords: cleared %d stale", cleared)
		}
		if err != nil && ctx.Err() == nil {
			log.Printf("sealed passwords: %v", err)
		}
	}()
	return mux
}

// certificatePending answers a function naming dom's served domain while no
// certificate for it is in storage: the health verdict and the DSM page both
// say so, since every handshake is refused until Let's Encrypt issues one.
func certificatePending(dom *domain.Manager) func() string {
	return func() string {
		d := dom.Current()
		if d == "" {
			return ""
		}
		if _, _, ok := storedCertificate(context.Background(), certmagic.Default.Storage, d); ok {
			return ""
		}
		return d
	}
}
