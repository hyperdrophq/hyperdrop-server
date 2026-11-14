package main

import (
	"context"
	"errors"
	"log"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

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
