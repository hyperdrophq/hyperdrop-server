// hyperdrop-server: minimal self-hosted file share server.
//
// A server has a domain (HYPERDROP_DOMAIN, or a free name from
// HYPERDROP_DDNS_NAME) and serves it over HTTPS on HYPERDROP_HTTPS_ADDR
// (default :443) with automatic Let's Encrypt certificates, one covering the
// domain and its files.<domain> origin. HYPERDROP_HTTP_ADDR (default :80)
// serves the ACME HTTP-01 challenge, /api/health and a redirect to https. Its
// three modes (resolveBoot):
//   - public IP: HYPERDROP_IP is this box's public IPv4, which also gets a
//     certificate of its own (160 h, the only lifetime Let's Encrypt issues
//     an IP address under; the domain's is 45 days);
//   - behind NAT: HYPERDROP_BEHIND_NAT=1 and no HYPERDROP_IP, a router
//     forwarding 443 (and 80) here, as on a NAS;
//   - development: HYPERDROP_ALLOW_PRIVATE=1 and no domain, plain HTTP on
//     HYPERDROP_HTTP_ADDR with both origins collapsed onto one.
//
// Storage: a SQLite database of rows beside the bytes on the local
// filesystem (HYPERDROP_DATA). Accounts are rows too (login-minted bearer
// tokens; the first admin bootstrapped from HYPERDROP_ADMIN_USER and
// HYPERDROP_ADMIN_PASSWORD).
package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/caddyserver/certmagic"

	"hyperdrop/core/domainconn"
	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/certpair"
	"hyperdrop/server/internal/conffile"
	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/housekeep"
	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/logfile"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/netprobe"
	"hyperdrop/server/internal/selfupdate"
	"hyperdrop/server/internal/sharefs"
	"hyperdrop/server/internal/webapp"
)

const version = "1.7.10"

// official is "true" in the binaries HyperDrop's own build scripts make
// (-ldflags "-X main.official=true"). A build without it, such as a fork or
// a plain `go build`, still checks for newer releases and reminds its admins,
// but never replaces itself with one on its own.
var official string

// isPublicIPv4 reports whether s is an IPv4 literal the domain can be
// expected to resolve to. Certificates are issued for the DOMAIN, never for
// the address, so this is only the "does your DNS point here" reference
// point. IPv6 is deliberately not accepted; an IPv4-mapped IPv6 literal
// counts as its IPv4 address.
func isPublicIPv4(s string) bool {
	v4 := net.ParseIP(s).To4()
	if v4 == nil {
		return false
	}
	return ddns.IsPublicIPv4(netip.AddrFrom4([4]byte(v4)))
}

// bootConfig is what main derives from the environment before it can listen.
// PublicIP is empty in behind-NAT mode: the router holds the public address
// and forwards 443 (and optionally 80) to the addrs below, so there is no IP
// to certify and no "does DNS point here" reference; ACME arbitrates
// reachability instead (the boot-time twin of `domain set --behind-nat`).
// The Synology package is what sets HYPERDROP_BEHIND_NAT and the alternate
// addrs: DSM's own nginx owns :80/:443 on a NAS.
type bootConfig struct {
	HTTPAddr     string
	HTTPSAddr    string
	Domain       string
	PublicIP     string
	AllowPrivate bool
	// BehindNAT: HTTPS mode with no local public IP; the domain manager
	// needs to know, or boot-time adoption refuses its own domain.
	BehindNAT bool
	// DDNSName is the free name this server should hold. When set it is the
	// source of Domain, so nothing downstream needs to know the difference.
	DDNSName string
	// Platform is the package family (HYPERDROP_PLATFORM; the DSM package
	// sets dsm7 or dsm6), reported by /api/health.
	Platform string
	// LiveShareGrace (HYPERDROP_LIVE_SHARE_GRACE) and AbandonedWindow
	// (HYPERDROP_ABANDONED_UPLOAD_TTL) override the live-share grace and the
	// abandoned-upload window; 0 keeps each package's default.
	LiveShareGrace  time.Duration
	AbandonedWindow time.Duration
	// TrustedProxies (HYPERDROP_TRUSTED_PROXIES, comma-separated addresses
	// and CIDR prefixes) are the peers whose PROXY header the HTTPS listener
	// requires and believes; empty lists none, so every peer's header is
	// refused. Nothing is trusted implicitly, loopback included. See
	// proxyproto.go.
	TrustedProxies []netip.Prefix
	// NamesURL (HYPERDROP_NAMES_URL) is the free-name service this server
	// talks to; unset is the HyperDrop service (ddns.ParseBaseURL).
	NamesURL string

	// DataDir (HYPERDROP_DATA, default /data) holds the database, the shares
	// and the log directory; the operator subcommands read it too.
	DataDir string
	// Channel (HYPERDROP_CHANNEL) is the package channel; "synology" keeps
	// the log off stderr (logSink), and /api/health reports it.
	Channel string
	// LinkedRoots (HYPERDROP_LINKED_ROOTS) and LinkedScan
	// (HYPERDROP_LINKED_SCAN) are the colon-separated fixed roots and scanned
	// volumes of linked shares (linked.SplitList); main builds the root set
	// from them once the store is open.
	LinkedRoots []string
	LinkedScan  []string
	// AutoUpdate (HYPERDROP_AUTO_UPDATE, selfupdate.ParseChoice) is a new
	// volume's automatic-update choice.
	AutoUpdate bool
	// DiskReserve (HYPERDROP_DISK_RESERVE) is the upload reserve
	// (diskReservePercent).
	DiskReserve int
	// StatusFile (HYPERDROP_STATUS_FILE) is where the status writer records
	// this process's state; "" writes none.
	StatusFile string
	// ConfFile (HYPERDROP_CONF) is the Synology package's conf, which names
	// the current address; "" on every other server.
	ConfFile string
	// DDNSAllowPrivate (HYPERDROP_DDNS_ALLOW_PRIVATE=1) lets a DDNS recipe
	// name a private address.
	DDNSAllowPrivate bool
	// AddressRequest (HYPERDROP_ADDRESS_REQUEST) is the file through which
	// DSM asks for an address change; "" asks nothing.
	AddressRequest string
	// UpdateDir (HYPERDROP_UPDATE_DIR) is the directory the root-owned
	// installer watches; "" keeps the update route off.
	UpdateDir string
	// PushRelay (HYPERDROP_PUSH_RELAY, api.ParsePushRelay) is the push relay:
	// api.DefaultPushRelay when unset, "" when set empty or malformed.
	PushRelay string
	// Releases (HYPERDROP_SERVER_RELEASES, selfupdate.ParseBase) is the
	// website directory the self-updater reads: selfupdate.DefaultBase when
	// unset, "" when set empty or malformed.
	Releases string
	// ACMEEmail (HYPERDROP_ACME_EMAIL) is the ACME account's address, and
	// ACMECA (HYPERDROP_ACME_CA) a private CA's directory URL in place of
	// Let's Encrypt; both are read in HTTPS mode only.
	ACMEEmail string
	ACMECA    string
	// ACMETrustedRoots (HYPERDROP_ACME_CA_CERT, PEM) are the roots a private
	// ACME CA's TLS certificate is checked against; nil when unset.
	ACMETrustedRoots *x509.CertPool
	// Web is the web client's configuration (resolveWeb).
	Web webConfig

	// The fields below each hold the error of a value resolveBoot could not
	// parse, which main refuses or logs where it first uses the value rather
	// than with resolveBoot's own error: a malformed HYPERDROP_AUTO_UPDATE or
	// HYPERDROP_DISK_RESERVE is fatal once the volume is open, a malformed
	// HYPERDROP_ACME_CA_CERT only in HTTPS mode, and a malformed
	// HYPERDROP_PUSH_RELAY or HYPERDROP_SERVER_RELEASES turns its feature off
	// with a log line.
	AutoUpdateErr       error
	DiskReserveErr      error
	ACMETrustedRootsErr error
	PushRelayErr        error
	ReleasesErr         error
}

// positiveDuration parses a Go duration override ("45m", "12h"), answering 0
// (the default) for an empty, unparseable or non-positive value: a typo must
// not disable a sweep or a grace period, so it is ignored rather than obeyed.
func positiveDuration(v string) time.Duration {
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0
	}
	return d
}

// resolveBoot reads the whole serving environment, through lookup, in one
// place. It only reads (the environment, and the directory
// HYPERDROP_WEB_DEV_DIR names), so main calls it before the operator
// subcommands and refuses its error once the log is open. A custom domain is
// REQUIRED (two structural reasons: the files.<domain> origin split, and
// links that survive a move, see the comment at the call site), and with a
// domain there must be either a public HYPERDROP_IP or HYPERDROP_BEHIND_NAT=1.
// The web client's variables are judged last (resolveWeb), so a server with
// both kinds of error reports the domain's first. DataDir and Channel are set
// even when it answers an error.
func resolveBoot(lookup func(string) (string, bool)) (bootConfig, error) {
	getenv := func(k string) string {
		v, _ := lookup(k)
		return v
	}
	bc := bootConfig{
		HTTPAddr:     cmp.Or(getenv("HYPERDROP_HTTP_ADDR"), ":80"),
		HTTPSAddr:    cmp.Or(getenv("HYPERDROP_HTTPS_ADDR"), ":443"),
		Domain:       getenv("HYPERDROP_DOMAIN"),
		PublicIP:     getenv("HYPERDROP_IP"),
		AllowPrivate: getenv("HYPERDROP_ALLOW_PRIVATE") == "1",
		Platform:     getenv("HYPERDROP_PLATFORM"),

		LiveShareGrace:  positiveDuration(getenv("HYPERDROP_LIVE_SHARE_GRACE")),
		AbandonedWindow: positiveDuration(getenv("HYPERDROP_ABANDONED_UPLOAD_TTL")),

		DataDir:          cmp.Or(getenv("HYPERDROP_DATA"), "/data"),
		Channel:          getenv("HYPERDROP_CHANNEL"),
		LinkedRoots:      linked.SplitList(getenv("HYPERDROP_LINKED_ROOTS")),
		LinkedScan:       linked.SplitList(getenv("HYPERDROP_LINKED_SCAN")),
		StatusFile:       getenv("HYPERDROP_STATUS_FILE"),
		ConfFile:         getenv("HYPERDROP_CONF"),
		DDNSAllowPrivate: getenv("HYPERDROP_DDNS_ALLOW_PRIVATE") == "1",
		AddressRequest:   getenv("HYPERDROP_ADDRESS_REQUEST"),
		UpdateDir:        getenv("HYPERDROP_UPDATE_DIR"),
		ACMEEmail:        getenv("HYPERDROP_ACME_EMAIL"),
		ACMECA:           getenv("HYPERDROP_ACME_CA"),
	}
	bc.AutoUpdate, bc.AutoUpdateErr = selfupdate.ParseChoice(getenv("HYPERDROP_AUTO_UPDATE"))
	bc.DiskReserve, bc.DiskReserveErr = diskReservePercent(getenv("HYPERDROP_DISK_RESERVE"))
	// Unset is the HyperDrop relay; set and empty turns push off.
	bc.PushRelay = api.DefaultPushRelay
	if v, set := lookup("HYPERDROP_PUSH_RELAY"); set {
		bc.PushRelay = v
	}
	if bc.PushRelay, bc.PushRelayErr = api.ParsePushRelay(bc.PushRelay, bc.AllowPrivate); bc.PushRelayErr != nil {
		bc.PushRelay = ""
	}
	// Unset is the HyperDrop site; set and empty never checks.
	bc.Releases = selfupdate.DefaultBase
	if raw, set := lookup("HYPERDROP_SERVER_RELEASES"); set {
		bc.Releases, bc.ReleasesErr = selfupdate.ParseBase(raw)
	}
	// A test hook: a private ACME CA's TLS certificate (e.g. Pebble's), PEM.
	if pem := getenv("HYPERDROP_ACME_CA_CERT"); pem != "" {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM([]byte(pem)) {
			bc.ACMETrustedRoots = pool
		} else {
			bc.ACMETrustedRootsErr = errors.New("HYPERDROP_ACME_CA_CERT: invalid PEM")
		}
	}
	behindNAT := getenv("HYPERDROP_BEHIND_NAT") == "1"
	bc.BehindNAT = behindNAT
	trusted, err := conffile.ParseTrustedProxies(getenv("HYPERDROP_TRUSTED_PROXIES"))
	if err != nil {
		return bc, err
	}
	bc.TrustedProxies = trusted
	if bc.NamesURL, err = ddns.ParseBaseURL(getenv("HYPERDROP_NAMES_URL"), bc.AllowPrivate); err != nil {
		return bc, err
	}
	// A free name IS the domain: <name>.hyperdrop.link. Deriving it here
	// means origins, certificate subjects and adoption all read one field.
	if name := getenv("HYPERDROP_DDNS_NAME"); name != "" {
		if bc.Domain != "" {
			return bc, errors.New("HYPERDROP_DDNS_NAME and HYPERDROP_DOMAIN are both set: " +
				"a free name supplies the domain, so set one or the other")
		}
		if !ddns.ValidName(name) {
			return bc, fmt.Errorf("HYPERDROP_DDNS_NAME=%q is not a name this service issues: "+
				"use 5 to 32 characters of lowercase letters, digits and hyphens", name)
		}
		bc.DDNSName = name
		bc.Domain = ddns.FQDN(name)
	}
	if bc.Domain == "" && !bc.AllowPrivate {
		return bc, errors.New("HYPERDROP_DOMAIN is required: HyperDrop serves share pages on it and " +
			"uploaded files on files.<domain>, which is what keeps an uploaded page off " +
			"the origin that holds your listings and password form. " +
			"Set HYPERDROP_ALLOW_PRIVATE=1 for a development server with neither")
	}
	if bc.Domain != "" && !domain.Valid(bc.Domain) {
		return bc, fmt.Errorf("HYPERDROP_DOMAIN=%q is not a valid domain name", bc.Domain)
	}
	if bc.Domain != "" && !isPublicIPv4(bc.PublicIP) {
		if !behindNAT {
			// A free name is the variable the operator actually set, so it
			// is named here instead of the derived HYPERDROP_DOMAIN: naming
			// the wrong one sends them looking for a variable they never
			// touched.
			domainVar, domainVal := "HYPERDROP_DOMAIN", bc.Domain
			if bc.DDNSName != "" {
				domainVar, domainVal = "HYPERDROP_DDNS_NAME", bc.DDNSName
			}
			return bc, fmt.Errorf("%s=%s needs HYPERDROP_IP set to this server's public IPv4 "+
				"(got %q): the certificate is only issued once %s resolves here. "+
				"Behind a router that forwards 443 here, set HYPERDROP_BEHIND_NAT=1 instead",
				domainVar, domainVal, bc.PublicIP, bc.Domain)
		}
		if bc.PublicIP != "" {
			return bc, fmt.Errorf("HYPERDROP_IP=%q is not a public IPv4; behind NAT leave it unset", bc.PublicIP)
		}
	}
	if bc.Web, err = resolveWeb(lookup, bc.AllowPrivate); err != nil {
		return bc, err
	}
	return bc, nil
}

func main() {
	// Read before the operator subcommands, which need only DataDir; the
	// error is refused below, once the log is open, so it lands there.
	bc, bootErr := resolveBoot(os.LookupEnv)
	dataDir := bc.DataDir
	if exit, serve := operatorCommand(dataDir, os.Args[1:]); !serve {
		os.Exit(exit)
	}

	if err := checkDataWritable(dataDir); err != nil {
		log.Fatal(err)
	}

	// Everything the serving process logs, CertMagic included, lands in its
	// own rotating file beside the data, and on stderr too except on a NAS
	// (logSink). Opened after the operator subcommands above, which run while
	// another server process still owns the file.
	logs, err := logfile.Open(filepath.Join(dataDir, "logs"))
	if err != nil {
		log.Fatalf("opening the log directory: %v", err)
	}
	defer logs.Close()
	sink := logSink(bc.Channel, logs)
	log.SetFlags(log.LUTC | log.Ldate | log.Ltime)
	log.SetOutput(sink)
	certmagic.Default.Logger = certLogger(sink)
	certmagic.DefaultACME.Logger = certmagic.Default.Logger

	// SIGINT/SIGTERM (docker stop) trigger a graceful shutdown instead of
	// truncating in-flight transfers.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	go serverGuard.Run(ctx)
	defer stop()

	// A custom domain is REQUIRED. Two reasons, both structural:
	//
	//   1. Uploaded bytes are served from files.<domain>, a separate origin,
	//      so an uploaded .html cannot run as first-party script on the page
	//      origin. An IP address cannot be split that way, and a second PORT
	//      cannot either (cookies ignore ports).
	//   2. A domain is what makes links survive. Every link embeds the host;
	//      with a domain the server can move and the links keep working.
	//
	// HYPERDROP_ALLOW_PRIVATE=1 is the development escape hatch (matching the
	// client-side flag of the same name): plain HTTP, one origin, no domain.
	// An env var rather than a flag, so it stays out of --help and cannot be
	// reached by accident. The rest of the rules live in resolveBoot.
	if bootErr != nil {
		log.Fatal(bootErr)
	}
	wc := bc.Web
	publicIP := bc.PublicIP
	httpAddr := bc.HTTPAddr
	if len(bc.TrustedProxies) > 0 {
		log.Printf("HTTPS requires a PROXY header from %s and refuses one from anyone else",
			joinPrefixes(bc.TrustedProxies))
	}
	domainName := bc.Domain

	db, err := metadb.Open(dataDir)
	if err != nil {
		log.Fatalf("opening the database at %s: %v", dataDir, err)
	}
	defer db.Close()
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

	// The boot pass lists shares/ once and removes what no row names, then
	// reclaims stale staging. Rows are the truth; a directory without one is a
	// delete that crashed between its two halves.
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
	// The startup pass runs in the background rather than ahead of the
	// listener: every step is advisory cleanup that takes the same locks as a
	// scheduled pass, and blocking the listener on it costs a minute of
	// downtime per restart on a big volume. A pass logs a line for each thing
	// it did or failed, and its timing only on the process's first pass or
	// when it took a second or longer, so an idle server's later passes stay
	// silent in the journal.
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
	pass := &housekeep.Pass{DB: db, FS: store, DataDir: dataDir, MissingFiles: missingFiles}
	// The pass starts once the API exists, because its empty sweep asks the
	// API's preparing tracker whether a sender is still making a share's
	// bytes (below, after NewServer).
	startHousekeeping := func() {
		go func() {
			for {
				res := pass.Run()
				for _, line := range res.Lines() {
					log.Print(line)
				}
				if t := res.Timing(); t != "" {
					log.Print(t)
				}
				if res.MissingChecked {
					n := int(missingFiles.Load())
					status.Update(func(s *Status) { s.MissingFiles = n })
				}
				time.Sleep(housekeep.Interval)
			}
		}()
	}

	// The domain is persisted in the data volume and can be CHANGED at
	// runtime via PUT /api/domain, but it cannot be absent: see the
	// HYPERDROP_DOMAIN check above.
	dom, err := domain.Load(filepath.Join(dataDir, "domain"), publicIP)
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
	dstore, err := ddns.Load(filepath.Join(dataDir, "ddns"))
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

	// Set by the systemd unit provisioning writes, beside the root-owned
	// installer unit that watches it. Without it the binary belongs to a
	// container image or a package manager, so the update route stays off and
	// /api/health says so rather than accepting a binary nothing would ever
	// install.
	updateDir := bc.UpdateDir
	// The port /api/local-addresses joins onto the server's private
	// addresses. bc.HTTPSAddr is always host:port shaped (":443" default),
	// so the split cannot fail; plain-HTTP mode reports no candidates.
	_, localPort, _ := net.SplitHostPort(bc.HTTPSAddr)
	if domainName == "" {
		localPort = ""
	}
	// Unset is the HyperDrop relay; set and empty turns push off. A malformed
	// value turns push off with a log line rather than refusing to boot: a
	// typo must not take the shares offline.
	pushRelay := bc.PushRelay
	if bc.PushRelayErr != nil {
		log.Printf("push notifications are off: %v", bc.PushRelayErr)
	}
	// The website directory the self-updater reads once a day. Unset: the
	// HyperDrop site; empty: never check (the box then gets no reminders
	// and installs nothing on its own); malformed: logged, never check.
	releases := bc.Releases
	if bc.ReleasesErr != nil {
		log.Printf("HYPERDROP_SERVER_RELEASES: %v; this server will not check for updates", bc.ReleasesErr)
	}
	// The web client's installs under the data directory, and the fetch that
	// keeps them current from the web release manifest. A store that cannot
	// be opened leaves /app saying the web version is not installed rather
	// than keeping the shares offline, and the settings say why.
	if wc.BaseErr != nil {
		log.Printf("%v; this server will not fetch the web version", wc.BaseErr)
	}
	var webFetcher *webapp.Fetcher
	webFailed := ""
	web, err := webapp.Open(dataDir, wc.Keys, version)
	if err != nil {
		log.Printf("the web version is unavailable: %v", err)
		web, webFailed = nil, err.Error()
	} else {
		if wc.DevDir != "" {
			log.Printf("serving the web version unsigned from %s (HYPERDROP_WEB_DEV_DIR)", wc.DevDir)
			web.UseDevDir(wc.DevDir)
		}
		webFetcher = webapp.NewFetcher(web, wc.Base, nil)
	}
	// certificatePending names the served domain while no certificate for
	// it is in storage: the health verdict and the DSM page both say so,
	// since every handshake is refused until Let's Encrypt issues one.
	certificatePending := func() string {
		d := dom.Current()
		if d == "" {
			return ""
		}
		if _, _, ok := storedCertificate(context.Background(), certmagic.Default.Storage, d); ok {
			return ""
		}
		return d
	}
	mux := api.NewServer(api.Backend{DB: db, FS: store, Roots: roots}, version, dom, updater, api.Deployment{
		DataDir:      dataDir,
		MissingFiles: missingFiles,
		ProxyHeaders: func() ([]api.ProxyHeaderSource, int) {
			private, public := proxyHeaders.Snapshot()
			out := make([]api.ProxyHeaderSource, len(private))
			for i, s := range private {
				out[i] = api.ProxyHeaderSource{Addr: s.Addr, Kind: s.Kind}
			}
			return out, public
		},
		AddressPending: func() (string, string) {
			if p := status.Current().AddressPending; p != nil {
				return p.Address, p.Reason
			}
			return "", ""
		},
		CertificatePending: certificatePending,
		AddressChange:      addressReqs.AppChange,
		UpdateDir:          updateDir,
		Channel:            bc.Channel,
		LocalPort:          localPort,
		Platform:           bc.Platform,

		LiveShareGrace: bc.LiveShareGrace,
		PushRelay:      pushRelay,
		Releases:       releases,
		Official:       official == "true",
		Web:            web,
		WebFailed:      webFailed,
		WebFetcher:     webFetcher,
	})
	if webFetcher != nil {
		webFetcher.Start(ctx)
	}
	pass.Alive = mux.PreparingReportedSince
	watchSelfUpdateSwitch(ctx, mux.RereadSelfUpdate)
	startHousekeeping()
	// A readable password copy that no longer opens beside its row's hash
	// (the previous release changed or removed the hash, or the copy came
	// from another server's volume) is cleared once per boot, in the
	// background so it never delays the listener or the updater's health
	// wait: every read already treats such a copy as absent. It stops
	// between batches at shutdown.
	go func() {
		cleared, err := api.SweepSealed(ctx, db, store.Secret())
		if cleared > 0 {
			log.Printf("sealed passwords: cleared %d stale", cleared)
		}
		if err != nil && ctx.Err() == nil {
			log.Printf("sealed passwords: %v", err)
		}
	}()

	if domainName == "" {
		log.Printf("hyperdrop-server %s serving HTTP on %s (no domain, development mode)",
			version, httpAddr)
		// Not proxy-wrapped: the boot self-check dials this one listener
		// over loopback with no header, and a development server has no
		// HTTPS listener for a proxy to sit in front of.
		srv := newServer(httpAddr, mux)
		go bootSelfCheck(httpAddr)
		serveUntilShutdown(ctx, mux.Drain, serverRun{srv, srv.ListenAndServe})
		return
	}
	subject := domainName

	// managed is the live set of domains under certificate management, which
	// both the storage alias and the subject transformer below consult. It is
	// filled by the manage closure, the one way a domain enters management.
	managed := certpair.NewSubjects(api.ShareHost)
	certPath := filepath.Join(dataDir, "certmagic")
	certmagic.Default.Storage = certpair.NewFileOriginAlias(
		&certmagic.FileStorage{Path: certPath}, managed)
	certmagic.DefaultACME.Agreed = true
	certmagic.DefaultACME.Email = bc.ACMEEmail
	certmagic.DefaultACME.Profile = certpair.DomainProfile
	// Test hook: point ACME at a private CA (e.g. Pebble) instead of Let's
	// Encrypt. Both CA and TestCA are set to the override: certmagic retries
	// a failed order against TestCA, so leaving it at its Let's Encrypt
	// staging default would send a test server's ACME traffic to a public
	// CA on the open internet on the very first retry.
	if ca := bc.ACMECA; ca != "" {
		certmagic.DefaultACME.CA = ca
		certmagic.DefaultACME.TestCA = ca
	}
	// Test hook: trust a private ACME CA's TLS cert (e.g. Pebble).
	if bc.ACMETrustedRootsErr != nil {
		log.Fatal(bc.ACMETrustedRootsErr)
	}
	if bc.ACMETrustedRoots != nil {
		certmagic.DefaultACME.TrustedRoots = bc.ACMETrustedRoots
	}
	keys := certpair.NewKeyRecorder(certmagic.DefaultKeyGenerator)
	// Every field the certificate pair depends on is set on certmagic.Default
	// rather than on the config below, because background certificate
	// maintenance does not use that config: it asks the certificate cache for
	// one, and the cache builds a fresh config out of certmagic.Default. A
	// renewal that ran with the stock key generator and the bare ACME issuer
	// would replace the certificate with one covering the app domain alone
	// and take the file origin down.
	certmagic.Default.KeySource = keys
	// CertMagic renews a cached certificate under its FIRST name, which for a
	// paired certificate is whichever of the two origins sorts first (see
	// certpair.FileOriginAlias). Mapping a file origin back to its app domain
	// here is what keeps the ACME order, the storage lock and every
	// certificate event naming the domain an operator can act on.
	certmagic.Default.SubjectTransformer = managed.Subject
	// Behind NAT the router is the only thing that knows whether inbound
	// traffic can ever arrive, so classify the NAT above it and ask the
	// names service to dial our public 443 and 80 (probeNetwork). Async and
	// advisory. Assigned before CertMagic's event hook is installed and before
	// any domain enters management, so nothing that fires it (Adopt, a
	// freshly issued certificate, a manual connectivity check) can race the
	// assignment; a probe does nothing until both listeners are bound: a dial
	// back that lands first would read "closed" and raise a false alarm.
	// Probes run one at a time, so a slow one can never overwrite a newer
	// verdict.
	var netListening atomic.Bool
	if bc.BehindNAT {
		var probeMu sync.Mutex
		dom.ReprobeNAT = func() {
			if !netListening.Load() {
				return
			}
			probeMu.Lock()
			defer probeMu.Unlock()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			probeNetwork(ctx, netprobe.RouterExternalIP, namesClient, store.ServerID(), dom)
			reachable := reachableFromManager(dom)
			pending := certificatePending()
			status.Update(func(s *Status) { s.Reachable, s.CertificatePending = reachable, pending })
		}
	}

	// One certificate covers both origins, so a lifecycle event for a
	// managed domain is its file origin's event too: /api/domain reports a
	// state for each name an operator can point DNS at, for every domain
	// this process manages, not only the one it booted with.
	certmagic.Default.OnEvent = func(_ context.Context, event string, data map[string]any) error {
		dom.RecordCertEvent(event, data)
		if paired, ok := certpair.PairedCertEvent(api.ShareHost, data); ok {
			dom.RecordCertEvent(event, paired)
		}
		updater.CertificateEvent(event, data)
		return nil
	}
	// Keep the ordinary fallback stable. The selector below handles direct-IP
	// NAT connections separately, without mutating live CertMagic configuration.
	certmagic.Default.DefaultServerName = subject
	// The cache is this process's own rather than CertMagic's default, which
	// is unreachable, so a subject can be removed from maintenance: the IP
	// certificate of an address the box no longer has. Like the default
	// cache, it builds each certificate's config fresh out of
	// certmagic.Default.
	var certCache *certmagic.Cache
	certCache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
			return certmagic.New(certCache, certmagic.Default), nil
		},
		Logger: certmagic.Default.Logger,
	})
	magic := certmagic.New(certCache, certmagic.Default)
	bootstrapTLS := &bootstrapCertificateSelector{getCertificate: magic.GetCertificate}
	// Custom DDNS pins its HTTPS checks to the leaf this process serves.
	// Set before the update loop starts and before the API serves the
	// connectivity check, the two callers that read it concurrently.
	updater.LocalLeaf = func(host string) []byte { return localLeaf(magic.GetCertificateWithContext, host) }
	bootstrapTLS.observe(publicIP)
	domainACME := certmagic.NewACMEIssuer(magic, certmagic.DefaultACME)
	ipTemplate := certmagic.DefaultACME
	ipTemplate.Profile = certpair.IPProfile
	ipACME := certmagic.NewACMEIssuer(magic, ipTemplate)
	// One PairIssuer instance serves every domain this process ever manages:
	// the boot domain, a free name claimed at runtime and a domain set through
	// the API all widen through it, and it sends the IP certificate to the one
	// issuer ordering the profile Let's Encrypt issues an IP address under.
	certmagic.Default.Issuers = []certmagic.Issuer{certpair.NewPairIssuer(domainACME, ipACME, keys, api.ShareHost)}
	magic.Issuers = certmagic.Default.Issuers

	// manage is the one way a domain enters certificate management, so it is
	// where the alias, the subject transformer and the paired-certificate
	// check all see it. Recording precedes the request: certificate work
	// begins immediately and resolves names through that set.
	manage := func(ctx context.Context, names []string) error {
		managed.Add(names...)
		if err := magic.ManageAsync(ctx, names); err != nil {
			return err
		}
		// Async for the same reason management is: a transient ACME outage
		// must not crash-loop the service. The carry-over runs first and in
		// the same goroutine, so the file origin has a certificate to serve
		// before the ACME round trip the check below can start.
		go func() {
			carryOverFileOriginCertificates(ctx, magic, certPath, names)
			ensurePairedCertificates(ctx, magic, names)
		}()
		return nil
	}

	// The app domain alone: files.<domain> is a real origin serving real
	// bytes and still needs its own DNS A record, which is why `domain set`
	// creates two, but its certificate rides the app domain's order through
	// the paired issuer above instead of being requested here.
	//
	// The bare IP is kept as an ADDITIONAL subject, never as the identity: a
	// server has to be reachable before its DNS points here at all, the
	// client logs in right after installing. It does not reopen the
	// origin split, which is enforced by the Host header (origins.go): a
	// payload request arriving on the IP is redirected to the file origin.
	//
	// Async so a transient ACME/network outage doesn't crash-loop the
	// service; issuance retries while :80 stays up.
	subjects := initialCertSubjects(subject, publicIP, !dstore.Configured())
	if err := manage(context.Background(), subjects); err != nil {
		log.Fatalf("certmagic manage %v: %v", subjects, err)
	}
	// Every domain change after boot, a free name claimed at runtime or an
	// operator-set domain, runs certificate
	// management through this closure. It manages the domain alone: the
	// PairIssuer constructed above widens whichever domain CertMagic orders
	// a certificate for, so the file origin never needs its own subject here.
	dom.Manage = func(d string) error {
		return manage(context.Background(), []string{d})
	}

	updater.Connected = dom.Adopt
	if bc.BehindNAT && bc.DDNSName != "" && publicIP == "" {
		go bootstrapIPCertificate(ctx, 30*time.Second, ddns.TickInterval, namesClient.PublicIPv4, func(ip string) error {
			if err := manage(ctx, []string{ip}); err != nil {
				return err
			}
			bootstrapTLS.observe(ip)
			return nil
		}, func(ip string) {
			certCache.RemoveManaged([]certmagic.SubjectIssuer{{Subject: ip}})
			log.Printf("tls: the public IP changed; stopped managing the certificate for %s", ip)
		})
	}

	// A server that already holds a name or a DDNS recipe resumes its
	// heartbeat on boot, the same way it resumes after any PUT /api/ddns: a
	// restart must not leave the address unpublished until the next config
	// change. On a server holding neither, the loop's ticks send nothing.
	updater.Start(context.Background())

	// A free name outlives a domain change made before this boot: links
	// already issued under it must keep answering, so a certificate for it
	// stays managed even when it is not the server's current domain.
	// Without this a server that changed domain would lose the free name's
	// certificate at its next restart, and every link issued under that name
	// would start failing a TLS handshake instead of just going unused.
	if st := dstore.Snapshot(); !st.Pending && st.Name != "" && ddns.FQDN(st.Name) != dom.Current() {
		if err := dom.Manage(ddns.FQDN(st.Name)); err != nil {
			log.Printf("ddns: keeping a certificate for %s: %v", ddns.FQDN(st.Name), err)
		}
	}

	// :80 serves the ACME challenge, health and the redirect to https.
	httpMux := http.NewServeMux()
	httpMux.Handle("GET /api/health", mux) // the api handler's open health route
	httpMux.Handle("GET /.well-known/hyperdrop-names", mux)
	httpMux.Handle("/", redirectToHTTPS(dom, subject))
	// CertMagic keeps every pending challenge in one process-wide table read
	// through the shared config, so the domain issuer's handler answers the
	// IP issuer's challenges as well.
	httpSrv := newServer(bc.HTTPAddr, domainACME.HTTPChallengeHandler(httpMux))

	tlsConfig := httpsTLSConfig(magic.TLSConfig(), bootstrapTLS.GetCertificate)
	// The PROXY header precedes the TLS ClientHello, so the proxy listener
	// sits BELOW TLS: TCP, then PROXY, then TLS. Port 80 stays unwrapped
	// (proxyproto.go says why).
	tcpLn, err := listenRecording(status, bc.HTTPSAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", bc.HTTPSAddr, err)
	}
	ln := tls.NewListener(wrapProxyListener(tcpLn, bc.TrustedProxies, proxyHeaders), tlsConfig)
	log.Printf("hyperdrop-server %s serving HTTPS for %s", version, subject)
	// Bound here rather than by ListenAndServe so both ports accept before
	// the first port check asks the names service to dial them.
	httpLn, err := listenRecording(status, bc.HTTPAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", bc.HTTPAddr, err)
	}
	tlsSrv := newServer("", mux)
	go bootSelfCheck(bc.HTTPAddr)
	if dom.ReprobeNAT != nil {
		netListening.Store(true)
		go func() {
			dom.ReprobeNAT()
			// A user who fixes the router sees the warning go away without
			// a restart; a check is one small request to the registry.
			t := time.NewTicker(30 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					dom.ReprobeNAT()
				}
			}
		}()
	}
	// An address change asked for on DSM waits for certificate management
	// and the updater's adoption hook above, and runs beside the listeners:
	// it may wait for DNS or approval for as long as it takes, and the old
	// address serves meanwhile.
	if addressReqs != nil {
		go addressReqs.watch(ctx, addressRetry, addressRefresh)
	}
	serveUntilShutdown(ctx, mux.Drain,
		serverRun{httpSrv, func() error { return httpSrv.Serve(httpLn) }},
		serverRun{tlsSrv, func() error { return tlsSrv.Serve(ln) }})
}

// bootTakeLimit bounds the free-name claim that runs before the listeners
// bind, well inside the 90 s health windows of the updater and the
// provisioner.
const bootTakeLimit = 30 * time.Second

// bootTake is the boot's attempt at the free name: Take under ctx (the signal
// context, so a stop during boot is not held up by the names service) and at
// most limit. A claim cut short stays pending in the store, and the update
// loop finishes it like any other pending claim.
func bootTake(ctx context.Context, updater *ddns.Updater, name, serverID string, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return updater.Take(ctx, name, serverID)
}

// seedAdmin bootstraps the first administrator from HYPERDROP_ADMIN_USER and
// the password (EnsureAdmin ignores both once any admin exists), then lets
// the password go. A volume with no administrator is a new one, so it first
// records autoUpdate, the volume's automatic-update choice, before the
// administrator exists: a boot that stops between the two records it again,
// and a volume that already has an administrator keeps the switch it has. It is read once, from the file HYPERDROP_ADMIN_PASSWORD_FILE
// names when that is set and the file exists, else from
// HYPERDROP_ADMIN_PASSWORD.
//
// A seed file is removed once EnsureAdmin succeeds, so the password never
// enters this process's environment and does not outlive the first boot on
// disk. A volume that already has an administrator never reads the seed: it
// says so in the log, because a password typed into a reinstall over kept
// data changes nothing, and removes it, so a seed it cannot read (a
// directory, a file another user owns) never stops a boot that does not
// need it. Only a volume with no administrator yet fails on a seed it cannot
// read, since that password is the one it would be created with.
// The variable is unset either way, which keeps it out of every later
// os.Getenv and of anything this process starts; the copy the kernel shows in
// /proc/<pid>/environ is the one passed at exec, and it stays.
func seedAdmin(db *metadb.DB, autoUpdate bool) error {
	defer os.Unsetenv("HYPERDROP_ADMIN_PASSWORD")
	password := os.Getenv("HYPERDROP_ADMIN_PASSWORD")
	seed := os.Getenv("HYPERDROP_ADMIN_PASSWORD_FILE")
	admins, err := db.AdminNames()
	if err != nil {
		return err
	}
	if len(admins) > 0 {
		if seed != "" {
			if _, err := os.Lstat(seed); err == nil {
				log.Printf("admin bootstrap: %s is ignored: this volume already has an administrator, whose password is unchanged", seed)
				if err := os.Remove(seed); err != nil && !errors.Is(err, fs.ErrNotExist) {
					log.Printf("admin bootstrap: removing %s: %v", seed, err)
				}
			}
		}
		return nil
	}
	fromFile := false
	if seed != "" {
		b, err := os.ReadFile(seed)
		switch {
		case err == nil:
			password, fromFile = string(b), true
		case !errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("reading the admin password seed: %w", err)
		}
	}
	if err := selfupdate.StartWith(db, autoUpdate); err != nil {
		return fmt.Errorf("recording the automatic-update choice: %w", err)
	}
	if err := db.EnsureAdmin(os.Getenv("HYPERDROP_ADMIN_USER"), password); err != nil {
		return err
	}
	if fromFile {
		if err := os.Remove(seed); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Printf("admin bootstrap: removing %s: %v", seed, err)
		}
	}
	return nil
}

// redirectToHTTPS is port 80's answer to everything but health, the
// names-service probe and ACME. It is host-aware: a request already addressed
// to the current domain or its file origin keeps that name (so an http://
// link to a file lands on the file origin); anything else, a bare IP or a
// domain the server does not hold, goes to the current domain's page
// origin. fallback (the boot domain) stands in only while no domain is
// current. Only those names are ever a redirect target, so it is not an open
// redirect.
func redirectToHTTPS(dom *domain.Manager, fallback string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(r.Host); err == nil {
			host = h
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		target := dom.Current()
		switch {
		case target == "":
			target = fallback
		case dom.IsCurrent(host) || host == api.ShareHost(target):
			target = host
		}
		http.Redirect(w, r, "https://"+target+r.URL.RequestURI(), http.StatusPermanentRedirect)
	})
}

// httpsTLSConfig is the HTTPS listener's TLS configuration: CertMagic's
// (which carries the TLS-ALPN challenge protocol), with certificates chosen
// by getCertificate, HTTP/2 offered ahead of HTTP/1.1, and TLS 1.2 the
// oldest version accepted.
func httpsTLSConfig(base *tls.Config, getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	base.GetCertificate = getCertificate
	base.NextProtos = append([]string{"h2", "http/1.1"}, base.NextProtos...)
	base.MinVersion = tls.VersionTLS12
	return base
}

// bootSelfCheck probes this process's own plain-HTTP health route (served
// unredirected on :80 in both modes) and exits nonzero when it cannot answer
// within the window. `systemctl is-active` cannot tell serving from wedged,
// so a process that binds and then cannot serve would otherwise sit
// active-but-broken past the updater's rollback watch; exiting turns that
// state into a visible unit failure instead. The window is generous because
// a big store's startup scan is real work, not a wedge.
func bootSelfCheck(addr string) {
	urls, ok := selfCheckURLs(addr)
	if !ok {
		return
	}
	if !waitServing(time.Minute, time.Second, urls...) {
		log.Fatal("boot self-check: /api/health never answered; exiting so systemd (and the updater's rollback) can see the failure")
	}
}

// The HTTP/2 receive windows: how many body bytes a connection, and one
// stream on it, may have in flight before the handler reads them. Go's
// default of 1 MiB for both caps every upload on a connection at 1 MiB per
// round trip (about 80 Mbit/s at 100 ms), and a client carries all of a
// share's parallel chunks, and every other command, on one connection. The
// upload handlers stream to disk, so these are ceilings, not steady memory.
const (
	h2ConnWindow   = 16 << 20
	h2StreamWindow = 8 << 20
)

// h2MaxStreams is how many requests one HTTP/2 connection may have open, each of
// which holds a goroutine: the lowest RFC 9113 recommends, well above what a browser
// or a client's parallel chunks use, and well below Go's default of 250.
const h2MaxStreams = 100

// serverErrorLog is every HTTP server's error log: abandoned TLS handshakes
// are counted per address and hour (handshakeLog), the rest logged as is.
var serverErrorLog = log.New(newHandshakeLog(time.Now), "", 0)

// newServer applies header timeouts and no whole-request timeout: uploads and
// downloads can legitimately run for many minutes. A request body is read
// under serverBodyDeadline instead (bodydeadline.go), which fails a body that
// stalls or trickles and never one that keeps arriving. IdleTimeout only reaps
// keep-alive connections between requests, so it is safe to set. The HTTP/2
// windows apply where HTTP/2 is negotiated (the HTTPS server).
func newServer(addr string, h http.Handler) *http.Server {
	srv := &http.Server{Addr: addr, Handler: serverGuard.Wrap(serverBodyDeadline.wrap(h)),
		ErrorLog:          serverErrorLog,
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          h2MaxStreams,
			MaxReceiveBufferPerConnection: h2ConnWindow,
			MaxReceiveBufferPerStream:     h2StreamWindow,
		}}
	serverGuard.AddServer(srv)
	return srv
}

// serverGuard refuses new requests on every server this binary starts while the
// machine cannot afford them (api.LoadGuard).
var serverGuard = api.NewLoadGuard(api.ReadMemory)

// serverRun pairs a server with its (blocking) serve call.
type serverRun struct {
	srv   *http.Server
	serve func() error
}

// shutdownGrace is how long each server's graceful Shutdown may wait for
// the requests still running.
const shutdownGrace = 5 * time.Second

// serveUntilShutdown runs the servers and, when ctx is canceled (SIGINT/
// SIGTERM), drains the parked long-polls and gives each server a short
// graceful Shutdown. The grace (shutdownGrace) is not the watch timeout:
// long-polls are woken by drain, resumable uploads pick up where they were
// cut, and holding the listener longer is downtime for everyone during an
// update. A serve error before that is fatal.
func serveUntilShutdown(ctx context.Context, drain func(), servers ...serverRun) {
	errc := make(chan error, len(servers))
	for _, s := range servers {
		go func() { errc <- s.serve() }()
	}
	select {
	case err := <-errc:
		log.Fatal(err)
	case <-ctx.Done():
	}
	log.Print("shutting down")
	drain()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	var wg sync.WaitGroup
	for _, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.srv.Shutdown(shutdownCtx)
		}()
	}
	wg.Wait()
}

// diskReservePercent reads HYPERDROP_DISK_RESERVE: unset, the flat 1 GiB
// reserve (sharefs.FlatReserve); otherwise a percentage of the disk from 0
// (no reserve, uploads still admitted against the free space) to 90.
func diskReservePercent(v string) (int, error) {
	if v == "" {
		return sharefs.FlatReserve, nil
	}
	pct, err := strconv.Atoi(v)
	if err != nil || pct < 0 || pct > 90 {
		return 0, fmt.Errorf("invalid value %q (want 0-90)", v)
	}
	return pct, nil
}

// bootPublishes settles the commit journals the boot pass found. The
// database spells paths as the volume does before the first journal is
// judged: a commit's rows and a later upload's are spelled that way, so on
// a volume that folds case only a spelled lookup finds them. api.NewServer
// sets the same answer (b.FS.SamePath) when it builds the handler.
func bootPublishes(db *metadb.DB, store *sharefs.FS) (finished, reopened int, err error) {
	if store.FoldsCase() {
		db.SetFoldCase(store.SamePath)
	}
	return housekeep.FinishPublishes(db, store)
}
