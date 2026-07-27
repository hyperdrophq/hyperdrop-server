// hyperdrop-server: minimal self-hosted file share server.
//
// TLS modes:
//   - HYPERDROP_IP set to a public IPv4: HTTPS on :443 with automatic
//     short-lived (160 h) Let's Encrypt IP certificates; :80 serves the ACME
//     HTTP-01 challenge, /api/health, and a redirect to https.
//   - otherwise: plain HTTP on HYPERDROP_HTTP_ADDR (default :80) — private/
//     LAN installs, or behind a TLS-terminating proxy.
//
// Storage: self-hosted server — file-based user accounts (login-minted
// bearer tokens; admin bootstrapped from HYPERDROP_ADMIN_PASSWORD), shares
// on the local filesystem (HYPERDROP_DATA).
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/caddyserver/certmagic"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/migrate"
	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
)

const version = "1.1.0"

// tlsSubject returns the certificate subject to manage — a public IPv4 from
// HYPERDROP_IP — or empty for plain HTTP. The ACME profile is always the
// short-lived one; IP certificates require it.
func tlsSubject(ip string) string {
	if isPublicIPv4(ip) {
		return ip
	}
	return ""
}

// isPublicIPv4 reports whether s is an IPv4 literal eligible for a public
// ACME certificate. IPv6 is deliberately not accepted yet.
func isPublicIPv4(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	// Ranges the stdlib predicates miss: 0.0.0.0/8 (this-network), class E
	// 240.0.0.0/4 incl. broadcast, and CGNAT 100.64.0.0/10. Keep in agreement
	// with the client-side PublicIPv4.isPublic (HyperDropProvision).
	v4 := ip.To4()
	if v4[0] == 0 || v4[0] >= 240 {
		return false
	}
	cgnat := net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}
	return !cgnat.Contains(ip)
}

// runCheckSchema powers the `checkschema` subcommand. Exit codes:
//
//	0 — this binary can load the data (stamp <= currentSchema, or fresh)
//	3 — data is newer than this binary knows (the client app is out of date)
//	1 — the data dir could not be read
func runCheckSchema(dataDir string) int {
	st, err := store.New(dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "checkschema: opening store at %s: %v\n", dataDir, err)
		return 1
	}
	if err := st.CheckSchema(); err != nil {
		fmt.Fprintf(os.Stderr, "checkschema: %v\n", err)
		if errors.Is(err, store.ErrSchemaTooNew) {
			return 3
		}
		return 1
	}
	return 0
}

func main() {
	// checkschema: a read-only pre-flight the provisioner runs against the
	// data volume BEFORE replacing the running container, so a downgrade is
	// refused while the old server is still serving. Exits without serving.
	if len(os.Args) > 1 && os.Args[1] == "checkschema" {
		os.Exit(runCheckSchema(envOr("HYPERDROP_DATA", "/data")))
	}

	// SIGINT/SIGTERM (docker stop) trigger a graceful shutdown instead of
	// truncating in-flight transfers.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dataDir := envOr("HYPERDROP_DATA", "/data")
	publicIP := os.Getenv("HYPERDROP_IP")
	httpAddr := envOr("HYPERDROP_HTTP_ADDR", ":80")
	subject := tlsSubject(publicIP)

	st, err := store.New(dataDir)
	if err != nil {
		log.Fatalf("opening store at %s: %v", dataDir, err)
	}
	// Users live on the data volume next to the shares they own. The admin
	// account is bootstrapped from HYPERDROP_ADMIN_PASSWORD on first boot;
	// once it exists the env value is ignored (password changes win).
	um, err := users.Load(filepath.Join(dataDir, "users"))
	if err != nil {
		log.Fatalf("loading users: %v", err)
	}
	if err := um.EnsureAdmin(os.Getenv("HYPERDROP_ADMIN_PASSWORD")); err != nil {
		log.Fatalf("admin bootstrap: %v", err)
	}
	// A source that crashed mid-cutover must come back REFUSING writes: DNS may
	// already point at its replacement, and a write accepted here would be
	// silently lost. Reads are unaffected, so links keep working.
	if ms, _ := migrate.LoadState(filepath.Join(dataDir, "migration.json")); ms.ReadOnly {
		st.SetReadOnly(true)
		log.Printf("migration state: read-only restored (phase %s)", ms.Phase)
	}
	st.ReservePercent = 10
	if v := os.Getenv("HYPERDROP_DISK_RESERVE"); v != "" {
		pct, err := strconv.Atoi(v)
		if err != nil || pct < 0 || pct > 90 {
			log.Fatalf("HYPERDROP_DISK_RESERVE: invalid value %q (want 0-90)", v)
		}
		st.ReservePercent = pct
	}

	housekeep := func() {
		if n := st.SweepReservations(); n > 0 {
			log.Printf("reservation sweep: dropped %d idle hold(s)", n)
		}
		if n, err := st.DeleteExpired(); err != nil {
			log.Printf("expiry sweep: %v", err)
		} else if n > 0 {
			log.Printf("expiry sweep: removed %d expired share(s)", n)
		}
		if n, err := st.SweepEmpty(time.Hour); err != nil {
			log.Printf("empty sweep: %v", err)
		} else if n > 0 {
			log.Printf("empty sweep: removed %d abandoned share(s)", n)
		}
		if n, err := st.GCBlobs(); err != nil {
			log.Printf("blob gc: %v", err)
		} else if n > 0 {
			log.Printf("blob gc: removed %d orphaned blob(s)", n)
		}
	}
	if err := st.Migrate(); err != nil {
		log.Fatalf("data migration: %v", err)
	}
	if err := st.BuildOwnerIndex(); err != nil {
		log.Fatalf("building owner usage index: %v", err)
	}
	housekeep()
	go func() {
		for range time.Tick(5 * time.Minute) {
			housekeep()
		}
	}()

	// Custom domain: persisted in the data volume, configurable at runtime
	// via PUT /api/domain. In TLS mode its certificate is managed alongside
	// the IP certificate; in plain-HTTP mode setting one is refused.
	dom, err := domain.Load(filepath.Join(dataDir, "domain"), subject)
	if err != nil {
		log.Fatalf("reading domain state: %v", err)
	}

	mux := api.NewWithMigration(st, um, version, dom, dataDir)

	if subject == "" {
		if publicIP != "" {
			log.Printf("HYPERDROP_IP=%q is not a public IPv4 — serving plain HTTP", publicIP)
		}
		log.Printf("hyperdrop-server %s serving HTTP on %s", version, httpAddr)
		srv := newServer(httpAddr, mux)
		serveUntilShutdown(ctx, serverRun{srv, srv.ListenAndServe})
		return
	}

	certmagic.Default.Storage = &certmagic.FileStorage{Path: filepath.Join(dataDir, "certmagic")}
	certmagic.DefaultACME.Agreed = true
	certmagic.DefaultACME.Email = os.Getenv("HYPERDROP_ACME_EMAIL")
	certmagic.DefaultACME.Profile = "shortlived"
	if ca := os.Getenv("HYPERDROP_ACME_CA"); ca != "" {
		certmagic.DefaultACME.CA = ca
	}
	// Test hook: trust a private ACME CA's TLS cert (e.g. Pebble). PEM content.
	if pem := os.Getenv("HYPERDROP_ACME_CA_CERT"); pem != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(pem)) {
			log.Fatal("HYPERDROP_ACME_CA_CERT: invalid PEM")
		}
		certmagic.DefaultACME.TrustedRoots = pool
	}
	magic := certmagic.NewDefault()
	// IP-address URLs send no SNI (SNI forbids IP literals), and behind
	// Docker NAT the connection's local address is the container IP, so
	// certificate selection by local addr can never match. Serve the managed
	// subject's certificate whenever the ClientHello carries no server name.
	magic.DefaultServerName = subject
	acme := certmagic.NewACMEIssuer(magic, certmagic.DefaultACME)
	magic.Issuers = []certmagic.Issuer{acme}

	// Async so a transient ACME/network outage doesn't crash-loop the
	// container; issuance retries in the background while :80 stays up.
	subjects := []string{subject}
	if d := dom.Current(); d != "" {
		subjects = append(subjects, d)
	}
	if err := magic.ManageAsync(context.Background(), subjects); err != nil {
		log.Fatalf("certmagic manage %v: %v", subjects, err)
	}
	dom.Manage = func(d string) error {
		return magic.ManageAsync(context.Background(), []string{d})
	}

	// :80 — ACME challenge + health + redirect to https.
	httpMux := http.NewServeMux()
	httpMux.Handle("GET /api/health", mux) // the api handler's open health route
	httpMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Host-aware: requests for the managed custom domain redirect to
		// it; everything else (IP, stale domains) goes to the IP subject.
		target := subject
		host := r.Host
		if h, _, err := net.SplitHostPort(r.Host); err == nil {
			host = h
		}
		if dom.IsCurrent(host) {
			target = dom.Current()
		}
		http.Redirect(w, r, "https://"+target+r.URL.RequestURI(), http.StatusPermanentRedirect)
	})
	httpSrv := newServer(":80", acme.HTTPChallengeHandler(httpMux))

	tlsConfig := magic.TLSConfig()
	tlsConfig.NextProtos = append([]string{"h2", "http/1.1"}, tlsConfig.NextProtos...)
	ln, err := tls.Listen("tcp", ":443", tlsConfig)
	if err != nil {
		log.Fatalf("listen :443: %v", err)
	}
	log.Printf("hyperdrop-server %s serving HTTPS for %s", version, subject)
	tlsSrv := newServer("", mux)
	serveUntilShutdown(ctx,
		serverRun{httpSrv, httpSrv.ListenAndServe},
		serverRun{tlsSrv, func() error { return tlsSrv.Serve(ln) }})
}

// newServer applies sane header timeouts while leaving body reads unlimited —
// uploads and downloads can legitimately run for many minutes. IdleTimeout
// only reaps keep-alive connections between requests, so it is safe to set.
func newServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h,
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
}

// serverRun pairs a server with its (blocking) serve call.
type serverRun struct {
	srv   *http.Server
	serve func() error
}

// serveUntilShutdown runs the servers and, when ctx is canceled (SIGINT/
// SIGTERM), gives each a 30 s graceful Shutdown so in-flight transfers can
// finish. A serve error before that is fatal, as before.
func serveUntilShutdown(ctx context.Context, servers ...serverRun) {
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
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
