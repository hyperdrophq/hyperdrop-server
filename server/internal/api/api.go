// Package api wires the HyperDrop server's HTTP routes: the /api surface
// used by client apps (login-minted per-user bearer tokens) and the public
// drop routes. Self-hosted VPS only — filesystem store, file-based users.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/dropfs"
	"hyperdrop/server/internal/dropid"
	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/livedrop"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/migrate"
	"hyperdrop/server/internal/mimetype"
	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
)

type handler struct {
	// db holds the rows, fs the bytes, roots the server folders a linked
	// drop may point at (nil disables linked drops).
	db      *metadb.DB
	fs      *dropfs.FS
	roots   *linked.Roots
	st      *store.Store
	um      *users.Manager
	version string
	dom     *domain.Manager
	// ddns drives the free-name heartbeat; nil on a server built without it.
	ddns *ddns.Updater
	// limits are the throttles. Grouped because they are one concern read from
	// three different files, and because keeping them adjacent is what makes
	// the separate-instances rule visible.
	limits rateLimits
	// mig is the server-to-server migration surface and the state only it
	// touches (see migration.go).
	mig migration
	// dep is where this server is installed: the paths and names that come
	// from the box. Held as the struct it arrived in, so the fields cannot
	// drift apart from Deployment's.
	dep Deployment
	// dl counts the byte-serving requests in flight per drop, so an owner
	// about to change a drop can be told someone is pulling it right now.
	dl *downloads
	// speedTestBusy holds the one upload-probe slot (speedtest.go): two
	// probes at once would measure each other.
	speedTestBusy atomic.Bool
	// watch is the long-poll surface behind the app's live drop list: what
	// woke, what changed, and how many connections one account may park. Four
	// fields that only ever move together, and only watch.go and
	// dropschanges.go read them.
	watch watchState
	// liveDropReg holds relay-only drops (server/internal/livedrop): visibleDrop
	// falls back to it, so a live drop answers every public route with no
	// second implementation. liveDropPollPark overrides the 20 s job-poll park
	// in tests.
	liveDropReg      *livedrop.Registry
	liveDropPollPark time.Duration
	// hevc remembers where each movie's `hev1` sample entries are, so the
	// public view route scans a header once rather than per visitor.
	hevc hevcCache
	// claims holds the catch uploads in flight, so a second sender's
	// colliding name is renamed rather than overwriting the first
	// (catchclaims.go).
	claims *catchClaims
}

// New returns the HTTP handler over b: the rows, the bytes and the server
// folders every route reads and writes.
func New(b Backend, version string, dom *domain.Manager, upd *ddns.Updater) http.Handler {
	return newHandler(b, version, dom, upd).routes()
}

// NewWithMigration is New plus the server-to-server migration surface, which
// needs the data dir for its session and state files.
// updateDir is where POST /api/server/update stages a replacement binary for
// the root-owned installer unit. Empty disables the route and makes
// /api/health report no updateOverAPI, which is what a server provisioned
// before the installer existed must say.
// channel names the install manager that owns the binary ("synology" =
// Package Center); empty on a normal VPS install.
// localPort is the HTTPS listen port for /api/local-addresses candidates;
// empty (plain-HTTP mode) reports none.
// Server is the api surface plus Drain, the shutdown hook: main calls it on
// SIGTERM so parked long-polls release before the graceful Shutdown starts,
// instead of holding the old process open for the watch timeout.
type Server struct {
	http.Handler
	h *handler
	// drainOnce keeps Drain idempotent: the drain channel is closed once,
	// and a second SIGTERM must not panic on a closed channel.
	drainOnce sync.Once
}

// Drain releases every parked long-poll (the drop watch and the stream job
// polls) and makes later ones answer immediately.
func (s *Server) Drain() {
	s.drainOnce.Do(func() { close(s.h.watch.drain) })
	s.h.liveDropReg.Drain()
}

// Deployment is where this server is INSTALLED, as distinct from what it
// serves: the paths and names that come from the box rather than from a
// request.
//
// A struct rather than four adjacent string parameters, which is what these
// were. `NewWithMigration(st, um, version, dom, upd, dataDir, updateDir,
// channel, localPort)` accepts any permutation of the last four, and a
// transposed pair is a server that stages its update in the wrong place and
// reports the wrong install manager, with nothing anywhere to say so. Named
// fields cannot be swapped silently.
type Deployment struct {
	// DataDir is where the migration state and session files live, and the
	// root of the CertMagic storage a cutover copies.
	DataDir string
	// UpdateDir is where POST /api/server/update writes the binary a
	// root-owned systemd path unit then installs. Empty disables the route and
	// makes /api/health report no updateOverAPI, which is what a server
	// installed before that unit existed must say.
	UpdateDir string
	// Channel names the install manager that owns the binary ("synology" =
	// Package Center). Clients read it from /api/health to route "update this
	// server" at the manager instead of the API self-update. Empty on a normal
	// VPS install.
	Channel string
	// LocalPort is the HTTPS listen port /api/local-addresses joins onto the
	// server's private addresses; empty in plain-HTTP mode, which reports no
	// candidates.
	LocalPort string
	// Platform names the package family that must receive an update. The DSM
	// package exports dsm7; ordinary VPS installs leave it empty.
	// Non-secret and public beside arch: together they select the exact SPK.
	// Defaults from HYPERDROP_PLATFORM when the caller leaves it blank, which
	// is how the DSM package sets it.
	Platform string
}

func NewWithMigration(b Backend, version string, dom *domain.Manager, upd *ddns.Updater, dep Deployment) *Server {
	h := newHandler(b, version, dom, upd)
	if dep.Platform == "" {
		dep.Platform = os.Getenv("HYPERDROP_PLATFORM")
	}
	h.dep = dep
	h.mig = migration{
		db: b.DB, fs: b.FS, st: h.st, um: h.um, dom: dom, ddns: upd, version: version, dep: dep,
		sessions: migrate.NewSessionStore(filepath.Join(dep.DataDir, "migrate-session.json")),
	}
	// A destination that restarted mid-import must not let its sweepers resume
	// before the migration finishes: they would eat the half-imported drops.
	if _, open := h.mig.sessions.Current(); open {
		b.FS.SetImporting(true)
	}
	return &Server{Handler: h.routes(), h: h}
}

// legacyRoot is the one throwaway directory this process puts every legacy
// backend under, made on first use. A server makes a single handler, so this
// is one directory either way; a test binary makes hundreds, and one root to
// remove is the difference between a tidy temp directory and hundreds of
// stray trees. legacyRootDir names it for the test binary's own cleanup.
var legacyRootDir string

var legacyRoot = sync.OnceValue(func() string {
	dir, err := os.MkdirTemp("", "hyperdrop-legacy-*")
	if err != nil {
		panic(err)
	}
	legacyRootDir = dir
	return dir
})

// legacyBackend builds the store and users manager the unconverted routes
// still call, in a throwaway directory of its own so two handlers never share
// an account or a drop. Removed with the last of those routes.
func legacyBackend() (*store.Store, *users.Manager) {
	dir, err := os.MkdirTemp(legacyRoot(), "backend-*")
	if err != nil {
		panic(err)
	}
	st, err := store.New(dir)
	if err != nil {
		panic(err)
	}
	um, err := users.Load(filepath.Join(dir, "users"))
	if err != nil {
		panic(err)
	}
	return st, um
}

func newHandler(b Backend, version string, dom *domain.Manager, upd *ddns.Updater) *handler {
	if upd != nil && dom != nil {
		upd.Connected = dom.Adopt
	}
	// A live drop and a stored drop mint IDs from the same dropid.NewID
	// keyspace. A collision (astronomically unlikely at ~58 bits of entropy,
	// but not impossible) would make the live drop unreachable forever:
	// visibleView checks the database FIRST, so the id would always resolve
	// to the pre-existing stored drop and the relay registry's own copy would
	// never be consulted. newLiveDropID loops past any id the database
	// already holds; see its doc comment (livedropapi.go) for the testable
	// shape.
	liveDropIDExists := func(id string) bool {
		_, err := b.DB.Drop(id)
		return err == nil
	}
	st, um := legacyBackend()
	h := &handler{db: b.DB, fs: b.FS, roots: b.Roots, st: st, um: um,
		version: version, dom: dom, ddns: upd,
		limits: rateLimits{
			pw: newPWLimiter(), login: newPWLimiter(), create: newCreateLimiter(),
		},
		dl: newDownloads(),
		watch: watchState{
			watchSem: newFairSem(watchMaxTotal, watchMaxPerOwner),
			drain:    make(chan struct{}),
		},
		claims: newCatchClaims(),
		liveDropReg: livedrop.NewRegistry(livedrop.Config{
			Grace: liveDropGraceFromEnv(), NewID: newLiveDropID(dropid.NewID, liveDropIDExists),
			NewSlug: dropid.NewSlug,
		}),
	}
	if upd != nil {
		upd.ServerID = b.FS.ServerID
		upd.Enabled = func() bool { return !b.FS.Importing() && !b.FS.ReadOnly() }
	}
	return h
}

func (h *handler) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", h.health)
	mux.HandleFunc("GET /.well-known/hyperdrop-names", h.namesEnrollmentChallenge)
	mux.HandleFunc("POST /api/auth/login", h.login)
	mux.Handle("DELETE /api/auth/token", h.auth(h.logout))
	mux.Handle("GET /api/me", h.read(h.me))
	// Device-token management, self-scope only: tokens never expire, so
	// "sign out the lost laptop" must exist without nuking every device the
	// way a password change does. Literal segment before the {id} wildcard,
	// same ServeMux rule as /api/drops/watch. The revoke is wrapped in
	// refuseReadOnly like the password change: a revocation accepted during
	// a migration freeze would be silently undone by the cutover's account
	// re-sync, and a revocation that comes back is worse than a 409.
	// The LAN-shortcut discovery source: any signed-in account (guests
	// upload too), never the open health route (LAN topology stays off the
	// unauthenticated surface).
	mux.Handle("GET /api/local-addresses", h.auth(h.localAddresses))
	mux.Handle("GET /api/me/tokens", h.read(h.listMyTokens))
	mux.Handle("DELETE /api/me/tokens/{id}", h.write(h.revokeMyToken))
	mux.Handle("PATCH /api/me/password", h.write(h.changeOwnPassword))
	// Optional TOTP second factor, self-scope. Every mutating one is wrapped
	// in refuseReadOnly for the password change's reason: a factor enabled
	// during a migration freeze would be undone by the cutover's account
	// re-sync, and protection that silently comes back off is worse than a
	// 409. The literal /confirm and /recovery segments sit under the same
	// /api/me/totp path with distinct methods, so no wildcard is involved.
	mux.Handle("GET /api/me/totp", h.read(h.totpStatus))
	mux.Handle("POST /api/me/totp", h.write(h.totpStart))
	mux.Handle("POST /api/me/totp/confirm", h.write(h.totpConfirm))
	mux.Handle("DELETE /api/me/totp", h.write(h.totpDisable))
	mux.Handle("POST /api/me/totp/recovery", h.write(h.totpRecovery))
	mux.Handle("DELETE /api/users/{name}/totp", h.adminWrite(h.adminResetTOTP))
	// Replacing the server's own binary. Admin, and step-up authenticated
	// inside the handler (password + a second factor), because it grants root
	// on the box and a bearer token alone must not.
	mux.Handle("POST /api/server/update", h.adminWrite(h.updateServer))
	mux.Handle("POST /api/drops", h.write(h.createDrop))
	mux.Handle("GET /api/drops", h.read(h.listDrops))
	// A literal segment, so ServeMux prefers it over the {id} wildcard below
	// regardless of registration order (pinned by a test).
	mux.Handle("GET /api/drops/watch", h.auth(h.watchDrops))
	mux.Handle("GET /api/drops/changes", h.read(h.dropChanges))
	// Literal segments, same ServeMux rule as /watch: POST /api/drops/{id}
	// does not exist, but a future one must not swallow these.
	mux.Handle("POST /api/drops/delete", h.write(h.deleteDrops))
	mux.Handle("POST /api/drops/edit", h.write(h.editDrops))
	mux.Handle("GET /api/drops/{id}", h.read(h.getDrop))
	mux.Handle("GET /api/sources", h.read(h.listSources))
	mux.Handle("GET /api/sources/browse", h.read(h.browseSource))
	mux.Handle("GET /api/sources/file", h.read(h.serveSource))
	// Backup is a READ and deliberately not refuseReadOnly-wrapped: a source
	// frozen for cutover is exactly a box someone still wants a backup of.
	mux.Handle("GET /api/backup", h.auth(h.backupArchive))
	// Restore mutates and follows the normal write gates. The missing-blobs
	// probe is a read and stays answerable while frozen.
	mux.Handle("POST /api/restore/preflight", h.write(h.restorePreflight))
	mux.Handle("POST /api/restore/blobs/missing", h.auth(h.restoreBlobsMissing))
	mux.Handle("PUT /api/restore/blobs/{hash}", h.write(h.restorePutBlob))
	mux.Handle("PUT /api/restore/drops/{id}", h.write(h.restorePutDrop))
	mux.Handle("PUT /api/restore/drops/{id}/sidecars", h.write(h.restorePutSidecars))
	mux.Handle("PUT /api/drops/{id}/files/{path...}", h.write(h.uploadFile))
	mux.Handle("DELETE /api/drops/{id}/files/{path...}", h.write(h.deleteFile))
	mux.Handle("POST /api/drops/{id}/move", h.write(h.moveFile))
	mux.Handle("POST /api/drops/{id}/folders", h.write(h.createFolder))
	mux.Handle("DELETE /api/drops/{id}/folders/{path...}", h.write(h.deleteFolder))
	mux.Handle("POST /api/drops/{id}/batch", h.write(h.uploadBatch))
	mux.Handle("PUT /api/drops/{id}/poster", h.write(h.setPoster))
	// A media drop's gallery sidecars. Neither is a file entry, so both
	// carry their own size cap and neither touches the quota.
	mux.Handle("POST /api/drops/{id}/thumbs", h.write(h.setThumbBatch))
	mux.Handle("PUT /api/drops/{id}/thumbs/{slug}", h.write(h.setThumb))
	mux.Handle("PUT /api/drops/{id}/gallery", h.write(h.setGallery))
	mux.Handle("GET /api/downloads", h.auth(h.dropDownloads))
	mux.Handle("GET /api/drops/{id}/poster", h.auth(h.posterForOwner))
	mux.Handle("GET /api/drops/{id}/uploads/{path...}", h.auth(h.uploadStatus))
	mux.Handle("PATCH /api/drops/{id}", h.write(h.updateDrop))
	mux.Handle("DELETE /api/drops/{id}", h.write(h.deleteDrop))
	// Live Drops (server/internal/livedrop): relay-only, nothing lands on disk.
	// Creation is wrapped in refuseReadOnly like every other drop mint: a
	// migrating source must not hand out links about to move. The job routes
	// and DELETE are NOT wrapped: an in-flight live drop keeps serving (and
	// can still be stopped) while the source is frozen for cutover.
	mux.Handle("POST /api/live-drop", h.write(h.createLiveDrop))
	mux.Handle("GET /api/live-drop/{id}/jobs", h.auth(h.liveDropPollJobs))
	mux.Handle("POST /api/live-drop/jobs/{job}", h.auth(h.liveDropSendJob))
	mux.Handle("POST /api/live-drop/jobs/{job}/error", h.auth(h.liveDropFailJob))
	mux.Handle("PATCH /api/live-drop/{id}", h.write(h.patchLiveDrop))
	mux.Handle("DELETE /api/live-drop/{id}", h.auth(h.deleteLiveDrop))
	mux.Handle("GET /api/users", h.adminRead(h.listUsers))
	mux.Handle("POST /api/users", h.adminWrite(h.createUser))
	mux.Handle("GET /api/users/{name}", h.admin(h.getUser))
	mux.Handle("PATCH /api/users/{name}", h.adminWrite(h.updateUser))
	mux.Handle("DELETE /api/users/{name}", h.adminWrite(h.deleteUser))
	mux.Handle("GET /api/usage", h.admin(h.usage))
	// The upload speed probe counts and discards its body, so it is neither
	// admin-only (guests upload too) nor refused in read-only mode.
	mux.Handle("POST /api/speedtest", h.auth(h.speedTest))
	mux.Handle("GET /api/domain", h.admin(h.getDomain))
	mux.Handle("PUT /api/domain", h.adminWrite(h.putDomain))
	mux.Handle("GET /api/ddns", h.admin(h.getDDNS))
	mux.Handle("GET /api/connectivity", h.admin(h.getConnectivity))
	mux.Handle("PUT /api/connectivity", h.adminWrite(h.putConnectivity))
	mux.Handle("POST /api/connectivity/check", h.adminWrite(h.checkConnectivity))
	mux.Handle("GET /api/ddns/available", h.admin(h.availableDDNS))
	mux.Handle("PUT /api/ddns", h.adminWrite(h.putDDNS))
	mux.Handle("DELETE /api/ddns", h.adminWrite(h.deleteDDNS))
	// Source-side migration control. NOT wrapped in refuseReadOnly: the
	// migration must keep working while the source is frozen.
	mux.Handle("POST /api/migrate", h.admin(h.mig.migrateStart))
	mux.Handle("GET /api/migrate", h.admin(h.mig.migrateStatus))
	mux.Handle("DELETE /api/migrate", h.admin(h.mig.migrateCancel))
	mux.Handle("POST /api/migrate/cutover", h.admin(h.mig.migrateCutover))
	mux.Handle("POST /api/migrate/rollback", h.admin(h.mig.migrateRollback))
	mux.Handle("POST /api/migrate/finish", h.admin(h.mig.migrateFinish))
	mux.Handle("POST /api/migrate/probe", h.admin(h.mig.migrateProbe))
	// Server-to-server migration. The import routes take the session token
	// minted by the handshake, not a device token — see migrate.Session.
	mux.Handle("POST /api/migrate/session", h.admin(h.mig.migrateOpenSession))
	mux.Handle("POST /api/migrate/blobs/missing", h.mig.migrateAuth(h.mig.migrateBlobsMissing))
	mux.Handle("PUT /api/migrate/blobs/{hash}", h.mig.migrateAuth(h.mig.migratePutBlob))
	mux.Handle("PUT /api/migrate/drops/{id}", h.mig.migrateAuth(h.mig.migratePutDrop))
	mux.Handle("PUT /api/migrate/drops/{id}/sidecars", h.mig.migrateAuth(h.mig.migratePutSidecars))
	mux.Handle("DELETE /api/migrate/drops/{id}", h.mig.migrateAuth(h.mig.migrateDeleteDrop))
	mux.Handle("PUT /api/migrate/users", h.mig.migrateAuth(h.mig.migratePutUsers))
	mux.Handle("PUT /api/migrate/identity", h.mig.migrateAuth(h.mig.migratePutIdentity))
	mux.Handle("POST /api/migrate/finalize", h.mig.migrateAuth(h.mig.migrateFinalize))
	mux.Handle("GET /api/migrate/state", h.mig.migrateAuth(h.mig.migrateState))
	// Public routes are spelled as words. The prefix is a couple of characters
	// against a link whose UUIDv4 slug is 36, so the abbreviation bought
	// nothing and cost every recipient a guess. Every one of these is
	// classified in origincoverage_test.go: adding one here owes an entry
	// there, or it serves from whichever origin the prefix happens to match.
	mux.HandleFunc("GET /favicon.ico", serveIcon(iconICO, "image/x-icon"))
	mux.HandleFunc("GET /icon.svg", serveIcon(iconSVG, "image/svg+xml"))
	mux.HandleFunc("GET /card.png", h.ogImage)
	mux.HandleFunc("GET /card-video.png", h.ogVideoImage)
	mux.HandleFunc("GET /card/{id}/poster.jpg", h.posterImage)
	mux.HandleFunc("GET /drop/{id}", compressText(h.brandedNotFound(h.dropPage)))
	mux.HandleFunc("GET /drop/{id}/status", compressText(h.dropStatus))
	mux.HandleFunc("GET /thumb/{id}/{slug}", h.thumbImage)
	mux.HandleFunc("GET /view/{id}/{path...}", h.brandedNotFound(h.viewFile))
	mux.HandleFunc("GET /site/{id}", h.brandedNotFound(h.siteRoot))
	mux.HandleFunc("GET /site/{id}/{path...}", h.brandedNotFound(h.siteFile))
	mux.HandleFunc("GET /download/{id}/{path...}", h.brandedNotFound(h.downloadFile))
	mux.HandleFunc("GET /zip/{id}", h.brandedNotFound(h.zipDrop))
	mux.HandleFunc("POST /unlock/{id}", h.brandedNotFound(h.passwordSubmit))
	// The catch surface: the upload page and the one ANONYMOUS
	// write path the server has. The PUT wears the same write gates as
	// every authed write; auth itself is the request id plus the password
	// cookie when the request is protected.
	mux.HandleFunc("GET /catch/{id}", compressText(h.brandedNotFound(h.catchPage)))
	mux.HandleFunc("PUT /catch/{id}/files/{name}", h.anonWrite(h.catchUpload))
	// The browser-facing fallback. The root pattern is least specific, so every
	// route above keeps precedence while an unknown GET on either the free or
	// custom domain gets a real page instead of net/http's plain-text default.
	mux.HandleFunc("GET /", compressText(h.notFoundPage))
	// Payload bytes answer only on files.<domain>; pages and the API only on
	// <domain>. See origins.go for why that boundary is the fix and no
	// response header is.
	return originRouter(h.origins, noSniff(mux))
}

// origins is the hostname pair for the CURRENTLY configured domain.
func (h *handler) origins() Origins {
	if h.dom == nil {
		return Origins{}
	}
	return OriginsFor(h.dom.Current())
}

// noSniff stops a browser second-guessing a Content-Type. Without it a
// file uploaded as .txt (or a mislabelled .png) can be sniffed into HTML and
// executed, which routes around every decision made from the declared type.
func noSniff(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

// userKey carries the authenticated user through the request context.
type ctxKey int

const userKey ctxKey = 0

// reqUser returns the authenticated user an auth-wrapped handler runs as.
func reqUser(r *http.Request) metadb.User {
	u, _ := r.Context().Value(userKey).(metadb.User)
	return u
}

// auth resolves the bearer token to its user (401 unknown, 403 inactive)
// and stores it in the request context.
func (h *handler) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := h.db.UserByToken(bearerToken(r))
		switch {
		case errors.Is(err, metadb.ErrInactive):
			// Coded, because clients must tell THIS 403 apart from the admin
			// gate's and the TOTP flows': a long-poll host treats a disabled
			// account as permanent and stops respawning, and it must never do
			// that for a mere permission refusal.
			writeErrorCode(w, http.StatusForbidden, "account-disabled", "account is disabled or expired")
			return
		case err != nil:
			writeError(w, http.StatusUnauthorized, "invalid or missing token")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), userKey, u)))
	})
}

// admin guards an /api route for the admin role.
func (h *handler) admin(next http.HandlerFunc) http.Handler {
	return h.auth(func(w http.ResponseWriter, r *http.Request) {
		if !reqUser(r).IsAdmin() {
			writeError(w, http.StatusForbidden, "admin only")
			return
		}
		next(w, r)
	})
}

func bearerToken(r *http.Request) string {
	const prefix = "Bearer "
	got := r.Header.Get("Authorization")
	if len(got) > len(prefix) && got[:len(prefix)] == prefix {
		return got[len(prefix):]
	}
	return ""
}

func (h *handler) health(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{
		"status": "ok", "version": h.version, "serverID": h.st.ServerID(),
		// The architecture this binary was built for, so a client updating the
		// server over the API sends the matching build. It replaces the
		// `uname -m` probe the SSH path runs, and it is on the OPEN health
		// route because the client needs it before it has authenticated.
		// Non-secret: it is inferable from the binary anyone could fetch.
		"arch": runtime.GOARCH,
	}
	// Whether this server can be updated over its own API, which needs the
	// root-owned installer unit that provisioning drops in. A server installed
	// before that existed reports false, and the client keeps to SSH rather
	// than staging a binary nothing will ever pick up.
	if h.dep.UpdateDir != "" {
		out["updateOverAPI"] = true
	}
	// Who manages the installed binary. A Synology install is updated in
	// Package Center, so the client must not offer the API update even
	// though the version differs.
	if h.dep.Channel != "" {
		out["channel"] = h.dep.Channel
	}
	if h.dep.Platform == "dsm7" {
		out["platform"] = h.dep.Platform
	}
	// Whether this server has at least one folder a linked drop may point
	// at. The app shows its server picker only when this is true.
	if h.st.LinkedRoots().Enabled() {
		out["sources"] = true
	}
	// The domain this server serves, so a client whose registry entry holds a
	// bare IP can move its LINKS onto the name. Links are composed CLIENT-side
	// from that entry, so an entry created by joining over an IP hands out IP
	// links forever unless it can learn this.
	//
	// On the UNAUTHENTICATED route deliberately, unlike GET /api/domain, which
	// is admin-only: a guest who joined over an IP is exactly the client that
	// cannot read that route and most needs this. It discloses nothing, the TLS
	// certificate presents the same name to anyone who connects on 443, and
	// og:url embeds it in every unfurl.
	if d := h.advertisedDomain(); d != "" {
		out["domain"] = d
	}
	// The read-only freeze is the ONE thing that unmasks a migrated-away
	// source: the certificate and the serverID both deliberately survive a
	// migration, so a client's LAN-shortcut probe reads this to know the box
	// it can still reach is no longer where the server lives.
	if h.st.ReadOnly() {
		out["readOnly"] = true
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) usage(w http.ResponseWriter, r *http.Request) {
	sp, err := h.fs.Space()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	drops, bytes, err := h.db.Totals()
	if err != nil {
		writeDBError(w, err)
		return
	}
	out := map[string]any{
		"mode": "vps", "totalBytes": sp.Total, "usedBytes": sp.Used,
		"freeBytes": sp.Free, "hyperdropBytes": bytes,
		"reservePercent": h.fs.ReservePercent, "reserveBytes": sp.Reserve,
	}
	// Server health beyond disk: clients turn these into "your server
	// needs attention" warnings instead of looking broken.
	memTotal, memAvail, load1 := readSysinfo()
	if memTotal > 0 {
		out["memTotalBytes"] = memTotal
		out["memAvailableBytes"] = memAvail
		out["load1"] = load1
	}
	// The verdict is computed HERE, not in each client: the thresholds are a
	// property of the server's own limits (its disk reserve, the host's
	// memory), and three clients deriving them separately would drift.
	// Admin-only, like the rest of /api/usage - a guest reading how close the
	// box is to failing is a disclosure, not a feature.
	out["health"] = h.healthVerdict(sp, memTotal, memAvail)
	out["drops"] = map[string]any{"count": drops}
	writeJSON(w, http.StatusOK, out)
}

// dropOut is the sanitized drop view for API responses — passwordHash
// never appears here; hasPassword is the only signal a client gets.
type dropOut struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Owner appears only in responses to admin callers — a user's own
	// listing is always implicitly theirs.
	Owner       string     `json:"owner,omitempty"`
	Folder      bool       `json:"folder,omitempty"`
	Entry       string     `json:"entry,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	ModifiedAt  *time.Time `json:"modifiedAt,omitempty"`
	ExpiresAt   *time.Time `json:"expiresAt,omitempty"`
	HasPassword bool       `json:"hasPassword,omitempty"`
	// HasPoster reports a stored preview sidecar, so a client can fetch the
	// thumbnail without probing and 404ing per drop.
	HasPoster bool `json:"hasPoster,omitempty"`
	// Media marks a GALLERY: its public link opens the pictures instead of
	// the file listing. Unlike a catch it is NOT excluded from the
	// default listing, being an ordinary drop you hand out.
	Media bool `json:"media,omitempty"`
	// Listing forces the file listing on a drop of ONE file, which
	// /drop/{id} otherwise redirects straight to.
	Listing bool `json:"listing,omitempty"`
	// Catch marks a CATCH (a container strangers fill through the public
	// /catch/{id} page); Note, Closed and the caps travel with it. The default
	// listing excludes requests: clients ask for them with ?kind=catch.
	Catch    bool   `json:"catch,omitempty"`
	Note     string `json:"note,omitempty"`
	Closed   bool   `json:"closed,omitempty"`
	MaxBytes int64  `json:"maxBytes,omitempty"`
	MaxFiles int    `json:"maxFiles,omitempty"`
	// Source names the server folder a LINKED drop serves live; SourceMissing
	// says that folder cannot be read right now.
	Source        string `json:"source,omitempty"`
	SourceMissing bool   `json:"sourceMissing,omitempty"`
	// Sources is every source of a linked drop (one entry for a
	// one-source drop); with several, each file lists under its
	// source's base name.
	Sources []string `json:"sources,omitempty"`
	// Linked is what each source's filter does, keyed by source: whether
	// it is fixed to what it held when it was picked, and how many paths
	// it hides. Present only for sources that have a filter; the lists
	// themselves never travel (docs/linked-drops.md).
	Linked map[string]linked.SourceState `json:"linked,omitempty"`
	// Notify says whether arrivals announce themselves on the owner's
	// clients. A POINTER because it is present on catches only and
	// ALWAYS present there: a client must read a definite value rather than
	// infer one from an absent omitempty field.
	Notify *bool `json:"notify,omitempty"`
	// SeenAt is the owner's read watermark; absent until first set.
	SeenAt *time.Time `json:"seenAt,omitempty"`
	// Incoming lists a request's uploads IN FLIGHT (claimed name, staged
	// bytes, sender's declared total), so the owner watches an upload
	// happen rather than only its result. Authed reads fill it (getDrop,
	// the catch listing); it is never on any public surface.
	Incoming []incomingOut `json:"incoming,omitempty"`
	// Pending mirrors scheduled password/expiry changes — hashes stay
	// server-only, clients see only kind/when/set-vs-clear.
	Pending []pendingOut `json:"pending,omitempty"`
	Files   []fileOut    `json:"files"`
	// Folders are the drop's EXPLICIT folder records (an empty folder is
	// one); folders a file path implies are read off Files. Never
	// windowed: the store caps the list.
	Folders []string `json:"folders,omitempty"`
	// FileCount and TotalSize describe the WHOLE drop, always. Files may be
	// a window onto it in a listing, and then FilesTruncated says so: a
	// client showing "20,000 files" reads it from here, and one that needs
	// the paths fetches GET /api/drops/{id}, which is never capped.
	FileCount      int   `json:"fileCount"`
	FilesTruncated bool  `json:"filesTruncated,omitempty"`
	TotalSize      int64 `json:"totalSize"`
}

type pendingOut struct {
	Kind    string    `json:"kind"`
	ApplyAt time.Time `json:"applyAt"`
	Clear   bool      `json:"clear,omitempty"`
}

type incomingOut struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
	Total int64  `json:"total"`
	// By groups this upload with the rest of one sender's drop, so a client
	// can say "2 senders" and announce each one's drop once. Empty for a
	// sender that carried no visitor cookie.
	By string `json:"by,omitempty"`
}

// incomingFor maps a catch's in-flight uploads for the authed DTOs: the
// claimed names with each staged part measured. Best effort by nature (a
// racing commit reads 0 for one poll); nil for an ordinary drop so the
// field stays absent.
func (h *handler) incomingFor(v dropView) []incomingOut {
	if !v.Catch {
		return nil
	}
	out := h.claims.incoming(v.ID)
	for i := range out {
		if n, err := h.fs.PartSize(v.ID, out[i].Name); err == nil {
			out[i].Bytes = n
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// legacyIncomingFor maps a request's in-flight uploads for the authed DTOs;
// nil for an ordinary drop so the field stays absent.
func (h *handler) legacyIncomingFor(sh store.Drop) []incomingOut {
	if !sh.Catch {
		return nil
	}
	var out []incomingOut
	for _, f := range h.st.IncomingCatch(sh.ID) {
		out = append(out, incomingOut{Name: f.Name, Bytes: f.Bytes, Total: f.Total, By: f.By})
	}
	return out
}

// fileOut is a FileEntry as API responses show it — the stored mime stays
// internal; clients get the derived viewable verdict instead.
type fileOut struct {
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	Slug     string `json:"slug"`
	SHA256   string `json:"sha256,omitempty"`
	Viewable bool   `json:"viewable"`
	// Pending: declared in the creation manifest, bytes not yet uploaded.
	// (Distinct from the drop-level pending scheduled-actions array.)
	Pending bool `json:"pending,omitempty"`
	// Linked: comes from the live walk of one of the drop's sources; no
	// upload, no quota, no delete.
	Linked bool `json:"linked,omitempty"`
	// CommittedAt is when the bytes landed — the Finder mount's Date
	// Modified. Absent on a pending entry and on anything committed before
	// the field existed.
	CommittedAt *time.Time `json:"committedAt,omitempty"`
	AddedAt     *time.Time `json:"addedAt,omitempty"`
	// UploadedBy groups a received file with the rest of one sender's drop.
	// Filled on CATCHES only, by toDropOut: an owner's own upload
	// session is theirs and has no business on the wire.
	UploadedBy string `json:"uploadedBy,omitempty"`
	// HasThumb says a gallery tile (thumbs/<slug>.jpg) stands for this file
	// and is at least as new as the file: the client derives tiles and
	// needs to know which files still want one, without reading the drop
	// back. Filled by resolvedRow on a MEDIA drop's owner view only; public
	// pages read the tiles themselves.
	HasThumb bool `json:"hasThumb,omitempty"`
}

func toFileOut(f fileView) fileOut {
	// A file gets its type when its bytes land, so an entry still waiting
	// for them is judged by its name: a client laying out a drop mid-upload
	// needs to know which entries it will be able to open.
	mime := f.Mime
	if mime == "" && f.Pending {
		mime = mimetype.ByName(path.Base(f.Path))
	}
	return fileOut{Path: f.Path, Size: f.Size, Slug: f.Slug, SHA256: f.SHA256,
		Viewable: mimetype.Viewable(mime), Pending: f.Pending, Linked: f.Linked,
		CommittedAt: f.CommittedAt, AddedAt: f.AddedAt}
}

func legacyFileOut(f store.FileEntry) fileOut {
	return fileOut{Path: f.Path, Size: f.Size, Slug: f.Slug, SHA256: f.SHA256,
		Viewable: mimetype.Viewable(f.Mime), Pending: f.Pending, Linked: f.Linked,
		CommittedAt: f.CommittedAt, AddedAt: f.AddedAt}
}

// resolvedRow is a drop as the authed read routes answer it: the sanitized
// DTO plus the two per-row file-layer lookups toDropOut deliberately leaves
// out so it stays a pure mapper. HasPoster costs one os.Stat per row,
// bounded by the caller's page limit.
func (h *handler) resolvedRow(v dropView, withOwner bool) dropOut {
	so := toDropOut(v, withOwner)
	so.HasPoster = h.fs.HasPoster(v.ID)
	so.Incoming = h.incomingFor(v)
	if v.Media {
		// One directory read per drop view, never per file, the way the
		// gallery page reads its tiles.
		if tiles, err := h.fs.ThumbTimes(v.ID); err == nil {
			for i := range so.Files {
				so.Files[i].HasThumb = thumbCurrent(v.Files[i], tiles)
			}
		}
	}
	return so
}

func (h *handler) legacyResolvedRow(sh store.Drop, withOwner bool) dropOut {
	so := legacyDropOut(sh, withOwner)
	so.HasPoster = h.st.HasPoster(sh.ID)
	so.Incoming = h.legacyIncomingFor(sh)
	if sh.Media {
		if tiles, err := h.st.ThumbTimes(sh.ID); err == nil {
			for i := range so.Files {
				so.Files[i].HasThumb = legacyThumbCurrent(sh.Files[i], tiles)
			}
		}
	}
	return so
}

// thumbCurrent answers whether the tile written for f still stands for it.
// A stored file's bytes never change under its slug (a replace prunes the
// tile with the row it hands on), so any tile is current; a linked file is
// the NAS's own file and can be overwritten in place, so its tile counts
// only while it is no older than the file's modification time, which the
// walk reports as CommittedAt.
func thumbCurrent(f fileView, tiles map[string]time.Time) bool {
	at, ok := tiles[f.Slug]
	if !ok {
		return false
	}
	if f.Linked && f.CommittedAt != nil && at.Before(*f.CommittedAt) {
		return false
	}
	return true
}

func legacyThumbCurrent(f store.FileEntry, tiles map[string]time.Time) bool {
	at, ok := tiles[f.Slug]
	if !ok {
		return false
	}
	if f.Linked && f.CommittedAt != nil && at.Before(*f.CommittedAt) {
		return false
	}
	return true
}

func toDropOut(v dropView, withOwner bool) dropOut {
	files := make([]fileOut, 0, len(v.Files))
	for _, f := range v.Files {
		out := toFileOut(f)
		if v.Catch {
			out.UploadedBy = f.UploadSession
		}
		files = append(files, out)
	}
	var pending []pendingOut
	for _, p := range v.Scheduled {
		pending = append(pending, pendingOut{Kind: p.Kind, ApplyAt: p.ApplyAt, Clear: p.Clear})
	}
	// Totals describes the whole drop whether or not Files is a window, so
	// a truncated listing row still reports real figures.
	count, total := v.Totals()
	out := dropOut{
		ID: v.ID, Name: v.Name, Folder: v.Folder, Entry: v.Entry,
		CreatedAt: v.CreatedAt, ModifiedAt: v.ModifiedAt,
		ExpiresAt: v.ExpiresAt, HasPassword: v.PasswordHash != "",
		Media:   v.Media,
		Listing: v.Listing,
		Catch:   v.Catch, Note: v.Note, Closed: v.Closed,
		MaxBytes: v.MaxBytes, MaxFiles: v.MaxFiles,
		Source: v.Source(), SourceMissing: v.SourceMissing, Sources: v.SourceList(),
		Linked:  v.LinkedState,
		Pending: pending, Files: files, Folders: v.Folders,
		FileCount: count, FilesTruncated: v.Truncated, TotalSize: total,
	}
	if v.Catch {
		notify := !v.NotifyOff
		out.Notify = &notify
		out.SeenAt = v.SeenAt
	}
	if withOwner {
		out.Owner = v.Owner
	}
	return out
}

func legacyDropOut(sh store.Drop, withOwner bool) dropOut {
	files := make([]fileOut, 0, len(sh.Files))
	for _, f := range sh.Files {
		out := legacyFileOut(f)
		if sh.Catch {
			out.UploadedBy = f.UploadSession
		}
		files = append(files, out)
	}
	var pending []pendingOut
	for _, p := range sh.Pending {
		pending = append(pending, pendingOut{Kind: p.Kind, ApplyAt: p.ApplyAt, Clear: p.Clear})
	}
	count, total := sh.Totals()
	state := map[string]linked.SourceState{}
	for k, v := range sh.LinkedState {
		state[k] = linked.SourceState{Fixed: v.Fixed, Hidden: v.Hidden}
	}
	if len(state) == 0 {
		state = nil
	}
	out := dropOut{
		ID: sh.ID, Name: sh.Name, Folder: sh.Folder, Entry: sh.Entry,
		CreatedAt: sh.CreatedAt, ModifiedAt: sh.ModifiedAt,
		ExpiresAt: sh.ExpiresAt, HasPassword: sh.PasswordHash != "",
		Media:   sh.Media,
		Listing: sh.Listing,
		Catch:   sh.Catch, Note: sh.Note, Closed: sh.Closed,
		MaxBytes: sh.MaxBytes, MaxFiles: sh.MaxFiles,
		Source: sh.Source, SourceMissing: sh.SourceMissing, Sources: sh.SourceList(),
		Linked:  state,
		Pending: pending, Files: files, Folders: sh.Folders,
		FileCount: count, FilesTruncated: sh.Truncated, TotalSize: total,
	}
	if sh.Catch {
		notify := !sh.NotifyOff
		out.Notify = &notify
		out.SeenAt = sh.SeenAt
	}
	if withOwner {
		out.Owner = sh.Owner
	}
	return out
}

// ownedDrop loads a drop for an authenticated drop route and enforces
// ownership: non-admin callers only ever see their own drops — anything
// else is a plain 404, indistinguishable from a drop that doesn't exist.
// ok=false means the response has been written.
func (h *handler) ownedDrop(w http.ResponseWriter, r *http.Request) (store.Drop, metadb.User, bool) {
	return h.ownedDropVia(w, r, h.st.Get)
}

// ownedDropMeta is ownedDrop for the routes that never touch the file
// list: a meta-only read, so the ownership gate on the per-file hot path
// costs O(1) instead of a full entries replay.
func (h *handler) ownedDropMeta(w http.ResponseWriter, r *http.Request) (store.Drop, metadb.User, bool) {
	return h.ownedDropVia(w, r, h.st.GetMeta)
}

func (h *handler) ownedDropVia(w http.ResponseWriter, r *http.Request, read func(string) (store.Drop, error)) (store.Drop, metadb.User, bool) {
	u := reqUser(r)
	sh, err := read(r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErrorCode(w, http.StatusNotFound, "not-found", "drop not found")
		return store.Drop{}, u, false
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
		return store.Drop{}, u, false
	case sh.Owner != u.Username && !u.IsAdmin():
		writeErrorCode(w, http.StatusNotFound, "not-found", "drop not found")
		return store.Drop{}, u, false
	}
	return sh, u, true
}

// clampExpiry enforces a max drop lifetime (0 = unlimited): the effective
// expiry never exceeds now+TTL, and "no expiry" becomes exactly now+TTL.
func clampExpiry(ttlSeconds int64, requested *time.Time, now time.Time) *time.Time {
	if ttlSeconds <= 0 {
		return requested
	}
	limit := now.Add(time.Duration(ttlSeconds) * time.Second).UTC().Truncate(time.Second)
	if requested == nil || requested.After(limit) {
		return &limit
	}
	return requested
}

// updateDrop edits an existing drop's password/expiry — immediately, or
// scheduled via applyInSeconds (the server applies it later; the client can
// be offline). Editing an already-expired-but-unswept drop is allowed and
// can rescue it by setting a new expiry.
// dropUpdate is the PATCH /api/drops/{id} body. A named type rather than an
// anonymous struct so the questions asked of it (is anything set? which fields
// belong to a catch?) can be methods beside the fields they read,
// instead of three long conjunctions inside the handler.
type dropUpdate struct {
	// Pointer semantics: absent = leave unchanged. "" removes the
	// password; expiresInSeconds 0 removes the expiry.
	Password         *string `json:"password"`
	ExpiresInSeconds *int64  `json:"expiresInSeconds"`
	// ApplyInSeconds > 0 schedules the change(s) instead of applying now.
	ApplyInSeconds int64 `json:"applyInSeconds"`
	// CancelPending: "password" | "expiry" | "all".
	CancelPending string `json:"cancelPending"`
	// Name: absent = unchanged. Unlike Password, "" is NOT "remove": a
	// drop has to have a name, so an empty one is a 400.
	Name *string `json:"name"`
	// Entry: absent = unchanged, "" = back to the file listing, a relpath
	// = the page /drop opens. Not checked against the file list, which may
	// legitimately be empty when this is set: /drop resolves it at serve time.
	Entry *string `json:"entry"`
	// Closed/Note mutate a catch (refused on ordinary drops):
	// closed stops the /catch page accepting uploads, note is its message.
	Closed *bool   `json:"closed"`
	Note   *string `json:"note"`
	// Notify/SeenAt are catch fields like Closed and Note.
	Notify *bool      `json:"notify"`
	SeenAt *time.Time `json:"seenAt"`
	// Sources replaces the drop's sources, validated exactly like create.
	// Refused on a catch. An empty list is a drop with no sources.
	Sources *[]string `json:"sources"`
	// Linked edits what each named source SHOWS of what its walk finds,
	// applied per source and merged with what the drop holds: a client that
	// knows one source's change need not know the others'. Applied after
	// Sources, so a source added in the same request can be fixed in it.
	// Refused on a catch, like Sources.
	Linked map[string]linkedSourceEdit `json:"linked"`
	// Media turns the drop into a GALLERY, or back into a file listing.
	// Asymmetric on purpose: false is always allowed, because a listing
	// renders anything, while true is gated on every file that would be
	// TILED being one a browser plays (see galleryRefusal).
	Media *bool `json:"media"`
	// Listing makes a one-file drop open its file listing rather than
	// the file. Symmetric, unlike Media: a listing renders anything, so
	// both directions are always allowed.
	Listing *bool `json:"listing"`
}

// linkedSourceEdit is one source's instruction under dropUpdate.Linked.
// Fixed true snapshots the source now (the server walks it and records what
// it found), false returns it to live, absent leaves that alone. Hide takes
// relpaths (source-relative) out of what the source shows; Show is the undo.
type linkedSourceEdit struct {
	Fixed *bool    `json:"fixed"`
	Hide  []string `json:"hide"`
	Show  []string `json:"show"`
}

func (e linkedSourceEdit) edit(source string) store.LinkedFilterEdit {
	out := store.LinkedFilterEdit{Source: source, Hide: e.Hide, Show: e.Show}
	if e.Fixed != nil {
		out.SetFixed, out.Fixed = true, *e.Fixed
	}
	return out
}

// any reports whether the request asks for anything at all. Every field is a
// pointer or a zero-meaning-absent scalar, so "nothing to change" is a real
// state a client can send by accident.
func (u dropUpdate) any() bool {
	return u.Password != nil || u.ExpiresInSeconds != nil || u.CancelPending != "" ||
		u.Name != nil || u.Entry != nil || u.Closed != nil || u.Note != nil ||
		u.Notify != nil || u.SeenAt != nil || u.Media != nil || u.Listing != nil ||
		u.Sources != nil || len(u.Linked) > 0
}

// catchOnly reports whether the request touches a field that exists only on
// a catch.
func (u dropUpdate) catchOnly() bool {
	return u.Closed != nil || u.Note != nil || u.Notify != nil || u.SeenAt != nil
}

// publishOnly reports whether the request touches a field that only a
// PUBLISHED drop has. A catch's content is never served, so none of
// these can apply to one.
func (u dropUpdate) publishOnly() bool {
	return u.Entry != nil || u.Media != nil || u.Listing != nil ||
		u.ExpiresInSeconds != nil || u.ApplyInSeconds > 0
}

// options turns the request into the store patch.
//
// A name ALWAYS applies immediately, even beside a scheduled password or
// expiry change: scheduling exists because an access decision has a "let it
// lapse later" story, and a name has none. The same goes for what the link
// opens. Only the password and the expiry are schedulable, which is why they
// are the only two read under ApplyInSeconds == 0 here and re-read as pending
// actions when it is not.
func (u dropUpdate) options(name, passwordHash string, ownerTTL int64, now time.Time) store.UpdateOptions {
	var o store.UpdateOptions
	if u.Name != nil {
		o.SetName, o.Name = true, name
	}
	if u.Entry != nil {
		o.SetEntry, o.Entry = true, *u.Entry
	}
	if u.Media != nil {
		o.SetMedia, o.Media = true, *u.Media
	}
	if u.Listing != nil {
		o.SetListing, o.Listing = true, *u.Listing
	}
	if u.Closed != nil {
		o.SetClosed, o.Closed = true, *u.Closed
	}
	if u.Note != nil {
		o.SetNote, o.Note = true, strings.TrimSpace(*u.Note)
	}
	if u.Notify != nil {
		o.SetNotify, o.Notify = true, *u.Notify
	}
	if u.SeenAt != nil {
		o.SeenAt = u.SeenAt
	}
	if u.ApplyInSeconds != 0 {
		return o
	}
	if u.Password != nil {
		o.SetPassword, o.PasswordHash = true, passwordHash
	}
	if u.ExpiresInSeconds != nil {
		o.SetExpiry = true
		if *u.ExpiresInSeconds > 0 {
			exp := now.Add(time.Duration(*u.ExpiresInSeconds) * time.Second)
			o.ExpiresAt = &exp
		}
		o.ExpiresAt = clampExpiry(ownerTTL, o.ExpiresAt, now)
	}
	return o
}

func (h *handler) updateDrop(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	owned, caller, ok := h.ownedDrop(w, r)
	if !ok {
		return
	}
	// The max-lifetime clamp follows the drop OWNER's limit — an admin
	// editing a user's drop cannot exceed what that user could set.
	ownerTTL := caller.MaxDropTTLSeconds
	if owned.Owner != caller.Username {
		if ou, err := h.um.Get(owned.Owner); err == nil {
			ownerTTL = ou.MaxDropTTLSeconds
		} else {
			ownerTTL = 0
		}
	}
	var req dropUpdate
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || len(body) == 0 || json.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !req.any() {
		writeError(w, http.StatusBadRequest, "nothing to change")
		return
	}
	// The gallery IS the landing page, so the two settings answer the same
	// question. Asked of the RESULTING state rather than of what is stored,
	// so one request can move a website straight to a gallery.
	opens := linkOpens{Listing: owned.Listing, Entry: owned.Entry != "", Gallery: owned.Media}
	if req.Media != nil {
		opens.Gallery = *req.Media
	}
	if req.Entry != nil {
		opens.Entry = *req.Entry != ""
	}
	if req.Listing != nil {
		opens.Listing = *req.Listing
	}
	if refuseOpens(w, opens) {
		return
	}
	sourcesFolder := false
	if len(req.Linked) > 0 && owned.Catch {
		writeErrorCode(w, http.StatusBadRequest, "source-exclusive", "a catch takes no sources")
		return
	}
	if req.Sources != nil {
		if owned.Catch {
			writeErrorCode(w, http.StatusBadRequest, "source-exclusive", "a catch takes no sources")
			return
		}
		anyDir, ok := h.checkSources(w, caller, *req.Sources)
		if !ok {
			return
		}
		sourcesFolder = anyDir
	}
	if owned.Catch {
		// A request's content is never published, so the publish-side fields
		// cannot apply: no entry page, no expiry, and nothing schedulable
		// (open/closed takes effect the moment it is set).
		if req.publishOnly() {
			writeError(w, http.StatusBadRequest,
				"a catch takes no entry, gallery, listing, expiry or scheduled change")
			return
		}
	} else if req.catchOnly() {
		writeError(w, http.StatusBadRequest,
			"closed, note, notify and seenAt apply to catches only")
		return
	}
	// After the catch refusal above, so a catch is turned away for
	// being one rather than for having no pictures to show.
	if req.Media != nil && *req.Media && !owned.Media {
		if code, msg := legacyGalleryRefusal(owned); code != "" {
			writeErrorCode(w, http.StatusBadRequest, code, msg)
			return
		}
	}
	if req.Note != nil && len(strings.TrimSpace(*req.Note)) > catchNoteLimit {
		writeError(w, http.StatusBadRequest, "note too long (limit 500 characters)")
		return
	}
	if req.Entry != nil && *req.Entry != "" && !store.ValidRelPath(*req.Entry) {
		writeError(w, http.StatusBadRequest, "entry must be a relative path inside the drop")
		return
	}
	if req.ApplyInSeconds < 0 || (req.ExpiresInSeconds != nil && *req.ExpiresInSeconds < 0) {
		writeError(w, http.StatusBadRequest, "negative duration")
		return
	}
	var newName string
	if req.Name != nil {
		var err error
		if newName, err = cleanDropName(*req.Name); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	var hash string
	if req.Password != nil {
		var ok bool
		if hash, ok = hashPassword(w, *req.Password); !ok {
			return
		}
	}

	var sh store.Drop
	apply := func(f func() (store.Drop, error)) bool {
		sh, err = f()
		if errors.Is(err, store.ErrNotFound) {
			writeErrorCode(w, http.StatusNotFound, "not-found", "drop not found")
			return false
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return false
		}
		return true
	}

	switch req.CancelPending {
	case "":
	case store.PendingPassword, store.PendingExpiry, "all":
		if !apply(func() (store.Drop, error) { return h.st.CancelPending(id, req.CancelPending) }) {
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "cancelPending must be password, expiry, or all")
		return
	}

	now := time.Now().UTC().Truncate(time.Second)
	// A name ALWAYS applies immediately, even beside a scheduled password or
	// expiry change: scheduling exists because an access decision has a "let
	// it lapse later" story, and a name has none.
	opts := req.options(newName, hash, ownerTTL, now)
	if req.Sources != nil {
		opts.SetSources, opts.Sources, opts.SourcesFolder = true, *req.Sources, sourcesFolder
	}
	if opts.Any() {
		if !apply(func() (store.Drop, error) { return h.st.UpdateDrop(id, opts) }) {
			return
		}
	}
	if len(req.Linked) > 0 {
		edits := make([]store.LinkedFilterEdit, 0, len(req.Linked))
		for source, e := range req.Linked {
			edits = append(edits, e.edit(source))
		}
		// In source order, so two edits in one request apply the same way
		// twice and a refusal names the same one.
		sort.Slice(edits, func(i, j int) bool { return edits[i].Source < edits[j].Source })
		sh, err = h.st.EditLinkedFilter(id, edits)
		switch {
		case errors.Is(err, store.ErrNotASource):
			writeErrorCode(w, http.StatusBadRequest, "not-a-source", err.Error())
			return
		case errors.Is(err, store.ErrSourceTooBigToFix):
			writeErrorCode(w, http.StatusBadRequest, "source-too-big-to-fix", err.Error())
			return
		case errors.Is(err, store.ErrLinkedFilterTooBig):
			writeErrorCode(w, http.StatusRequestEntityTooLarge, "linked-filter-too-big", err.Error())
			return
		case errors.Is(err, store.ErrNotFound):
			writeErrorCode(w, http.StatusNotFound, "not-found", "drop not found")
			return
		case err != nil:
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.ApplyInSeconds > 0 {
		applyAt := now.Add(time.Duration(req.ApplyInSeconds) * time.Second)
		var actions []store.PendingAction
		if req.Password != nil {
			actions = append(actions, store.PendingAction{Kind: store.PendingPassword,
				ApplyAt: applyAt, Clear: *req.Password == "", PasswordHash: hash})
		}
		if req.ExpiresInSeconds != nil {
			a := store.PendingAction{Kind: store.PendingExpiry, ApplyAt: applyAt,
				Clear: *req.ExpiresInSeconds == 0}
			if *req.ExpiresInSeconds > 0 {
				exp := applyAt.Add(time.Duration(*req.ExpiresInSeconds) * time.Second)
				a.ExpiresAt = &exp
			}
			// The clamp is relative to when the change takes effect; a
			// clamped "remove expiry" becomes a set-to-limit instead.
			a.ExpiresAt = clampExpiry(ownerTTL, a.ExpiresAt, applyAt)
			if a.ExpiresAt != nil {
				a.Clear = false
			}
			actions = append(actions, a)
		}
		// One atomic write so a combined password+expiry edit can't
		// half-persist (client sees failure, one change silently lingers).
		if len(actions) > 0 {
			if !apply(func() (store.Drop, error) { return h.st.SchedulePendingActions(id, actions...) }) {
				return
			}
		}
	}

	if sh.ID == "" { // only a cancel of nothing, or no-op combination
		if !apply(func() (store.Drop, error) { return h.st.Get(id) }) {
			return
		}
	}
	// The full resolved row, not the bare DTO: clients persist this response
	// into their replicas as a whole-row overwrite, so a missing hasPoster or
	// incoming here would erase state the listing had already delivered.
	writeJSON(w, http.StatusOK, h.legacyResolvedRow(sh, caller.IsAdmin()))
}

// Manifest bounds for drop creation. maxManifestFiles is what the per-drop
// meta.json can carry sanely: every commit rewrites the WHOLE file, so entry
// count is quadratic work over the life of a drop. createBodyLimit is sized
// to hold that many entries with room to spare (~90 bytes each) plus the rest
// of the request.
const (
	maxManifestFiles = 10000
	createBodyLimit  = 4 << 20
)

// kindCatch is the ?kind= value that scopes a listing to catches.
const kindCatch = "catch"

// Bounds for a STREAM drop's manifest, which is the whole drop: every file
// the relay will ever serve is described in the create (or addFiles) request,
// with mime and mtime beside path and size, and nothing arrives later. The
// stored caps above size an OPTIONAL early-links manifest a client skips for
// a big folder; a stream client cannot skip it, and an ordinary project
// folder (node_modules, .git) runs to tens of thousands of files. What bounds
// a stream manifest is the registry's memory (about 250 B an entry for the
// life of the relay, so ~25 MB at the cap, times the per-owner drop cap) and
// the listing page rendered from it (about 330 B a row); the byte bound
// leaves room for the long paths a dependency tree has.
const (
	liveDropManifestMaxFiles = 100000
	liveDropBodyLimit        = 64 << 20
)

func (h *handler) createDrop(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string `json:"name"`
		Folder bool   `json:"folder"`
		// Entry: the relpath /drop/{id} opens instead of the listing. Set at
		// creation, when the manifest's files are all still pending, so it
		// is validated as a path and resolved against the files at serve
		// time.
		Entry            string `json:"entry"`
		Password         string `json:"password"`
		ExpiresInSeconds int64  `json:"expiresInSeconds"`
		// ReserveBytes: the client's total upload size — admission-checked
		// against free space minus other uploads' live reservations, so two
		// clients can't both start into space that fits only one.
		ReserveBytes int64 `json:"reserveBytes"`
		// Files: optional manifest — each entry becomes a pending FileEntry
		// with a pre-minted slug, so links exist before the upload starts.
		Files []struct {
			Path string `json:"path"`
			Size int64  `json:"size"`
		} `json:"files"`
		// Media creates a GALLERY: /drop/{id} renders the pictures instead
		// of the file listing. Declared here and nowhere else, because the
		// client acts on it before the first byte is uploaded.
		Media bool `json:"media"`
		// Listing forces the file listing on a drop of ONE file, which
		// /drop/{id} otherwise redirects straight to.
		Listing bool `json:"listing"`
		// Catch creates a CATCH: a container strangers fill through the
		// public /catch/{id} page. Note is the page's message; the caps bound
		// what the request accepts in total (defaults when 0).
		Catch    bool   `json:"catch"`
		Note     string `json:"note"`
		MaxBytes int64  `json:"maxBytes"`
		MaxFiles int    `json:"maxFiles"`
		// Source creates a LINKED drop of a folder or file already on the
		// server's disk: no manifest, no catch flag and no reservation,
		// because there is nothing to upload.
		Source string `json:"source"`
		// Sources makes ONE linked drop of several picks at once; each
		// lists under its own name. Exclusive with Source.
		Sources []string `json:"sources"`
	}
	// A LimitReader would truncate an oversized manifest into invalid JSON and
	// report it as a syntax error — which is exactly how a 765k-file folder
	// drop used to fail. MaxBytesReader makes the size the error.
	if body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, createBodyLimit)); err != nil {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "body-too-large",
			fmt.Sprintf("drop request too large (limit %d bytes) — send at most %d files in the manifest",
				createBodyLimit, maxManifestFiles))
		return
	} else if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	if len(req.Files) > maxManifestFiles {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "manifest-too-big",
			fmt.Sprintf("manifest has %d files, the limit is %d — create the drop without a manifest and upload into it",
				len(req.Files), maxManifestFiles))
		return
	}
	if req.Entry != "" && !dropid.ValidRelPath(req.Entry) {
		writeError(w, http.StatusBadRequest, "entry must be a relative path inside the drop")
		return
	}
	// A name is optional at creation (a client may simply not send one), but
	// one that arrives must be usable: the same rule the rename path applies.
	if req.Name != "" {
		clean, err := cleanDropName(req.Name)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		req.Name = clean
	}
	// A gallery is a published page, and both of these answer the same
	// question it does: a catch is never served publicly at all, and
	// an entry names some other page as the landing one.
	if refuseOpens(w, linkOpens{Listing: req.Listing, Entry: req.Entry != "",
		Gallery: req.Media, Catch: req.Catch}) {
		return
	}
	if req.Source != "" && len(req.Sources) > 0 {
		writeErrorCode(w, http.StatusBadRequest, "bad-source", "give source or sources, not both")
		return
	}
	sources := req.Sources
	if req.Source != "" {
		sources = []string{req.Source}
	}
	if len(sources) > 0 {
		if req.Catch {
			writeErrorCode(w, http.StatusBadRequest, "source-exclusive",
				"a catch takes no sources")
			return
		}
		anyDir, ok := h.checkSources(w, reqUser(r), sources)
		if !ok {
			return
		}
		// A drop of several sources, or of a source beside uploads, is a
		// folder: it lists more than one thing.
		req.Folder = req.Folder || anyDir || len(sources) > 1 || len(req.Files) > 0
		specs := make([]linked.SourceSpec, 0, len(sources))
		for _, src := range sources {
			specs = append(specs, linked.SourceSpec{Path: src})
		}
		for _, f := range req.Files {
			if h.refuseSourceSpecName(w, specs, len(sources) > 1, f.Path) {
				return
			}
		}
	}
	if req.Catch {
		// A request carries none of a drop's publish-side machinery: no
		// manifest (nothing is known up front), no entry page (its content
		// is never served publicly), no expiry (close is the off switch),
		// and no reservation (the owner is not about to upload).
		if len(req.Files) > 0 || req.Entry != "" || req.ExpiresInSeconds != 0 || req.ReserveBytes != 0 {
			writeError(w, http.StatusBadRequest, "a catch takes no manifest, entry, expiry or reservation")
			return
		}
		// The name titles the upload page, so unlike a drop there is no
		// filename to fall back on.
		if req.Name == "" {
			writeError(w, http.StatusBadRequest, "a catch needs a name")
			return
		}
		req.Note = strings.TrimSpace(req.Note)
		if len(req.Note) > catchNoteLimit {
			writeError(w, http.StatusBadRequest, "note too long (limit 500 characters)")
			return
		}
		// The caps are opt-in: 0 stays 0 (unlimited), the owner's quota
		// being the standing bound.
		if req.MaxBytes < 0 || req.MaxFiles < 0 {
			writeError(w, http.StatusBadRequest, "negative cap")
			return
		}
	} else if req.Note != "" || req.MaxBytes != 0 || req.MaxFiles != 0 {
		writeError(w, http.StatusBadRequest, "note and caps apply to catches only")
		return
	}
	u := reqUser(r)
	// Rate-limited per account, admin exempt (they own the box). Quotas cap
	// how much a guest can STORE; this caps how fast they can create.
	if !u.IsAdmin() && h.limits.create != nil {
		if retry, ok := h.limits.create.allow(u.Username, time.Now()); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(retry.Round(time.Second)/time.Second)))
			writeErrorCode(w, http.StatusTooManyRequests, "rate-limited",
				"too many drops created just now — wait a moment and try again")
			return
		}
	}
	opts := metadb.CreateOptions{Name: req.Name, Owner: u.Username, Folder: req.Folder,
		Entry:   req.Entry,
		Media:   req.Media,
		Listing: req.Listing,
		Catch:   req.Catch, Note: req.Note,
		MaxBytes: req.MaxBytes, MaxFiles: req.MaxFiles,
		Sources: sources}
	for _, f := range req.Files {
		opts.Files = append(opts.Files, metadb.PendingFile{Path: f.Path, Size: f.Size})
	}
	hash, ok := hashPassword(w, req.Password)
	if !ok {
		return
	}
	opts.PasswordHash = hash
	if req.ExpiresInSeconds > 0 {
		exp := time.Now().Add(time.Duration(req.ExpiresInSeconds) * time.Second).UTC().Truncate(time.Second)
		opts.ExpiresAt = &exp
	}
	opts.ExpiresAt = clampExpiry(u.MaxDropTTLSeconds, opts.ExpiresAt, time.Now())
	d, err := h.db.CreateDrop(opts)
	if errors.Is(err, metadb.ErrBadRequest) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	v := viewOf(d)
	h.linkedView(d, &v)
	if d.Linked() {
		// The create response carries the first walk of the source, the
		// same as any later read: a client that lists what it just made
		// must see the files without a second round trip. A drop the
		// server just created but cannot read back is an error: a later
		// GET would 500 the same way.
		if v.SourceMissing {
			_ = h.db.DeleteDrop(d.ID)
			writeError(w, http.StatusInternalServerError, "source is unreadable")
			return
		}
		// refuseOpens only checks the exclusivity of Entry/Listing/Gallery/
		// Catch; a linked drop's files are only known after this walk,
		// so gallery playability is gated here instead, exactly as PATCH
		// gates it against an ordinary drop's already-uploaded files.
		if req.Media {
			if code, msg := galleryRefusal(v); code != "" {
				_ = h.db.DeleteDrop(d.ID)
				writeErrorCode(w, http.StatusBadRequest, code, msg)
				return
			}
		}
	}
	if req.ReserveBytes > 0 {
		err := h.ownerRoom(u, d.ID, "", req.ReserveBytes)
		if err == nil {
			err = h.fs.Reserve(d.ID, req.ReserveBytes)
		}
		if err != nil {
			_ = h.db.DeleteDrop(d.ID)
			switch {
			case errors.Is(err, metadb.ErrQuota):
				writeErrorCode(w, http.StatusInsufficientStorage, "quota", err.Error())
			case errors.Is(err, metadb.ErrDropTooBig):
				writeErrorCode(w, http.StatusRequestEntityTooLarge, "drop-too-big", err.Error())
			default:
				// The one upload failure a server OWNER can act on, so it
				// carries a code: the app turns it into a migration action.
				writeErrorCode(w, http.StatusInsufficientStorage, "no-space",
					spaceMessage(err, u.IsAdmin()))
			}
			return
		}
	}
	writeJSON(w, http.StatusCreated, h.resolvedRow(v, u.IsAdmin()))
}

// getDrop returns one drop by ID — the single-drop read the client uses
// after a replace/edit, so it doesn't fetch the whole listing for one entry.
func (h *handler) getDrop(w http.ResponseWriter, r *http.Request) {
	v, u, ok := h.ownedView(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, h.resolvedRow(v, u.IsAdmin()))
}

// Listing page bounds: an absent/invalid limit gets the default; nothing can
// ask for more than listMaxLimit rows in one response. Clients page with
// offset until they have total.
const (
	listDefaultLimit = 500
	listMaxLimit     = 2000
)

// File bounds on a listing. Rows bound the page in DROPS; these bound it in
// FILES, which nothing did: 500 rows over 20,000-file drops builds ten
// million file entries for one response, about 4 GB, and it is reachable from
// the app's ordinary Drops screen.
//
// Two ceilings, because neither covers the other. The per-drop cap stops one
// fat drop; the page budget stops many medium ones (listMaxLimit rows at the
// per-drop cap is still 200,000 entries). A row past the cap reports its true
// fileCount and totalSize with filesTruncated set, and clients fetch the whole
// record with GET /api/drops/{id}, which is never capped.
//
// Vars, not consts, only so tests can shrink them; nothing on the request path
// writes them.
var (
	listMaxFilesPerDrop = defaultMaxFilesPerDrop
	listMaxFilesPerPage = defaultMaxFilesPerPage
)

const (
	defaultMaxFilesPerDrop = 100
	defaultMaxFilesPerPage = 50_000
)

// listDrops returns one page of the caller's drops, newest first; admin
// sees everyone's, with the owner on each entry. Response: {drops, total,
// offset, totalBytes} - total counts everything the query matches (so
// clients know how far the pages go), totalBytes is the account-scope
// committed byte total, independent of any name filter.
func (h *handler) listDrops(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	q := metadb.ListQuery{Name: r.URL.Query().Get("q"), Limit: listDefaultLimit,
		MaxFiles: listMaxFilesPerDrop, MaxPageFiles: listMaxFilesPerPage,
		After: r.URL.Query().Get("after")}
	// The default listing is ordinary drops only; catches are their own
	// scope (?kind=catch), so no existing consumer ever sees them.
	switch kind := r.URL.Query().Get("kind"); kind {
	case "", kindCatch:
		q.Kind = kind
	default:
		writeError(w, http.StatusBadRequest, "kind takes catch")
		return
	}
	if !u.IsAdmin() {
		q.Owner = u.Username
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("offset")); err == nil && v > 0 {
		q.Offset = v
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		q.Limit = min(v, listMaxLimit)
	}
	page, err := h.db.List(q)
	if errors.Is(err, metadb.ErrBadRequest) {
		writeError(w, http.StatusBadRequest, "invalid cursor")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]dropOut, 0, len(page.Drops))
	for _, d := range page.Drops {
		v := viewOf(d)
		h.linkedView(d, &v)
		out = append(out, h.resolvedRow(v, u.IsAdmin()))
	}
	resp := map[string]any{
		"drops": out, "total": page.Total, "offset": q.Offset, "totalBytes": page.TotalBytes,
	}
	if page.NextCursor != "" {
		resp["nextCursor"] = page.NextCursor
	}
	writeJSON(w, http.StatusOK, resp)
}

// commitUpload is the second half of every upload whose bytes are staged:
// the rename into files/, then the row. The rename comes first because a
// crash between leaves a pending row and a file nothing serves, which the
// client's retry overwrites and the stalled sweep removes; the other order
// would leave a committed row naming bytes that are not there. A row the
// database refuses (quota, cap, a closed catch) takes its bytes with it.
func (h *handler) commitUpload(id, rel string, size int64, session string, anonymous bool) (metadb.File, error) {
	// What the path held before the rename replaces it. The row does not
	// change until CommitFile, so reading it here or after is the same
	// answer, and here it is one bounded read on the way past.
	before, beforeErr := h.db.File(id, rel)
	c, err := h.fs.Commit(id, rel, size)
	if err != nil {
		return metadb.File{}, err
	}
	f, err := h.db.CommitFile(metadb.CommitInput{DropID: id, Path: rel, Size: c.Size, SHA256: c.SHA256,
		Mime: c.Mime, UploadSession: session, Anonymous: anonymous})
	if err != nil {
		// The rename has already replaced whatever the path held, so the
		// bytes the row refused go, and a COMMITTED row for that path goes
		// with them: a link must never serve a path whose file is gone.
		// The accepted race is the cost of that rule. The advisory check
		// refuses the ordinary refusals before a byte is staged, but a
		// quota lowered while an overwrite is in flight takes the path's
		// previous bytes with the upload that was replacing them.
		if beforeErr == nil && !before.Pending {
			_, _ = h.db.RemoveFiles(id, []string{rel})
		}
		_ = h.fs.RemoveFile(id, rel)
		return metadb.File{}, err
	}
	h.fs.ConsumeReservation(id, c.Size)
	return f, nil
}

func (h *handler) uploadFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rel := r.PathValue("path")
	v, u, ok := h.ownedViewMeta(w, r)
	if !ok {
		return
	}
	if !h.prepareUpload(w, v, rel) {
		return
	}
	// ?replaces=<oldpath>: once this upload commits, the new file inherits
	// oldpath's public slug and oldpath is removed — links keep working.
	// ?replaceAll=1: on commit the new file becomes the drop's ONLY file
	// (slug inheritance per metadb.ReplaceAll) — whole-drop replacement.
	replaces := r.URL.Query().Get("replaces")
	replaceAll := r.URL.Query().Get("replaceAll") == "1"
	if replaces != "" && replaceAll {
		writeError(w, http.StatusBadRequest, "replaces and replaceAll are mutually exclusive")
		return
	}

	// Optional transport compression: the body is decompressed while being
	// received, so everything downstream (offsets, sizes, hashes) stays in
	// original bytes.
	body, cleanup, decoded, err := decodeBody(w, r)
	if err != nil {
		return // decodeBody has already answered
	}
	defer cleanup()
	_ = decoded // decoded bodies still use the original-byte Upload-Total

	session := r.Header.Get("Upload-Session")
	if !validUploadSession(session) {
		writeError(w, http.StatusBadRequest, "invalid Upload-Session")
		return
	}

	// Every upload is resumable: Upload-Offset + Upload-Total append to the
	// pending .part and commit once the declared total arrives.
	offH, totH := r.Header.Get("Upload-Offset"), r.Header.Get("Upload-Total")
	if offH == "" || totH == "" {
		writeError(w, http.StatusBadRequest, "Upload-Offset and Upload-Total are required")
		return
	}
	offset, err1 := strconv.ParseInt(offH, 10, 64)
	total, err2 := strconv.ParseInt(totH, 10, 64)
	if err1 != nil || err2 != nil || offset < 0 || total < 0 || offset > total {
		writeError(w, http.StatusBadRequest, "invalid Upload-Offset/Upload-Total")
		return
	}
	if total == 0 {
		var probe [1]byte
		if n, readErr := body.Read(probe[:]); n != 0 || !errors.Is(readErr, io.EOF) {
			writeError(w, http.StatusBadRequest, "body exceeds Upload-Total")
			return
		}
		if _, err := h.fs.Write(id, rel, body); err != nil {
			h.writeUploadError(w, err)
			return
		}
		entry, err := h.commitUpload(id, rel, 0, session, false)
		if err != nil {
			h.writeUploadError(w, err)
			return
		}
		entry, ok := h.applyReplaces(w, id, rel, replaces, replaceAll, entry)
		if !ok {
			return
		}
		h.writeUploadDone(w, entry)
		return
	}
	// ours says the pending row below is this request's to withdraw when the
	// request fails: a row the manifest declared outlives a failed chunk,
	// and a windowed view cannot answer for a path past its window, so a
	// truncated one leaves the row to the stalled sweep.
	ours := false
	if offset == 0 {
		// A resume was admitted when it started; a fresh start is checked
		// once, before a byte lands.
		if err := h.admitBytes(u, id, rel, total); err != nil {
			writeDBError(w, err)
			return
		}
		_, held := v.FileByPath(rel)
		ours = !held && !v.Truncated
		// The pending row first, so a drop whose only file is arriving is
		// never seen empty by the sweep that removes empty drops. A path
		// the manifest already declared keeps its row and its slug.
		if _, err := h.db.DeclareFile(id, rel, total); err != nil {
			writeDBError(w, err)
			return
		}
	}
	withdraw := func() {
		if ours {
			_ = h.db.RemovePending(id, rel)
		}
	}
	n, err := h.fs.Append(id, rel, body, offset, total, session)
	var oe *dropfs.OffsetError
	switch {
	case errors.As(err, &oe):
		withdraw()
		writeJSON(w, http.StatusConflict, map[string]any{"error": "offset mismatch", "offset": oe.Offset})
	case err != nil:
		withdraw()
		h.writeUploadError(w, err)
	case n < total:
		writeJSON(w, http.StatusAccepted, map[string]any{"offset": n})
	default:
		entry, err := h.commitUpload(id, rel, total, session, false)
		if err != nil {
			withdraw()
			h.writeUploadError(w, err)
			return
		}
		entry, ok := h.applyReplaces(w, id, rel, replaces, replaceAll, entry)
		if !ok {
			return
		}
		h.writeUploadDone(w, entry)
	}
}

// applyReplaces runs the ?replaces= slug transfer (or the ?replaceAll=1
// whole-drop collapse) after a committed upload, returning the entry with
// its final (inherited) slug and removing the bytes and tiles of what it
// replaced. ok=false means it already wrote an error response.
func (h *handler) applyReplaces(w http.ResponseWriter, id, rel, replaces string, replaceAll bool, entry metadb.File) (metadb.File, bool) {
	if replaces == "" && !replaceAll {
		return entry, true
	}
	// The paths and slugs the rows are about to lose, read before the write:
	// afterwards there is nothing left to name the bytes and the tiles.
	before, err := h.db.Drop(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return entry, false
	}
	var d metadb.Drop
	if replaceAll {
		d, err = h.db.ReplaceAll(id, rel)
	} else {
		d, err = h.db.ReplaceEntry(id, rel, replaces)
	}
	if err != nil {
		switch {
		case errors.Is(err, metadb.ErrNotFound), errors.Is(err, metadb.ErrBadRequest):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return entry, false
	}
	for _, f := range before.Files {
		if f.Path == rel || (!replaceAll && f.Path != replaces) {
			continue
		}
		_ = h.fs.RemoveFile(id, f.Path)
		h.fs.RemoveThumb(id, f.Slug)
	}
	for _, f := range d.Files {
		if f.Path == rel {
			entry = f
			break
		}
	}
	return entry, true
}

// spaceMessage keeps the server-wide detail (how much room is left, how much
// other uploads have promised) for the admin and gives a guest the bare fact.
// /api/usage is admin-only for the same reason — a 507 a guest can trigger at
// will must not become a side channel for it. Quota messages are NOT routed
// through here: those describe the caller's own account.
func spaceMessage(err error, isAdmin bool) string {
	if isAdmin {
		return err.Error()
	}
	return "not enough space on the server right now — ask whoever runs it"
}

// storeErrStatus maps a store error onto the HTTP status, the machine-readable
// code and the message the restore routes report. The code half of that
// contract is what clients branch on (ServerErrorText); dbErrStatus is the
// same table for the routes that answer the database and the file layer.
func storeErrStatus(err error) (status int, code, msg string) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, "not-found", "drop not found"
	case errors.Is(err, store.ErrBadRequest):
		return http.StatusBadRequest, "", err.Error()
	case errors.Is(err, store.ErrQuota):
		return http.StatusInsufficientStorage, "quota", err.Error()
	case errors.Is(err, store.ErrDropTooBig):
		return http.StatusRequestEntityTooLarge, "drop-too-big", err.Error()
	case errors.Is(err, store.ErrDiskFull):
		return http.StatusRequestEntityTooLarge, "", err.Error()
	default:
		return http.StatusInternalServerError, "", err.Error()
	}
}

// writeUploadError answers an upload failure through the one error table.
func (h *handler) writeUploadError(w http.ResponseWriter, err error) {
	writeDBError(w, err)
}

// writeUploadDone sends the 201 upload response, echoing the stored size (the
// client hard-fails on mismatch) and the file's public slug.
func (h *handler) writeUploadDone(w http.ResponseWriter, f metadb.File) {
	writeJSON(w, http.StatusCreated, map[string]any{
		"path": f.Path, "size": f.Size, "slug": f.Slug,
		"sha256": f.SHA256, "viewable": mimetype.Viewable(f.Mime)})
}

// uploadStatus tells a resuming client where an upload stands: pending bytes
// on disk, or complete with the committed size + slug (covers "the final PUT
// succeeded but the response was lost").
func (h *handler) uploadStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rel := r.PathValue("path")
	v, _, ok := h.ownedView(w, r)
	if !ok {
		return
	}
	session := r.URL.Query().Get("session")
	if !validUploadSession(session) {
		writeError(w, http.StatusBadRequest, "invalid session")
		return
	}
	pending, err := h.fs.PartSize(id, rel)
	if errors.Is(err, dropfs.ErrBadRequest) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if pending > 0 {
		// A partial belongs to the session that staged it; anyone else's
		// resume point is 0 (the PUT would refuse their append anyway).
		if h.fs.PartSession(id, rel) != session {
			pending = 0
		}
		writeJSON(w, http.StatusOK, map[string]any{"offset": pending, "complete": false})
		return
	}
	if f, ok := v.FileByPath(rel); ok && !f.Pending {
		// The committing session travels back so a client whose commit
		// response was lost can tell its own commit from another
		// device's same-size one.
		writeJSON(w, http.StatusOK, map[string]any{
			"offset": f.Size, "complete": true, "size": f.Size, "slug": f.Slug,
			"viewable": mimetype.Viewable(f.Mime), "session": f.UploadSession})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"offset": 0, "complete": false})
}

// validUploadSession bounds the required client-minted upload-session identity.
func validUploadSession(s string) bool {
	if len(s) < 6 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

func (h *handler) deleteDrop(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.ownedViewMeta(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	err := h.db.DeleteDrop(id)
	switch {
	case errors.Is(err, metadb.ErrNotFound):
		writeErrorCode(w, http.StatusNotFound, "not-found", "drop not found")
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		// The rows are gone, so the drop is gone; a directory left behind
		// is the boot orphan pass's to remove.
		if err := h.fs.RemoveDrop(id); err != nil {
			log.Printf("delete %s: removing directory: %v", id, err)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// zstdDecoders pools stream decoders across compressed PUTs — building one
// per request is expensive; klauspost's documented reuse is Reset per stream.
// Pooled decoders are never Closed.
//
// Deliberately UNCAPPED, unlike bcryptSem and zipSem: decode measures ~12–15
// GB/s per core and scales linearly across them, i.e. ~100× what a 1 Gbit/s
// link can deliver, so it cannot be the resource that runs out. See
// BenchmarkUploadDecode for the numbers and the reasoning.
var zstdDecoders = sync.Pool{New: func() any {
	zr, _ := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1))
	return zr
}}

// zstdBody tags zstd corruption errors as ErrBadRequest so they surface as
// 400 (client bug), while genuine transport errors keep flowing through as-is
// (truncation → retried by the client).
type zstdBody struct{ zr *zstd.Decoder }

func (z zstdBody) Read(p []byte) (int, error) {
	n, err := z.zr.Read(p)
	if err != nil && err != io.EOF {
		if errors.Is(err, zstd.ErrMagicMismatch) || errors.Is(err, zstd.ErrCRCMismatch) ||
			errors.Is(err, zstd.ErrReservedBlockType) || errors.Is(err, zstd.ErrWindowSizeExceeded) {
			err = fmt.Errorf("%w: corrupt zstd body: %v", store.ErrBadRequest, err)
		}
	}
	return n, err
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// decodeJSONBody reads a size-capped JSON body into dst, writing the 400
// itself and reporting false when it cannot: the mirror image of writeJSON
// and writeError above, which is the side this package was already factored
// on. The migrate handlers hand-wrote this four-line shape eight times and a
// ninth copy silently dropped the error.
func decodeJSONBody(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return false
	}
	return true
}

// writeErrorCode is writeError plus a machine-readable code clients react to
// (e.g. "quota" → the app words the failure as a quota, not a full disk).
func writeErrorCode(w http.ResponseWriter, code int, errCode, msg string) {
	writeJSON(w, code, map[string]string{"error": msg, "code": errCode})
}

// Pending or disconnected managed domains must not pull a direct-IP client
// back onto an unapproved name or a released name still cached in DNS.
func (h *handler) advertisedDomain() string {
	d := h.dom.Current()
	if h.ddns != nil && strings.HasSuffix(d, "."+ddns.Zone) {
		st := h.ddns.Store().Snapshot()
		if !h.ddns.Store().Configured() || ddns.FQDN(st.Name) != d {
			return ""
		}
	}
	return d
}
