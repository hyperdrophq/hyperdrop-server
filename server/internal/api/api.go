// Package api wires the HyperDrop server's HTTP routes: the /api surface
// used by client apps (login-minted per-user bearer tokens) and the public
// share routes. Self-hosted VPS only — filesystem store, file-based users.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/migrate"
	"hyperdrop/server/internal/mimetype"
	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/stream"
	"hyperdrop/server/internal/users"
)

type handler struct {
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
	// dl counts the byte-serving requests in flight per share, so an owner
	// about to change a share can be told someone is pulling it right now.
	dl *downloads
	// speedTestBusy holds the one upload-probe slot (speedtest.go): two
	// probes at once would measure each other.
	speedTestBusy atomic.Bool
	// watch is the long-poll surface behind the app's live share list: what
	// woke, what changed, and how many connections one account may park. Four
	// fields that only ever move together, and only watch.go and
	// shareschanges.go read them.
	watch watchState
	// streamReg holds relay-only shares (server/internal/stream): visibleShare
	// falls back to it, so a stream share answers every public route with no
	// second implementation. streamPollPark overrides the 20 s job-poll park
	// in tests.
	streamReg      *stream.Registry
	streamPollPark time.Duration
}

// New returns the HTTP handler. um authenticates /api/* (except /api/health
// and /api/auth/login) and is also wired in as the store's per-owner limits
// source — here, so no caller can construct an API that skips quotas.
func New(st *store.Store, um *users.Manager, version string, dom *domain.Manager, upd *ddns.Updater) http.Handler {
	return newHandler(st, um, version, dom, upd).routes()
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
}

// Drain releases every parked long-poll (the share watch and the stream job
// polls) and makes later ones answer immediately.
func (s *Server) Drain() {
	s.h.watch.changes.Drain()
	s.h.streamReg.Drain()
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

func NewWithMigration(st *store.Store, um *users.Manager, version string, dom *domain.Manager, upd *ddns.Updater, dep Deployment) *Server {
	h := newHandler(st, um, version, dom, upd)
	if dep.Platform == "" {
		dep.Platform = os.Getenv("HYPERDROP_PLATFORM")
	}
	h.dep = dep
	h.mig = migration{
		st: st, um: um, dom: dom, ddns: upd, version: version, dep: dep,
		sessions: migrate.NewSessionStore(filepath.Join(dep.DataDir, "migrate-session.json")),
	}
	// A destination that restarted mid-import must not let its sweepers resume
	// before the migration finishes: they would eat the half-imported shares.
	if _, open := h.mig.sessions.Current(); open {
		st.SetImporting(true)
	}
	return &Server{Handler: h.routes(), h: h}
}

func newHandler(st *store.Store, um *users.Manager, version string, dom *domain.Manager, upd *ddns.Updater) *handler {
	st.Limits = func(owner string) (quota, maxShare int64) {
		u, err := um.Get(owner)
		if err != nil {
			return 0, 0
		}
		return u.QuotaBytes, u.MaxShareBytes
	}
	// A stream share and a stored share mint IDs from the same store.NewID
	// keyspace. A collision (astronomically unlikely at ~58 bits of entropy,
	// but not impossible) would make the stream share unreachable forever:
	// visibleShare checks the store FIRST, so the id would always resolve to
	// the pre-existing stored share and the stream registry's own copy would
	// never be consulted. newStreamID loops past any id the store already
	// holds; see its doc comment (streamapi.go) for the testable shape.
	streamIDExists := func(id string) bool {
		_, err := st.Get(id)
		return err == nil
	}
	h := &handler{st: st, um: um, version: version, dom: dom, ddns: upd,
		limits: rateLimits{
			pw: newPWLimiter(), login: newPWLimiter(), create: newCreateLimiter(),
		},
		dl: newDownloads(),
		watch: watchState{
			changes:  newChangeTracker(),
			watchSem: newFairSem(watchMaxTotal, watchMaxPerOwner),
		},
		streamReg: stream.NewRegistry(stream.Config{
			Grace: streamGraceFromEnv(), NewID: newStreamID(store.NewID, streamIDExists), NewSlug: store.NewUUID,
		}),
	}
	if upd != nil {
		upd.ServerID = st.ServerID
		upd.Enabled = func() bool { return !st.Importing() && !st.ReadOnly() }
	}
	// h.watch.changes.instance is 16 hex chars, so it holds no colon and the
	// journal's cursor parse (split on the first colon) can never misread it.
	h.watch.journal = newChangeJournal(h.watch.changes.instance)
	// The journal records first, then the tracker wakes the watchers: a woken
	// client's follow-up /changes read must already see the entry.
	st.SetChangeHook(func(owner, id string, deleted bool) {
		h.watch.journal.Record(owner, id, deleted)
		h.watch.changes.Bump(owner)
	})
	return h
}

func (h *handler) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", h.health)
	mux.HandleFunc("POST /api/auth/login", h.login)
	mux.Handle("DELETE /api/auth/token", h.auth(h.logout))
	mux.Handle("GET /api/me", h.read(h.me))
	// Device-token management, self-scope only: tokens never expire, so
	// "sign out the lost laptop" must exist without nuking every device the
	// way a password change does. Literal segment before the {id} wildcard,
	// same ServeMux rule as /api/shares/watch. The revoke is wrapped in
	// refuseReadOnly like the password change: a revocation accepted during
	// a migration freeze would be silently undone by the cutover's account
	// re-sync, and a revocation that comes back is worse than a 409.
	// The LAN-shortcut discovery source: any signed-in account (guests
	// upload too), never the open health route (LAN topology stays off the
	// unauthenticated surface).
	mux.Handle("GET /api/local-addresses", h.auth(h.localAddresses))
	mux.Handle("GET /api/me/tokens", h.read(h.listMyTokens))
	mux.Handle("DELETE /api/me/tokens/{id}", h.write(h.revokeMyToken))
	mux.Handle("GET /api/encodes", h.auth(h.encodeLookup))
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
	mux.Handle("POST /api/shares", h.mintWrite(h.createShare))
	mux.Handle("GET /api/shares", h.read(h.listShares))
	// A literal segment, so ServeMux prefers it over the {id} wildcard below
	// regardless of registration order (pinned by a test).
	mux.Handle("GET /api/shares/watch", h.auth(h.watchShares))
	mux.Handle("GET /api/shares/changes", h.read(h.shareChanges))
	// Literal segments, same ServeMux rule as /watch: POST /api/shares/{id}
	// does not exist, but a future one must not swallow these.
	mux.Handle("POST /api/shares/delete", h.write(h.deleteShares))
	mux.Handle("POST /api/shares/edit", h.heavyWrite(h.editShares))
	mux.Handle("GET /api/shares/{id}", h.read(h.getShare))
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
	mux.Handle("PUT /api/restore/blobs/{hash}", h.heavyWrite(h.restorePutBlob))
	mux.Handle("PUT /api/restore/shares/{id}", h.heavyWrite(h.restorePutShare))
	mux.Handle("PUT /api/restore/shares/{id}/sidecars", h.heavyWrite(h.restorePutSidecars))
	mux.Handle("PUT /api/shares/{id}/files/{path...}", h.heavyWrite(h.uploadFile))
	mux.Handle("DELETE /api/shares/{id}/files/{path...}", h.write(h.deleteFile))
	mux.Handle("POST /api/shares/{id}/move", h.write(h.moveFile))
	mux.Handle("POST /api/shares/{id}/folders", h.write(h.createFolder))
	mux.Handle("DELETE /api/shares/{id}/folders/{path...}", h.write(h.deleteFolder))
	mux.Handle("POST /api/shares/{id}/batch", h.heavyWrite(h.uploadBatch))
	mux.Handle("POST /api/shares/{id}/encoded", h.heavyWrite(h.linkEncodedFile))
	mux.Handle("PUT /api/shares/{id}/poster", h.write(h.setPoster))
	// A media share's gallery sidecars. Neither is a file entry, so both
	// carry their own size cap and neither touches the quota.
	mux.Handle("POST /api/shares/{id}/thumbs", h.write(h.setThumbBatch))
	mux.Handle("PUT /api/shares/{id}/thumbs/{slug}", h.write(h.setThumb))
	mux.Handle("PUT /api/shares/{id}/gallery", h.write(h.setGallery))
	mux.Handle("GET /api/downloads", h.auth(h.shareDownloads))
	mux.Handle("GET /api/shares/{id}/poster", h.auth(h.posterForOwner))
	mux.Handle("GET /api/shares/{id}/uploads/{path...}", h.auth(h.uploadStatus))
	mux.Handle("PATCH /api/shares/{id}", h.heavyWrite(h.updateShare))
	mux.Handle("DELETE /api/shares/{id}", h.write(h.deleteShare))
	// Stream shares (server/internal/stream): relay-only, nothing lands on disk.
	// Creation is wrapped in refuseReadOnly like every other share mint: a
	// migrating source must not hand out links about to move. The job routes
	// and DELETE are NOT wrapped: an in-flight stream share keeps serving (and
	// can still be stopped) while the source is frozen for cutover.
	mux.Handle("POST /api/stream", h.write(h.createStreamShare))
	mux.Handle("GET /api/stream/{id}/jobs", h.auth(h.streamPollJobs))
	mux.Handle("POST /api/stream/jobs/{job}", h.auth(h.streamSendJob))
	mux.Handle("POST /api/stream/jobs/{job}/error", h.auth(h.streamFailJob))
	mux.Handle("PATCH /api/stream/{id}", h.write(h.patchStreamShare))
	mux.Handle("DELETE /api/stream/{id}", h.auth(h.deleteStreamShare))
	mux.Handle("GET /api/users", h.adminRead(h.listUsers))
	mux.Handle("POST /api/users", h.adminHeavyWrite(h.createUser))
	mux.Handle("GET /api/users/{name}", h.admin(h.getUser))
	mux.Handle("PATCH /api/users/{name}", h.adminHeavyWrite(h.updateUser))
	mux.Handle("DELETE /api/users/{name}", h.adminHeavyWrite(h.deleteUser))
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
	// The claim token can move the server's public address, so a device token
	// alone is not enough to read it. The handler step-up authenticates with
	// the caller's current password and second factor before returning it.
	mux.Handle("POST /api/ddns/recovery-token", h.admin(h.exportDDNSRecoveryToken))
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
	mux.Handle("PUT /api/migrate/shares/{id}", h.mig.migrateAuth(h.mig.migratePutShare))
	mux.Handle("PUT /api/migrate/shares/{id}/sidecars", h.mig.migrateAuth(h.mig.migratePutSidecars))
	mux.Handle("DELETE /api/migrate/shares/{id}", h.mig.migrateAuth(h.mig.migrateDeleteShare))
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
	mux.HandleFunc("GET /share/{id}", compressText(h.brandedNotFound(h.sharePage)))
	mux.HandleFunc("GET /share/{id}/status", compressText(h.shareStatus))
	mux.HandleFunc("GET /thumb/{id}/{slug}", h.thumbImage)
	mux.HandleFunc("GET /view/{id}/{path...}", h.brandedNotFound(h.viewFile))
	mux.HandleFunc("GET /site/{id}", h.brandedNotFound(h.siteRoot))
	mux.HandleFunc("GET /site/{id}/{path...}", h.brandedNotFound(h.siteFile))
	mux.HandleFunc("GET /download/{id}/{path...}", h.brandedNotFound(h.downloadFile))
	mux.HandleFunc("GET /zip/{id}", h.brandedNotFound(h.zipShare))
	mux.HandleFunc("POST /unlock/{id}", h.brandedNotFound(h.passwordSubmit))
	// The receive-request surface: the upload page and the one ANONYMOUS
	// write path the server has. The PUT wears the same write gates as
	// every authed write; auth itself is the request id plus the password
	// cookie when the request is protected.
	mux.HandleFunc("GET /req/{id}", compressText(h.brandedNotFound(h.receivePage)))
	mux.HandleFunc("PUT /req/{id}/files/{name}", h.anonWrite(h.receiveUpload))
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
func reqUser(r *http.Request) users.User {
	u, _ := r.Context().Value(userKey).(users.User)
	return u
}

// auth resolves the bearer token to its user (401 unknown, 403 inactive)
// and stores it in the request context.
func (h *handler) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := h.um.UserByToken(bearerToken(r))
		switch {
		case errors.Is(err, users.ErrInactive):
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
	// Whether this server has at least one folder a linked share may point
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
	if d := h.dom.Current(); d != "" {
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
	du, err := h.st.Usage()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{
		"mode": "vps", "totalBytes": du.TotalBytes, "usedBytes": du.UsedBytes,
		"freeBytes": du.FreeBytes, "hyperdropBytes": du.HyperdropBytes,
		"reservePercent": du.ReservePercent, "reserveBytes": du.ReserveBytes,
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
	// property of the server's own limits (its disk reserve, its index
	// budget), and three clients deriving them separately would drift.
	// Admin-only, like the rest of /api/usage - a guest reading how close the
	// box is to failing is a disclosure, not a feature.
	out["health"] = h.healthVerdict(du, memTotal, memAvail)
	out["shares"] = map[string]any{
		"count": h.st.CountShares(), "max": h.st.MaxShares(),
		"overCapacity": h.st.OverCapacity(),
	}
	out["index"] = indexReport(h.st)
	writeJSON(w, http.StatusOK, out)
}

// shareOut is the sanitized share view for API responses — passwordHash
// never appears here; hasPassword is the only signal a client gets.
type shareOut struct {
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
	// thumbnail without probing and 404ing per share.
	HasPoster bool `json:"hasPoster,omitempty"`
	// Media marks a GALLERY: its public link opens the pictures instead of
	// the file listing. Unlike a receive link it is NOT excluded from the
	// default listing, being an ordinary share you hand out.
	Media bool `json:"media,omitempty"`
	// Listing forces the file listing on a share of ONE file, which
	// /share/{id} otherwise redirects straight to.
	Listing bool `json:"listing,omitempty"`
	// Receive marks a REQUEST (a container strangers fill through the public
	// /req/{id} page); Note, Closed and the caps travel with it. The default
	// listing excludes requests: clients ask for them with ?kind=receive.
	Receive  bool   `json:"receive,omitempty"`
	Note     string `json:"note,omitempty"`
	Closed   bool   `json:"closed,omitempty"`
	MaxBytes int64  `json:"maxBytes,omitempty"`
	MaxFiles int    `json:"maxFiles,omitempty"`
	// Source names the server folder a LINKED share serves live; SourceMissing
	// says that folder cannot be read right now.
	Source        string `json:"source,omitempty"`
	SourceMissing bool   `json:"sourceMissing,omitempty"`
	// Sources is every source of a linked share (one entry for a
	// one-source share); with several, each file lists under its
	// source's base name.
	Sources []string `json:"sources,omitempty"`
	// Notify says whether arrivals announce themselves on the owner's
	// clients. A POINTER because it is present on receive links only and
	// ALWAYS present there: a client must read a definite value rather than
	// infer one from an absent omitempty field.
	Notify *bool `json:"notify,omitempty"`
	// SeenAt is the owner's read watermark; absent until first set.
	SeenAt *time.Time `json:"seenAt,omitempty"`
	// Incoming lists a request's uploads IN FLIGHT (claimed name, staged
	// bytes, sender's declared total), so the owner watches an upload
	// happen rather than only its result. Authed reads fill it (getShare,
	// the receive listing); it is never on any public surface.
	Incoming []incomingOut `json:"incoming,omitempty"`
	// Pending mirrors scheduled password/expiry changes — hashes stay
	// server-only, clients see only kind/when/set-vs-clear.
	Pending []pendingOut `json:"pending,omitempty"`
	Files   []fileOut    `json:"files"`
	// Folders are the share's EXPLICIT folder records (an empty folder is
	// one); folders a file path implies are read off Files. Never
	// windowed: the store caps the list.
	Folders []string `json:"folders,omitempty"`
	// FileCount and TotalSize describe the WHOLE share, always. Files may be
	// a window onto it in a listing, and then FilesTruncated says so: a
	// client showing "20,000 files" reads it from here, and one that needs
	// the paths fetches GET /api/shares/{id}, which is never capped.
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

// incomingFor maps a request's in-flight uploads for the authed DTOs; nil
// for an ordinary share so the field stays absent.
func (h *handler) incomingFor(sh store.Share) []incomingOut {
	if !sh.Receive {
		return nil
	}
	var out []incomingOut
	for _, f := range h.st.IncomingReceive(sh.ID) {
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
	// (Distinct from the share-level pending scheduled-actions array.)
	Pending bool `json:"pending,omitempty"`
	// Linked: comes from the live walk of one of the share's sources; no
	// upload, no quota, no delete.
	Linked bool `json:"linked,omitempty"`
	// CommittedAt is when the bytes landed — the Finder mount's Date
	// Modified. Absent on a pending entry and on anything committed before
	// the field existed.
	CommittedAt *time.Time `json:"committedAt,omitempty"`
	AddedAt     *time.Time `json:"addedAt,omitempty"`
	// UploadedBy groups a received file with the rest of one sender's drop.
	// Filled on RECEIVE LINKS only, by toShareOut: an owner's own upload
	// session is theirs and has no business on the wire.
	UploadedBy string `json:"uploadedBy,omitempty"`
}

func toFileOut(f store.FileEntry) fileOut {
	return fileOut{Path: f.Path, Size: f.Size, Slug: f.Slug, SHA256: f.SHA256,
		Viewable: mimetype.Viewable(f.Mime), Pending: f.Pending, Linked: f.Linked,
		CommittedAt: f.CommittedAt, AddedAt: f.AddedAt}
}

// resolvedRow is a share as the authed read routes answer it: the sanitized
// DTO plus the two per-row store lookups toShareOut deliberately leaves out
// so it stays a pure mapper. HasPoster costs one os.Stat per row, bounded by
// the caller's page limit.
func (h *handler) resolvedRow(sh store.Share, withOwner bool) shareOut {
	so := toShareOut(sh, withOwner)
	so.HasPoster = h.st.HasPoster(sh.ID)
	so.Incoming = h.incomingFor(sh)
	return so
}

func toShareOut(sh store.Share, withOwner bool) shareOut {
	files := make([]fileOut, 0, len(sh.Files))
	for _, f := range sh.Files {
		out := toFileOut(f)
		if sh.Receive {
			out.UploadedBy = f.UploadSession
		}
		files = append(files, out)
	}
	var pending []pendingOut
	for _, p := range sh.Pending {
		pending = append(pending, pendingOut{Kind: p.Kind, ApplyAt: p.ApplyAt, Clear: p.Clear})
	}
	// Totals describes the whole share whether or not Files is a window, so
	// a truncated listing row still reports real figures.
	count, total := sh.Totals()
	out := shareOut{
		ID: sh.ID, Name: sh.Name, Folder: sh.Folder, Entry: sh.Entry,
		CreatedAt: sh.CreatedAt, ModifiedAt: sh.ModifiedAt,
		ExpiresAt: sh.ExpiresAt, HasPassword: sh.PasswordHash != "",
		Media:   sh.Media,
		Listing: sh.Listing,
		Receive: sh.Receive, Note: sh.Note, Closed: sh.Closed,
		MaxBytes: sh.MaxBytes, MaxFiles: sh.MaxFiles,
		Source: sh.Source, SourceMissing: sh.SourceMissing, Sources: sh.SourceList(),
		Pending: pending, Files: files, Folders: sh.Folders,
		FileCount: count, FilesTruncated: sh.Truncated, TotalSize: total,
	}
	if sh.Receive {
		notify := !sh.NotifyOff
		out.Notify = &notify
		out.SeenAt = sh.SeenAt
	}
	if withOwner {
		out.Owner = sh.Owner
	}
	return out
}

// ownedShare loads a share for an authenticated share route and enforces
// ownership: non-admin callers only ever see their own shares — anything
// else is a plain 404, indistinguishable from a share that doesn't exist.
// ok=false means the response has been written.
func (h *handler) ownedShare(w http.ResponseWriter, r *http.Request) (store.Share, users.User, bool) {
	return h.ownedShareVia(w, r, h.st.Get)
}

// ownedShareMeta is ownedShare for the routes that never touch the file
// list (upload, encoded reuse, batch): a meta-only read, so the ownership gate on
// the per-file hot path costs O(1) instead of a full entries replay.
func (h *handler) ownedShareMeta(w http.ResponseWriter, r *http.Request) (store.Share, users.User, bool) {
	return h.ownedShareVia(w, r, h.st.GetMeta)
}

func (h *handler) ownedShareVia(w http.ResponseWriter, r *http.Request, read func(string) (store.Share, error)) (store.Share, users.User, bool) {
	u := reqUser(r)
	sh, err := read(r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErrorCode(w, http.StatusNotFound, "not-found", "share not found")
		return store.Share{}, u, false
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
		return store.Share{}, u, false
	case sh.Owner != u.Username && !u.IsAdmin():
		writeErrorCode(w, http.StatusNotFound, "not-found", "share not found")
		return store.Share{}, u, false
	}
	return sh, u, true
}

// clampExpiry enforces a max share lifetime (0 = unlimited): the effective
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

// updateShare edits an existing share's password/expiry — immediately, or
// scheduled via applyInSeconds (the server applies it later; the client can
// be offline). Editing an already-expired-but-unswept share is allowed and
// can rescue it by setting a new expiry.
// shareUpdate is the PATCH /api/shares/{id} body. A named type rather than an
// anonymous struct so the questions asked of it (is anything set? which fields
// belong to a receive link?) can be methods beside the fields they read,
// instead of three long conjunctions inside the handler.
type shareUpdate struct {
	// Pointer semantics: absent = leave unchanged. "" removes the
	// password; expiresInSeconds 0 removes the expiry.
	Password         *string `json:"password"`
	ExpiresInSeconds *int64  `json:"expiresInSeconds"`
	// ApplyInSeconds > 0 schedules the change(s) instead of applying now.
	ApplyInSeconds int64 `json:"applyInSeconds"`
	// CancelPending: "password" | "expiry" | "all".
	CancelPending string `json:"cancelPending"`
	// Name: absent = unchanged. Unlike Password, "" is NOT "remove": a
	// share has to have a name, so an empty one is a 400.
	Name *string `json:"name"`
	// Entry: absent = unchanged, "" = back to the file listing, a relpath
	// = the page /share opens. Not checked against the file list, which may
	// legitimately be empty when this is set: /share resolves it at serve time.
	Entry *string `json:"entry"`
	// Closed/Note mutate a receive request (refused on ordinary shares):
	// closed stops the /req page accepting uploads, note is its message.
	Closed *bool   `json:"closed"`
	Note   *string `json:"note"`
	// Notify/SeenAt are receive-link fields like Closed and Note.
	Notify *bool      `json:"notify"`
	SeenAt *time.Time `json:"seenAt"`
	// Sources replaces the share's sources, validated exactly like create.
	// Refused on a receive link. An empty list is a share with no sources.
	Sources *[]string `json:"sources"`
	// Media turns the share into a GALLERY, or back into a file listing.
	// Asymmetric on purpose: false is always allowed, because a listing
	// renders anything, while true is gated on every file that would be
	// TILED being one a browser plays (see galleryRefusal).
	Media *bool `json:"media"`
	// Listing makes a one-file share open its file listing rather than
	// the file. Symmetric, unlike Media: a listing renders anything, so
	// both directions are always allowed.
	Listing *bool `json:"listing"`
}

// any reports whether the request asks for anything at all. Every field is a
// pointer or a zero-meaning-absent scalar, so "nothing to change" is a real
// state a client can send by accident.
func (u shareUpdate) any() bool {
	return u.Password != nil || u.ExpiresInSeconds != nil || u.CancelPending != "" ||
		u.Name != nil || u.Entry != nil || u.Closed != nil || u.Note != nil ||
		u.Notify != nil || u.SeenAt != nil || u.Media != nil || u.Listing != nil ||
		u.Sources != nil
}

// receiveOnly reports whether the request touches a field that exists only on
// a receive link.
func (u shareUpdate) receiveOnly() bool {
	return u.Closed != nil || u.Note != nil || u.Notify != nil || u.SeenAt != nil
}

// publishOnly reports whether the request touches a field that only a
// PUBLISHED share has. A receive link's content is never served, so none of
// these can apply to one.
func (u shareUpdate) publishOnly() bool {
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
func (u shareUpdate) options(name, passwordHash string, ownerTTL int64, now time.Time) store.UpdateOptions {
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

func (h *handler) updateShare(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	owned, caller, ok := h.ownedShare(w, r)
	if !ok {
		return
	}
	// The max-lifetime clamp follows the share OWNER's limit — an admin
	// editing a user's share cannot exceed what that user could set.
	ownerTTL := caller.MaxShareTTLSeconds
	if owned.Owner != caller.Username {
		if ou, err := h.um.Get(owned.Owner); err == nil {
			ownerTTL = ou.MaxShareTTLSeconds
		} else {
			ownerTTL = 0
		}
	}
	var req shareUpdate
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
	if req.Sources != nil {
		if owned.Receive {
			writeErrorCode(w, http.StatusBadRequest, "source-exclusive", "a receive link takes no sources")
			return
		}
		anyDir, ok := h.checkSources(w, caller, *req.Sources)
		if !ok {
			return
		}
		sourcesFolder = anyDir
	}
	if owned.Receive {
		// A request's content is never published, so the publish-side fields
		// cannot apply: no entry page, no expiry, and nothing schedulable
		// (open/closed takes effect the moment it is set).
		if req.publishOnly() {
			writeError(w, http.StatusBadRequest,
				"a receive request takes no entry, gallery, listing, expiry or scheduled change")
			return
		}
	} else if req.receiveOnly() {
		writeError(w, http.StatusBadRequest,
			"closed, note, notify and seenAt apply to receive links only")
		return
	}
	// After the receive refusal above, so a receive link is turned away for
	// being one rather than for having no pictures to show.
	if req.Media != nil && *req.Media && !owned.Media {
		if code, msg := galleryRefusal(owned); code != "" {
			writeErrorCode(w, http.StatusBadRequest, code, msg)
			return
		}
	}
	if req.Note != nil && len(strings.TrimSpace(*req.Note)) > receiveNoteLimit {
		writeError(w, http.StatusBadRequest, "note too long (limit 500 characters)")
		return
	}
	if req.Entry != nil && *req.Entry != "" && !store.ValidRelPath(*req.Entry) {
		writeError(w, http.StatusBadRequest, "entry must be a relative path inside the share")
		return
	}
	if req.ApplyInSeconds < 0 || (req.ExpiresInSeconds != nil && *req.ExpiresInSeconds < 0) {
		writeError(w, http.StatusBadRequest, "negative duration")
		return
	}
	var newName string
	if req.Name != nil {
		var err error
		if newName, err = cleanShareName(*req.Name); err != nil {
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

	var sh store.Share
	apply := func(f func() (store.Share, error)) bool {
		sh, err = f()
		if errors.Is(err, store.ErrNotFound) {
			writeErrorCode(w, http.StatusNotFound, "not-found", "share not found")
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
		if !apply(func() (store.Share, error) { return h.st.CancelPending(id, req.CancelPending) }) {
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
		if !apply(func() (store.Share, error) { return h.st.UpdateShare(id, opts) }) {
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
			if !apply(func() (store.Share, error) { return h.st.SchedulePendingActions(id, actions...) }) {
				return
			}
		}
	}

	if sh.ID == "" { // only a cancel of nothing, or no-op combination
		if !apply(func() (store.Share, error) { return h.st.Get(id) }) {
			return
		}
	}
	// The full resolved row, not the bare DTO: clients persist this response
	// into their replicas as a whole-row overwrite, so a missing hasPoster or
	// incoming here would erase state the listing had already delivered.
	writeJSON(w, http.StatusOK, h.resolvedRow(sh, caller.IsAdmin()))
}

// Manifest bounds for share creation. maxManifestFiles is what the per-share
// meta.json can carry sanely: every commit rewrites the WHOLE file, so entry
// count is quadratic work over the life of a share. createBodyLimit is sized
// to hold that many entries with room to spare (~90 bytes each) plus the rest
// of the request.
const (
	maxManifestFiles = 10000
	createBodyLimit  = 4 << 20
)

// Bounds for a STREAM share's manifest, which is the whole share: every file
// the relay will ever serve is described in the create (or addFiles) request,
// with mime and mtime beside path and size, and nothing arrives later. The
// stored caps above size an OPTIONAL early-links manifest a client skips for
// a big folder; a stream client cannot skip it, and an ordinary project
// folder (node_modules, .git) runs to tens of thousands of files. What bounds
// a stream manifest is the registry's memory (about 250 B an entry for the
// life of the relay, so ~25 MB at the cap, times the per-owner share cap) and
// the listing page rendered from it (about 330 B a row); the byte bound
// leaves room for the long paths a dependency tree has.
const (
	streamManifestMaxFiles = 100000
	streamBodyLimit        = 64 << 20
)

func (h *handler) createShare(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string `json:"name"`
		Folder bool   `json:"folder"`
		// Entry: the relpath /share/{id} opens instead of the listing. Set at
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
		// Media creates a GALLERY: /share/{id} renders the pictures instead
		// of the file listing. Declared here and nowhere else, because the
		// client acts on it before the first byte is uploaded.
		Media bool `json:"media"`
		// Listing forces the file listing on a share of ONE file, which
		// /share/{id} otherwise redirects straight to.
		Listing bool `json:"listing"`
		// Receive creates a REQUEST: a container strangers fill through the
		// public /req/{id} page. Note is the page's message; the caps bound
		// what the request accepts in total (defaults when 0).
		Receive  bool   `json:"receive"`
		Note     string `json:"note"`
		MaxBytes int64  `json:"maxBytes"`
		MaxFiles int    `json:"maxFiles"`
		// Source creates a LINKED share of a folder or file already on the
		// server's disk: no manifest, no receive flag and no reservation,
		// because there is nothing to upload.
		Source string `json:"source"`
		// Sources makes ONE linked share of several picks at once; each
		// lists under its own name. Exclusive with Source.
		Sources []string `json:"sources"`
	}
	// A LimitReader would truncate an oversized manifest into invalid JSON and
	// report it as a syntax error — which is exactly how a 765k-file folder
	// share used to fail. MaxBytesReader makes the size the error.
	if body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, createBodyLimit)); err != nil {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "body-too-large",
			fmt.Sprintf("share request too large (limit %d bytes) — send at most %d files in the manifest",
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
			fmt.Sprintf("manifest has %d files, the limit is %d — create the share without a manifest and upload into it",
				len(req.Files), maxManifestFiles))
		return
	}
	if req.Entry != "" && !store.ValidRelPath(req.Entry) {
		writeError(w, http.StatusBadRequest, "entry must be a relative path inside the share")
		return
	}
	// A name is optional at creation (a client may simply not send one), but
	// one that arrives must be usable: the same rule the rename path applies.
	if req.Name != "" {
		clean, err := cleanShareName(req.Name)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		req.Name = clean
	}
	// A gallery is a published page, and both of these answer the same
	// question it does: a receive link is never served publicly at all, and
	// an entry names some other page as the landing one.
	if refuseOpens(w, linkOpens{Listing: req.Listing, Entry: req.Entry != "",
		Gallery: req.Media, Receive: req.Receive}) {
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
		if req.Receive {
			writeErrorCode(w, http.StatusBadRequest, "source-exclusive",
				"a receive link takes no sources")
			return
		}
		anyDir, ok := h.checkSources(w, reqUser(r), sources)
		if !ok {
			return
		}
		// A share of several sources, or of a source beside uploads, is a
		// folder: it lists more than one thing.
		req.Folder = req.Folder || anyDir || len(sources) > 1 || len(req.Files) > 0
		created := store.Share{Source: sources[0], Sources: sources}
		for _, f := range req.Files {
			if h.refuseSourceName(w, created, f.Path) {
				return
			}
		}
	}
	if req.Receive {
		// A request carries none of a share's publish-side machinery: no
		// manifest (nothing is known up front), no entry page (its content
		// is never served publicly), no expiry (close is the off switch),
		// and no reservation (the owner is not about to upload).
		if len(req.Files) > 0 || req.Entry != "" || req.ExpiresInSeconds != 0 || req.ReserveBytes != 0 {
			writeError(w, http.StatusBadRequest, "a receive request takes no manifest, entry, expiry or reservation")
			return
		}
		// The name titles the upload page, so unlike a share there is no
		// filename to fall back on.
		if req.Name == "" {
			writeError(w, http.StatusBadRequest, "a receive request needs a name")
			return
		}
		req.Note = strings.TrimSpace(req.Note)
		if len(req.Note) > receiveNoteLimit {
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
		writeError(w, http.StatusBadRequest, "note and caps apply to receive requests only")
		return
	}
	u := reqUser(r)
	// Rate-limited per account, admin exempt (they own the box). Quotas cap
	// how much a guest can STORE; this caps how fast they can create.
	if !u.IsAdmin() && h.limits.create != nil {
		if retry, ok := h.limits.create.allow(u.Username, time.Now()); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(retry.Round(time.Second)/time.Second)))
			writeErrorCode(w, http.StatusTooManyRequests, "rate-limited",
				"too many shares created just now — wait a moment and try again")
			return
		}
	}
	opts := store.CreateOptions{Name: req.Name, Owner: u.Username, Folder: req.Folder,
		Entry:   req.Entry,
		Media:   req.Media,
		Listing: req.Listing,
		Receive: req.Receive, Note: req.Note,
		MaxBytes: req.MaxBytes, MaxFiles: req.MaxFiles,
		Sources: sources}
	for _, f := range req.Files {
		opts.Files = append(opts.Files, store.PendingFile{Path: f.Path, Size: f.Size})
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
	opts.ExpiresAt = clampExpiry(u.MaxShareTTLSeconds, opts.ExpiresAt, time.Now())
	sh, err := h.st.CreateShare(opts)
	if errors.Is(err, store.ErrBadRequest) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if sh.Linked() {
		// The create response carries the first walk of the source, the
		// same as any later read: a client that lists what it just made
		// must see the files without a second round trip. A share the
		// server just created but cannot read back is an error: a later
		// GET would 500 the same way.
		walked, err := h.st.Get(sh.ID)
		if err != nil {
			_ = h.st.Delete(sh.ID)
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		sh = walked
		// refuseOpens only checks the exclusivity of Entry/Listing/Gallery/
		// Receive; a linked share's files are only known after this walk,
		// so gallery playability is gated here instead, exactly as PATCH
		// gates it against an ordinary share's already-uploaded files.
		if req.Media {
			if code, msg := galleryRefusal(sh); code != "" {
				_ = h.st.Delete(sh.ID)
				writeErrorCode(w, http.StatusBadRequest, code, msg)
				return
			}
		}
	}
	if req.ReserveBytes > 0 {
		if err := h.st.Reserve(sh.ID, sh.Owner, req.ReserveBytes); err != nil {
			_ = h.st.Delete(sh.ID)
			switch {
			case errors.Is(err, store.ErrQuota):
				writeErrorCode(w, http.StatusInsufficientStorage, "quota", err.Error())
			case errors.Is(err, store.ErrShareTooBig):
				writeErrorCode(w, http.StatusRequestEntityTooLarge, "share-too-big", err.Error())
			default:
				// The one upload failure a server OWNER can act on, so it
				// carries a code: the app turns it into a migration action.
				writeErrorCode(w, http.StatusInsufficientStorage, "no-space",
					spaceMessage(err, u.IsAdmin()))
			}
			return
		}
	}
	writeJSON(w, http.StatusCreated, h.resolvedRow(sh, u.IsAdmin()))
}

// getShare returns one share by ID — the single-share read the client uses
// after a replace/edit, so it doesn't fetch the whole listing for one entry.
func (h *handler) getShare(w http.ResponseWriter, r *http.Request) {
	sh, u, ok := h.ownedShare(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, h.resolvedRow(sh, u.IsAdmin()))
}

// Listing page bounds: an absent/invalid limit gets the default; nothing can
// ask for more than listMaxLimit rows in one response. Clients page with
// offset until they have total.
const (
	listDefaultLimit = 500
	listMaxLimit     = 2000
)

// File bounds on a listing. Rows bound the page in SHARES; these bound it in
// FILES, which nothing did: 500 rows over 20,000-file shares builds ten
// million file entries for one response, about 4 GB, and it is reachable from
// the app's ordinary Shared Files screen.
//
// Two ceilings, because neither covers the other. The per-share cap stops one
// fat share; the page budget stops many medium ones (listMaxLimit rows at the
// per-share cap is still 200,000 entries). A row past the cap reports its true
// fileCount and totalSize with filesTruncated set, and clients fetch the whole
// record with GET /api/shares/{id}, which is never capped.
//
// Vars, not consts, only so tests can shrink them; nothing on the request path
// writes them.
var (
	listMaxFilesPerShare = defaultMaxFilesPerShare
	listMaxFilesPerPage  = defaultMaxFilesPerPage
)

const (
	defaultMaxFilesPerShare = 100
	defaultMaxFilesPerPage  = 50_000
)

// listShares returns one page of the caller's shares, newest first; admin
// sees everyone's, with the owner on each entry. Response: {shares, total,
// offset, totalBytes} - total counts everything the query matches (so
// clients know how far the pages go), totalBytes is the account-scope
// committed byte total, independent of any name filter.
func (h *handler) listShares(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	q := store.ListQuery{Name: r.URL.Query().Get("q"), Limit: listDefaultLimit,
		MaxFiles: listMaxFilesPerShare, MaxPageFiles: listMaxFilesPerPage}
	// The default listing is ordinary shares only; requests are their own
	// scope (?kind=receive), so no existing consumer ever sees them.
	switch kind := r.URL.Query().Get("kind"); kind {
	case "", store.KindReceive:
		q.Kind = kind
	default:
		writeError(w, http.StatusBadRequest, "kind takes receive")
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
	shares, total, err := h.st.ListPage(q)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var totalBytes int64
	if u.IsAdmin() {
		totalBytes, _ = h.st.TotalUsage()
	} else {
		totalBytes, _ = h.st.OwnerUsage(u.Username)
	}
	out := make([]shareOut, 0, len(shares))
	for _, sh := range shares {
		out = append(out, h.resolvedRow(sh, u.IsAdmin()))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"shares": out, "total": total, "offset": q.Offset, "totalBytes": totalBytes,
	})
}

func (h *handler) uploadFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rel := r.PathValue("path")
	sh, _, ok := h.ownedShareMeta(w, r)
	if !ok {
		return
	}
	if !h.prepareUpload(w, sh, rel) {
		return
	}
	// ?replaces=<oldpath>: once this upload commits, the new file inherits
	// oldpath's public slug and oldpath is removed — links keep working.
	// ?replaceAll=1: on commit the new file becomes the share's ONLY file
	// (slug inheritance per store.ReplaceAll) — whole-share replacement.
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
	expected := r.ContentLength
	if decoded {
		expected = -1 // wire length says nothing about the stored (original) size
	}

	// What the client says this file was ENCODED FROM. Query parameters rather
	// than headers to sit beside ?replaces= and ?replaceAll=, and both are
	// unverifiable assertions, which is why the index over them is per owner
	// (see store/sourceindex.go).
	cm := store.CommitMeta{
		SourceSHA256:  strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sourceSha256"))),
		EncodeProfile: strings.TrimSpace(r.URL.Query().Get("encodeProfile")),
		UploadSession: r.Header.Get("Upload-Session"),
	}
	if !validSourceMeta(cm) {
		writeError(w, http.StatusBadRequest, "invalid sourceSha256 or encodeProfile")
		return
	}
	if !validUploadSession(cm.UploadSession) {
		writeError(w, http.StatusBadRequest, "invalid Upload-Session")
		return
	}

	// Offset mode (resumable): Upload-Offset + Upload-Total headers append to
	// the pending .part; header-less PUT keeps legacy full-replace semantics.
	offH, totH := r.Header.Get("Upload-Offset"), r.Header.Get("Upload-Total")
	if (offH == "") != (totH == "") {
		writeError(w, http.StatusBadRequest, "Upload-Offset and Upload-Total must be sent together")
		return
	}
	if offH != "" {
		offset, err1 := strconv.ParseInt(offH, 10, 64)
		total, err2 := strconv.ParseInt(totH, 10, 64)
		if err1 != nil || err2 != nil || offset < 0 || total <= 0 || offset > total {
			writeError(w, http.StatusBadRequest, "invalid Upload-Offset/Upload-Total")
			return
		}
		entry, committed, err := h.st.AddFileAt(id, rel, body, offset, total, cm)
		var oe *store.OffsetError
		switch {
		case errors.As(err, &oe):
			writeJSON(w, http.StatusConflict, map[string]any{"error": "offset mismatch", "offset": oe.Offset})
		case err != nil:
			h.writeUploadError(w, err)
		case !committed:
			writeJSON(w, http.StatusAccepted, map[string]any{"offset": entry.Size})
		default:
			entry, ok := h.applyReplaces(w, id, rel, replaces, replaceAll, entry)
			if !ok {
				return
			}
			h.writeUploadDone(w, entry)
		}
		return
	}

	entry, err := h.st.AddFile(id, rel, body, expected, cm)
	if err != nil {
		h.writeUploadError(w, err)
		return
	}
	entry, ok = h.applyReplaces(w, id, rel, replaces, replaceAll, entry)
	if !ok {
		return
	}
	h.writeUploadDone(w, entry)
}

// applyReplaces runs the ?replaces= slug transfer (or the ?replaceAll=1
// whole-share collapse) after a committed upload, returning the entry with
// its final (inherited) slug. ok=false means it already wrote an error
// response.
func (h *handler) applyReplaces(w http.ResponseWriter, id, rel, replaces string, replaceAll bool, entry store.FileEntry) (store.FileEntry, bool) {
	if replaces == "" && !replaceAll {
		return entry, true
	}
	var sh store.Share
	var err error
	if replaceAll {
		sh, err = h.st.ReplaceAll(id, rel)
	} else {
		sh, err = h.st.ReplaceEntry(id, rel, replaces)
	}
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrBadRequest):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return entry, false
	}
	for _, f := range sh.Files {
		if f.Path == rel {
			entry = f
			break
		}
	}
	return entry, true
}

// linkEncodedFile commits an earlier encode owned by this account into a new
// share. This is narrowly scoped encode reuse, not a general content-hash
// upload shortcut.
func (h *handler) linkEncodedFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path          string `json:"path"`
		SourceSHA256  string `json:"sourceSha256"`
		EncodeProfile string `json:"encodeProfile"`
	}
	sh, user, ok := h.ownedShareMeta(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || json.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !h.prepareUpload(w, sh, req.Path) {
		return
	}
	cm := store.CommitMeta{
		SourceSHA256:  strings.ToLower(strings.TrimSpace(req.SourceSHA256)),
		EncodeProfile: strings.TrimSpace(req.EncodeProfile),
	}
	if !validSourceMeta(cm) || cm.SourceSHA256 == "" {
		writeError(w, http.StatusBadRequest, "invalid sourceSha256 or encodeProfile")
		return
	}
	sha, ok := h.st.EncodeFor(user.Username, cm.SourceSHA256, cm.EncodeProfile)
	if !ok {
		writeError(w, http.StatusNotFound, "no encode for that source")
		return
	}
	size := h.st.BlobSize(sha)
	if size <= 0 {
		writeError(w, http.StatusNotFound, "no blob")
		return
	}
	entry, err := h.st.LinkExisting(r.PathValue("id"), req.Path, sha, size, cm)
	switch {
	case errors.Is(err, store.ErrNoBlob):
		writeError(w, http.StatusNotFound, "no blob")
	case errors.Is(err, store.ErrNotFound):
		writeErrorCode(w, http.StatusNotFound, "not-found", "share not found")
	case errors.Is(err, store.ErrBadRequest):
		writeError(w, http.StatusBadRequest, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		h.writeUploadDone(w, entry)
	}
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
// code and the message an upload reports. ONE table: the single-file route and
// the batch route answer the same store calls and must answer them alike, and
// the code half of that contract is what clients branch on (ServerErrorText).
// The batch route used to carry its own copy without the codes at all.
func storeErrStatus(err error) (status int, code, msg string) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, "not-found", "share not found"
	case errors.Is(err, store.ErrBadRequest):
		return http.StatusBadRequest, "", err.Error()
	case errors.Is(err, store.ErrQuota):
		return http.StatusInsufficientStorage, "quota", err.Error()
	case errors.Is(err, store.ErrShareTooBig):
		return http.StatusRequestEntityTooLarge, "share-too-big", err.Error()
	case errors.Is(err, store.ErrDiskFull):
		return http.StatusRequestEntityTooLarge, "", err.Error()
	default:
		return http.StatusInternalServerError, "", err.Error()
	}
}

// writeUploadError maps store errors to upload HTTP statuses.
func (h *handler) writeUploadError(w http.ResponseWriter, err error) {
	status, code, msg := storeErrStatus(err)
	if code != "" {
		writeErrorCode(w, status, code, msg)
		return
	}
	writeError(w, status, msg)
}

// writeUploadDone sends the 201 upload response, echoing the stored size (the
// client hard-fails on mismatch) and the file's public slug.
func (h *handler) writeUploadDone(w http.ResponseWriter, entry store.FileEntry) {
	writeJSON(w, http.StatusCreated, map[string]any{
		"path": entry.Path, "size": entry.Size, "slug": entry.Slug,
		"sha256": entry.SHA256, "viewable": mimetype.Viewable(entry.Mime)})
}

// uploadStatus tells a resuming client where an upload stands: pending bytes
// on disk, or complete with the committed size + slug (covers "the final PUT
// succeeded but the response was lost").
func (h *handler) uploadStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rel := r.PathValue("path")
	sh, _, ok := h.ownedShare(w, r)
	if !ok {
		return
	}
	session := r.URL.Query().Get("session")
	if !validUploadSession(session) {
		writeError(w, http.StatusBadRequest, "invalid session")
		return
	}
	pending, err := h.st.PendingSize(id, rel)
	if errors.Is(err, store.ErrBadRequest) {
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
		if h.st.PartSession(id, rel) != session {
			pending = 0
		}
		writeJSON(w, http.StatusOK, map[string]any{"offset": pending, "complete": false})
		return
	}
	for _, f := range sh.Files {
		if f.Path == rel {
			// The committing session travels back so a client whose commit
			// response was lost can tell its own commit from another
			// device's same-size one.
			writeJSON(w, http.StatusOK, map[string]any{
				"offset": f.Size, "complete": true, "size": f.Size, "slug": f.Slug,
				"viewable": mimetype.Viewable(f.Mime), "session": f.UploadSession})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"offset": 0, "complete": false})
}

// validUploadSession bounds the client-minted upload-session identity: absent
// is fine (a sessionless legacy client), anything present must look like the
// opaque token it is meant to be, never free text.
func validUploadSession(s string) bool {
	if len(s) > 64 {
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

func (h *handler) deleteShare(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.ownedShare(w, r); !ok {
		return
	}
	err := h.st.Delete(r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErrorCode(w, http.StatusNotFound, "not-found", "share not found")
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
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
