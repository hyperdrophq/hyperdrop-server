package api

import (
	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/dropfs"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/migrate"
	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
)

// migration is the server-to-server migration surface: the SOURCE's control
// endpoints (start, cutover, rollback, finish) and the DESTINATION's import
// ones (blobs, drops, users, identity, finalize).
//
// Its own type because its state is its own. A destination's open import
// session and a source's single in-flight controller mean nothing to any other
// route, and while all 173 methods hung off one handler, twofactor.go could
// reach them as easily as this file can. Nothing went wrong; nothing stopped it
// either.
//
// It carries the shared collaborators it actually uses rather than a pointer
// back to the handler, which is the difference between naming the seam and
// having one: from in here the stream registry, the commit cache, the watch
// state and the rate limiters are simply not reachable.
type migration struct {
	db      *metadb.DB
	fs      *dropfs.FS
	st      *store.Store
	um      *users.Manager
	dom     *domain.Manager
	ddns    *ddns.Updater
	version string
	// dep is where this server is installed: the migration writes its state
	// and session files under DataDir and copies the CertMagic tree from it.
	dep Deployment

	// sessions holds the destination-side import session; nil when the server
	// was built without the migration surface.
	sessions *migrate.SessionStore
	// ctl guards the single in-flight source-side controller.
	ctl migrateCtl
}
