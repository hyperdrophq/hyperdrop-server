package main

import (
	"log"
	"strings"
	"sync/atomic"
	"time"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/housekeep"
	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/sharefs"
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
