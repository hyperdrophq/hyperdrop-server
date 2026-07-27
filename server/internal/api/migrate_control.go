// Source side of a server-to-server migration: the admin routes that start,
// watch, cut over and cancel a migration. The work itself runs DETACHED in a
// goroutine, exactly like provisioning — a client network cut must not be able
// to kill a migration that is hours into someone's only copy of their data.
package api

import "sync"

// migrateCtl guards the single in-flight controller.
type migrateCtl struct {
	mu sync.Mutex
}
