package api

import (
	"fmt"

	"hyperdrop/server/internal/metadb"
)

// ownerRoom is the advisory quota check before bytes are staged: the
// account's quota and its per-drop cap against the counters. CommitFile
// enforces both inside the writing transaction; this only spares a client
// an upload that would be refused at the end.
func (h *handler) ownerRoom(u metadb.User, dropID string, bytes int64) error {
	if u.QuotaBytes > 0 {
		usage, err := h.db.Usage(u.Username)
		if err == nil && usage.Bytes+bytes > u.QuotaBytes {
			return fmt.Errorf("%w: this account holds %d of %d bytes", metadb.ErrQuota, usage.Bytes, u.QuotaBytes)
		}
	}
	if u.MaxDropBytes > 0 {
		// The head counters; one file row keeps the read small.
		d, err := h.db.DropCapped(dropID, 1)
		if err == nil && d.Bytes+bytes > u.MaxDropBytes {
			return fmt.Errorf("%w: a drop may hold %d bytes", metadb.ErrDropTooBig, u.MaxDropBytes)
		}
	}
	return nil
}

// admitBytes is what every upload runs before it stages: the owner's room,
// then the disk's (dropfs.CheckSpace, which counts the drop's own
// reservation as already paid for).
func (h *handler) admitBytes(u metadb.User, dropID string, bytes int64) error {
	if err := h.ownerRoom(u, dropID, bytes); err != nil {
		return err
	}
	return h.fs.CheckSpace(dropID, bytes)
}
