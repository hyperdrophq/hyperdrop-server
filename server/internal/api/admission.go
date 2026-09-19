package api

import (
	"fmt"

	"hyperdrop/server/internal/metadb"
)

// ownerRoom is the advisory quota check before bytes are staged: the
// account's quota and its per-drop cap against the counters, less what the
// path this upload writes already holds, since an overwrite costs the
// difference rather than the whole file. rel is "" for a check that names
// no path (a drop's reservation). Both reads are bounded, one row and one
// drop head, because this runs on every PUT and on every batch entry.
// CommitFile enforces both inside the writing transaction; this only
// spares a client an upload that would be refused at the end.
func (h *handler) ownerRoom(u metadb.User, dropID, rel string, bytes int64) error {
	if u.QuotaBytes <= 0 && u.MaxDropBytes <= 0 {
		return nil
	}
	var old int64
	if rel != "" {
		if f, err := h.db.File(dropID, rel); err == nil && !f.Pending {
			old = f.Size
		}
	}
	if u.QuotaBytes > 0 {
		usage, err := h.db.Usage(u.Username)
		if err == nil && usage.Bytes-old+bytes > u.QuotaBytes {
			return fmt.Errorf("%w: this account holds %d of %d bytes", metadb.ErrQuota, usage.Bytes, u.QuotaBytes)
		}
	}
	if u.MaxDropBytes > 0 {
		// The head counters; one file row keeps the read small.
		d, err := h.db.DropCapped(dropID, 1)
		if err == nil && d.Bytes-old+bytes > u.MaxDropBytes {
			return fmt.Errorf("%w: a drop may hold %d bytes", metadb.ErrDropTooBig, u.MaxDropBytes)
		}
	}
	return nil
}

// admitBytes is what every upload runs before it stages: the owner's room
// for rel, then the disk's (dropfs.CheckSpace, which counts the drop's own
// reservation as already paid for).
func (h *handler) admitBytes(u metadb.User, dropID, rel string, bytes int64) error {
	if err := h.ownerRoom(u, dropID, rel, bytes); err != nil {
		return err
	}
	return h.fs.CheckSpace(dropID, bytes)
}
