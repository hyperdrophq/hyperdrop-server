package store

import (
	"errors"
	"fmt"
	"hyperdrop/server/internal/bytefmt"
	"time"
)

// Upload space reservations: a client about to send N bytes reserves them
// at share creation, so two clients uploading into the same nearly-full
// disk fail fast at admission instead of both dying at 75%. In-memory by
// design — a server restart drops them and resumable uploads simply
// re-establish theirs; this is an admission check, not a ledger.

// ErrNoSpace: the reservation doesn't fit into what's usable right now.
var ErrNoSpace = errors.New("not enough space on the server")

// reservationIdle: a reservation with no upload activity this long is
// dropped by the housekeeping sweep (crashed clients can't pin space).
const reservationIdle = 15 * time.Minute

// reserveFloorBytes: on real disks the percentage reserve gets an absolute
// floor — logs, apt cache and journal growth don't scale with disk size.
// Only applied to disks big enough for it to make sense (>4 GB), so tiny
// test filesystems keep the pure percentage.
const reserveFloorBytes int64 = 1 << 30

type reservation struct {
	bytes        int64
	owner        string
	lastActivity time.Time
}

// systemReserve is the bytes kept free for the system: max(percent, 1 GB
// floor on real disks).
func (s *Store) systemReserve(total int64) int64 {
	if s.ReservePercent <= 0 {
		return 0
	}
	r := total * int64(s.ReservePercent) / 100
	if total > 4*reserveFloorBytes && r < reserveFloorBytes {
		r = reserveFloorBytes
	}
	return r
}

// reservedByOthers sums live reservations except the given share's own.
func (s *Store) reservedByOthers(shareID string) int64 {
	s.resMu.Lock()
	defer s.resMu.Unlock()
	var sum int64
	for id, r := range s.reservations {
		if id != shareID && time.Since(r.lastActivity) <= reservationIdle {
			sum += r.bytes
		}
	}
	return sum
}

// Reserve admits an upload of `bytes` for the share, checking the owner's
// per-share cap and quota before the disk itself. Fails with ErrShareTooBig,
// ErrQuota, or an actionable ErrNoSpace. Re-reserving replaces the share's
// existing hold.
//
// The sum of other holds and the recording of this one happen under ONE
// resMu hold: as separate steps, two creations racing into the last usable
// bytes each summed "nothing promised yet" and were both admitted. (The disk
// probe stays outside the lock - a syscall's answer does not change with it.)
func (s *Store) Reserve(shareID, owner string, bytes int64) error {
	if bytes <= 0 {
		return nil
	}
	if err := s.checkOwnerLimits(shareID, owner, bytes, 0, 0); err != nil {
		return err
	}
	haveProbe := false
	var free, total int64
	if s.DiskSpace != nil {
		if f, tot, err := s.DiskSpace(s.dataDir); err == nil {
			free, total, haveProbe = f, tot, true
		}
		// Probe trouble never blocks; the write itself will fail.
	}
	s.resMu.Lock()
	defer s.resMu.Unlock()
	if haveProbe {
		var promised int64
		for id, r := range s.reservations {
			if id != shareID && time.Since(r.lastActivity) <= reservationIdle {
				promised += r.bytes
			}
		}
		usable := free - promised - s.systemReserve(total)
		if bytes > usable {
			if promised > 0 {
				return fmt.Errorf("%w: it has %s usable right now (%s already promised to other uploads in progress) and this upload needs %s",
					ErrNoSpace, fmtBytes(max(usable, 0)), fmtBytes(promised), fmtBytes(bytes))
			}
			return fmt.Errorf("%w: it has %s usable and this upload needs %s. Free up space, or move to a bigger server",
				ErrNoSpace, fmtBytes(max(usable, 0)), fmtBytes(bytes))
		}
	}
	if s.reservations == nil {
		s.reservations = map[string]reservation{}
	}
	s.reservations[shareID] = reservation{bytes: bytes, owner: owner, lastActivity: time.Now()}
	return nil
}

// reservedForOwner sums the owner's live holds, excluding exceptShare's own
// (a re-reserve or an upload within an existing hold must not double-count
// itself).
func (s *Store) reservedForOwner(owner, exceptShare string) int64 {
	s.resMu.Lock()
	defer s.resMu.Unlock()
	var sum int64
	for id, r := range s.reservations {
		if r.owner == owner && id != exceptShare && time.Since(r.lastActivity) <= reservationIdle {
			sum += r.bytes
		}
	}
	return sum
}

// checkOwnerLimits enforces the owner's per-share cap and storage quota for
// `bytes` about to enter shareID. shareCommitted is the share's committed
// size excluding a file being replaced; usedCredit is that replaced file's
// size (already inside OwnerUsage, about to be freed).
func (s *Store) checkOwnerLimits(shareID, owner string, bytes, shareCommitted, usedCredit int64) error {
	if s.Limits == nil || bytes <= 0 {
		return nil
	}
	quota, maxShare := s.Limits(owner)
	if maxShare > 0 && shareCommitted+bytes > maxShare {
		return fmt.Errorf("%w: this share would be %s and the limit for your account is %s per share",
			ErrShareTooBig, fmtBytes(shareCommitted+bytes), fmtBytes(maxShare))
	}
	if quota > 0 {
		used, _ := s.OwnerUsage(owner)
		used = max(used-usedCredit, 0)
		promised := s.reservedForOwner(owner, shareID)
		if used+promised+bytes > quota {
			left := max(quota-used-promised, 0)
			return fmt.Errorf("%w: %s of your %s quota is left and this upload needs %s",
				ErrQuota, fmtBytes(left), fmtBytes(quota), fmtBytes(bytes))
		}
	}
	return nil
}

// TouchReservation marks upload activity (PUTs call it) so a live upload's
// hold never expires under it.
func (s *Store) TouchReservation(shareID string) {
	s.resMu.Lock()
	if r, ok := s.reservations[shareID]; ok {
		r.lastActivity = time.Now()
		s.reservations[shareID] = r
	}
	s.resMu.Unlock()
}

// ConsumeReservation shrinks a share's hold by bytes that have landed on
// disk (recordFile calls it on every commit) — otherwise committed files
// stay double-counted (on disk AND in the hold) against other uploads'
// admission checks until the hold idles out. The hold is deleted at 0.
func (s *Store) ConsumeReservation(shareID string, bytes int64) {
	if bytes <= 0 {
		return
	}
	s.resMu.Lock()
	defer s.resMu.Unlock()
	r, ok := s.reservations[shareID]
	if !ok {
		return
	}
	if r.bytes -= bytes; r.bytes <= 0 {
		delete(s.reservations, shareID)
		return
	}
	r.lastActivity = time.Now()
	s.reservations[shareID] = r
}

// ReleaseReservation drops a share's hold (share deleted).
func (s *Store) ReleaseReservation(shareID string) {
	s.resMu.Lock()
	delete(s.reservations, shareID)
	s.resMu.Unlock()
}

// SweepReservations drops idle holds; returns how many were removed.
func (s *Store) SweepReservations() int {
	s.resMu.Lock()
	defer s.resMu.Unlock()
	n := 0
	for id, r := range s.reservations {
		if time.Since(r.lastActivity) > reservationIdle {
			delete(s.reservations, id)
			n++
		}
	}
	return n
}

// recheckLimits verifies a share's post-commit totals against its owner's
// limits. oldTotal is the share's committed size before this commit (still
// what the usage index holds - meta not yet written); newTotal is what it
// will be after.
func (s *Store) recheckLimits(owner string, newTotal, oldTotal int64) error {
	if s.Limits == nil {
		return nil
	}
	quota, maxShare := s.Limits(owner)
	if maxShare > 0 && newTotal > maxShare {
		return fmt.Errorf("%w: this share would be %s and the limit for your account is %s per share",
			ErrShareTooBig, fmtBytes(newTotal), fmtBytes(maxShare))
	}
	if quota > 0 {
		used, _ := s.OwnerUsage(owner)
		if used-oldTotal+newTotal > quota {
			return fmt.Errorf("%w: your account's quota is %s", ErrQuota, fmtBytes(quota))
		}
	}
	return nil
}

// fmtBytes renders a size the way a person reads one: decimal units (1000),
// matching byteText in the api package and ByteCountFormatter in the app.
// A binary divisor labelled "GB" made one upload read 7% smaller here than
// fmtBytes renders a size in a refusal the user reads. Decimal, matching the
// app's own ByteCountFormatter: a binary divisor labelled "GB" made one upload
// read as 85.4 GB in the error and 91.4 GB everywhere else.
func fmtBytes(b int64) string { return bytefmt.Decimal(b) }
