package store

import (
	"errors"
	"fmt"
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

// Reserve admits an upload of `bytes` for the share or fails with an
// actionable ErrNoSpace. Re-reserving replaces the share's existing hold.
func (s *Store) Reserve(shareID string, bytes int64) error {
	if bytes <= 0 || s.DiskSpace == nil {
		return nil
	}
	free, total, err := s.DiskSpace(s.dataDir)
	if err != nil {
		return nil // probe trouble never blocks; the write itself will fail
	}
	promised := s.reservedByOthers(shareID)
	usable := free - promised - s.systemReserve(total)
	if bytes > usable {
		if promised > 0 {
			return fmt.Errorf("%w: it has %s usable right now (%s already promised to other uploads in progress) and this upload needs %s",
				ErrNoSpace, fmtBytes(max64(usable, 0)), fmtBytes(promised), fmtBytes(bytes))
		}
		return fmt.Errorf("%w: it has %s usable and this upload needs %s — free up space or use a bigger server",
			ErrNoSpace, fmtBytes(max64(usable, 0)), fmtBytes(bytes))
	}
	s.resMu.Lock()
	if s.reservations == nil {
		s.reservations = map[string]reservation{}
	}
	s.reservations[shareID] = reservation{bytes: bytes, lastActivity: time.Now()}
	s.resMu.Unlock()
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

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func fmtBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%d MB", b>>20)
	default:
		return fmt.Sprintf("%d bytes", b)
	}
}
