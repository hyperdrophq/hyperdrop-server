package sharefs

import (
	"errors"
	"time"
)

// ErrShareBusy refuses a write, a publish, a part's charge or a reservation
// into a share whose idle hold is held (HoldIdle), or one made in the name of
// an account that no longer owns the share (NoteOwner).
var ErrShareBusy = errors.New("the share has an upload, a publish or a copy in progress")

// HoldIdle takes share id's idle hold when nothing in this process is
// writing into it or charging an account for it: no write admitted and still
// landing (AdmitWrite, AdmitAnonymousWrite, a write the disk could not be
// asked about included), no publish open (OpenStage, and the ones the boot
// pass kept), no ranged part charged inside the abandoned window
// (ChargePart), and no live reservation with budget left (Reserve). ok=false
// says one of them exists, or another idle hold is held. While the hold is
// held every one of those is refused ErrShareBusy, so nothing the hold's
// holder does to the share's owner can race a new one; release gives the
// share back.
//
// The hold is marked first and each record is read after, under the lock
// that records it, and every way in reads the mark under that same lock
// before it records: so a way in either recorded before the read, which then
// sees it, or reads the mark and is refused.
func (f *FS) HoldIdle(id string) (release func(), ok bool) {
	f.idleMu.Lock()
	if f.idleHeld[id] {
		f.idleMu.Unlock()
		return nil, false
	}
	if f.idleHeld == nil {
		f.idleHeld = map[string]bool{}
	}
	f.idleHeld[id] = true
	f.idleMu.Unlock()
	release = func() {
		f.idleMu.Lock()
		delete(f.idleHeld, id)
		f.idleMu.Unlock()
	}
	if !f.idleWrites(id) || !f.idleStages(id) {
		release()
		return nil, false
	}
	return release, true
}

// idleWrites reports whether share id has no write landing and no live
// reservation with budget left.
func (f *FS) idleWrites(id string) bool {
	f.resMu.Lock()
	defer f.resMu.Unlock()
	if r, ok := f.liveReservationLocked(id); ok && r.bytes > 0 {
		return false
	}
	for h := range f.holds {
		if h.shareID == id {
			return false
		}
	}
	return true
}

// idleStages reports whether share id has no publish open and no ranged part
// charged inside the abandoned window.
func (f *FS) idleStages(id string) bool {
	f.stagesMu.Lock()
	defer f.stagesMu.Unlock()
	if len(f.stages[id]) > 0 {
		return false
	}
	cutoff := time.Now().Add(-f.AbandonedUploadWindow())
	for k, c := range f.parts {
		if k.id == id && !c.touched.Before(cutoff) {
			return false
		}
	}
	return true
}

// NoteOwner records that share id now belongs to owner. From then on a write,
// a publish, a part's charge or a reservation made for the share in another
// account's name is refused ErrShareBusy: a request that read the share's
// owner before the change asks again rather than charge the account that
// owned it, and a recount of the share's tiles (RecountSidecars) keeps them
// with owner whatever owner it is handed. The note lives as long as the
// process, or until the share is removed (RemoveShare).
func (f *FS) NoteOwner(id, owner string) {
	f.idleMu.Lock()
	defer f.idleMu.Unlock()
	if f.owners == nil {
		f.owners = map[string]string{}
	}
	f.owners[id] = owner
}

// busyFor is the refusal of a write, publish, charge or reservation into
// share id in owner's name: ErrShareBusy while the share's idle hold is held,
// or when owner is not the share's noted owner. A stranger's write names no
// owner and meets the hold alone. The caller holds the lock under which it
// then records the write.
func (f *FS) busyFor(id, owner string) error {
	f.idleMu.Lock()
	defer f.idleMu.Unlock()
	if f.idleHeld[id] {
		return ErrShareBusy
	}
	if noted, ok := f.owners[id]; ok && owner != "" && owner != noted {
		return ErrShareBusy
	}
	return nil
}

// notedOwner answers the owner NoteOwner recorded for share id, "" for none.
func (f *FS) notedOwner(id string) string {
	f.idleMu.Lock()
	defer f.idleMu.Unlock()
	return f.owners[id]
}

// forgetOwner drops a removed share's noted owner.
func (f *FS) forgetOwner(id string) {
	f.idleMu.Lock()
	defer f.idleMu.Unlock()
	delete(f.owners, id)
}
