// Post-creation drop editing: immediate or scheduled password/expiry
// changes, and slug-preserving content replacement. Scheduled changes are
// PendingActions in meta.json, applied lazily whenever the drop is read
// (Get) — so they take effect at the exact scheduled second for readers —
// and swept up by the periodic housekeeping List pass for drops nobody
// reads.
package store

import (
	"fmt"
	"os"
	"path"
	"reflect"
	"time"

	"hyperdrop/server/internal/linked"
)

// Keep history monotonic, including scheduled actions applied by a later read.
func (sh *Drop) markModified(at time.Time) {
	at = at.UTC()
	if sh.ModifiedAt == nil || at.After(*sh.ModifiedAt) {
		sh.ModifiedAt = &at
	}
}

// Pending-action kinds.
const (
	PendingPassword = "password"
	PendingExpiry   = "expiry"
)

// PendingAction is a scheduled mutation of a drop's access controls. At
// most one action per Kind is held; scheduling a new one replaces it.
type PendingAction struct {
	Kind    string    `json:"kind"` // PendingPassword | PendingExpiry
	ApplyAt time.Time `json:"applyAt"`
	// Clear removes the field instead of setting it.
	Clear bool `json:"clear,omitempty"`
	// PasswordHash: bcrypt, hashed at schedule time — plaintext is never
	// persisted.
	PasswordHash string `json:"passwordHash,omitempty"`
	// ExpiresAt: the absolute expiry instant, computed at schedule time
	// (applyAt + requested duration — the expiry clock starts at apply).
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

// UpdateOptions is an immediate drop mutation. The Set flags give tri-state
// semantics: false = leave the field alone.
type UpdateOptions struct {
	SetPassword  bool
	PasswordHash string // "" with SetPassword = remove the password
	SetExpiry    bool
	ExpiresAt    *time.Time // nil with SetExpiry = never expires
	SetName      bool
	Name         string // valid and trimmed; the API layer has already checked it
	SetEntry     bool
	Entry        string // "" with SetEntry = back to the file listing
	SetMedia     bool
	Media        bool // with SetMedia: the link opens the gallery, or the listing
	SetListing   bool
	Listing      bool // with SetListing: a one-file drop opens its listing, or the file
	// SetClosed/SetNote/SetNotify/SeenAt mutate a catch
	// (Drop.Catch); the API layer refuses them on ordinary drops.
	SetClosed bool
	Closed    bool
	SetNote   bool
	Note      string // valid and trimmed; the API layer has already checked it
	SetNotify bool
	Notify    bool // true = announce arrivals (stored inverted as NotifyOff)
	// SeenAt advances the owner's read watermark. Monotonic: an earlier
	// instant than the one stored is ignored rather than applied.
	SeenAt *time.Time
	// SetSources replaces the drop's sources (validated by the API layer:
	// each passes both boundaries and resolves, the names differ).
	// SourcesFolder says at least one of them is a folder.
	SetSources    bool
	Sources       []string
	SourcesFolder bool
}

// Any reports whether this patch would change anything, so a request that
// resolved to no fields skips the write instead of rewriting meta.json with
// what it already held.
//
// Here rather than in the caller: it enumerates the fields above, and a Set*
// added to the struct without a line here silently makes a PATCH that sets
// only that field answer 200 and drop the change. TestUpdateOptionsAnySeesEveryField
// walks the struct by reflection to keep the two in step.
func (o UpdateOptions) Any() bool {
	return o.SetPassword || o.SetExpiry || o.SetName || o.SetEntry ||
		o.SetMedia || o.SetListing || o.SetClosed || o.SetNote ||
		o.SetNotify || o.SeenAt != nil || o.SetSources
}

// hasDue reports whether any pending action's time has come.
func (s Drop) hasDue(now time.Time) bool {
	for _, p := range s.Pending {
		if !now.Before(p.ApplyAt) {
			return true
		}
	}
	return false
}

// applyDue mutates sh in place, applying (and removing) every due pending
// action. Reports whether anything changed.
func applyDue(sh *Drop, now time.Time) bool {
	remaining := sh.Pending[:0]
	changed := false
	for _, p := range sh.Pending {
		if now.Before(p.ApplyAt) {
			remaining = append(remaining, p)
			continue
		}
		switch p.Kind {
		case PendingPassword:
			if p.Clear {
				sh.PasswordHash = ""
			} else {
				sh.PasswordHash = p.PasswordHash
			}
			sh.PasswordGen++ // revoke previously issued access cookies
		case PendingExpiry:
			if p.Clear {
				sh.ExpiresAt = nil
			} else {
				sh.ExpiresAt = p.ExpiresAt
			}
		}
		changed = true
		sh.markModified(p.ApplyAt)
	}
	sh.Pending = remaining
	if len(sh.Pending) == 0 {
		sh.Pending = nil
	}
	return changed
}

func dropPending(sh *Drop, kind string) {
	remaining := sh.Pending[:0]
	for _, p := range sh.Pending {
		if p.Kind != kind {
			remaining = append(remaining, p)
		}
	}
	sh.Pending = remaining
	if len(sh.Pending) == 0 {
		sh.Pending = nil
	}
}

// applyDueAndPersist re-reads the drop under the meta lock, applies due
// pending actions, and persists. Called from Get when a stale read shows
// due work.
func (s *Store) applyDueAndPersist(id string) (Drop, error) {
	sh, err := s.applyDueLocked(id)
	if err != nil {
		return Drop{}, err
	}
	// What this returns is what Get hands out, so a linked drop leaves here
	// with its live file list exactly as it would from Get. It runs with the
	// drop lock RELEASED: a walk that meets a file with no slug yet mints
	// one under that same lock.
	s.fillLinked(&sh, linked.MaxWalk)
	return sh, nil
}

// applyDueLocked is applyDueAndPersist's read-modify-write, holding the drop
// lock for exactly as long as that takes.
func (s *Store) applyDueLocked(id string) (Drop, error) {
	defer s.lockDrop(id)()
	sh, err := s.getRaw(id)
	if err != nil {
		return Drop{}, err
	}
	if applyDue(&sh, time.Now()) {
		if err := s.writeMeta(id, sh); err != nil {
			return Drop{}, err
		}
	}
	return sh, nil
}

// UpdateDrop applies an immediate password/expiry change. An immediate
// change to a field also cancels any pending action on that same field.
// Due pending actions on other fields are applied first.
func (s *Store) UpdateDrop(id string, opts UpdateOptions) (Drop, error) {
	defer s.lockDrop(id)()
	sh, err := s.getRaw(id)
	if err != nil {
		return Drop{}, err
	}
	applyDue(&sh, time.Now())
	before := sh
	before.Pending = append([]PendingAction(nil), sh.Pending...)
	if opts.SetPassword {
		sh.PasswordHash = opts.PasswordHash
		sh.PasswordGen++
		dropPending(&sh, PendingPassword)
	}
	if opts.SetExpiry {
		sh.ExpiresAt = opts.ExpiresAt
		dropPending(&sh, PendingExpiry)
	}
	// No pending counterpart: a name is never scheduled, so there is nothing
	// to drop. writeMeta below is what puts it into the listing index (the
	// name ?q= searches) and wakes the watchers behind the Finder mount.
	if opts.SetName {
		sh.Name = opts.Name
	}
	// Also never scheduled, and for the same reason: which page a link opens
	// is not an access decision that can lapse. writeMeta refuses an entry
	// that is not a relative path.
	if opts.SetEntry {
		sh.Entry = opts.Entry
	}
	// Never scheduled, for the reason the entry point is not: which page a
	// link opens is not an access decision that can lapse. The API refuses
	// the pairing that cannot render (see galleryRefusal); by here it is
	// simply what the drop is.
	if opts.SetMedia {
		sh.Media = opts.Media
	}
	// Never scheduled either, and for the same reason.
	if opts.SetListing {
		sh.Listing = opts.Listing
	}
	if opts.SetSources {
		// The slug map follows the drop between its bare and its prefixed
		// form BEFORE the sources change, so every link copied so far keeps
		// serving its file.
		next := sh
		next.Sources = opts.Sources
		next.Source = ""
		if len(opts.Sources) > 0 {
			next.Source = opts.Sources[0]
		}
		stored, err := s.readEntries(id)
		if err != nil {
			return Drop{}, err
		}
		next.Files = stored
		// The map is keyed under ONE source's base name or bare: the side of
		// the change that has exactly one source names it (a second source
		// joining prefixes the first one's entries, the last extra leaving
		// un-prefixes the one that stays). With one source on neither side
		// nothing moves.
		single := sh
		if len(next.SourceList()) == 1 {
			single = next
		}
		if err := s.alignLinkedSlugs(id, single, next.LinkedPrefixed()); err != nil {
			return Drop{}, err
		}
		sh.Sources, sh.Source = next.Sources, next.Source
		sh.Folder = sh.Folder || sh.LinkedPrefixed() || opts.SourcesFolder || len(stored) > 0
		// A source that left takes its filter with it: nothing else would
		// ever clear the entry, and a path re-added later starts live.
		s.forgetLinkedSources(id, sh.SourceList())
	}
	// Never scheduled either: open/closed is a switch the owner flips and
	// the upload page reads live, and the note is page copy, not access.
	if opts.SetClosed {
		sh.Closed = opts.Closed
	}
	if opts.SetNote {
		sh.Note = opts.Note
	}
	if opts.SetNotify {
		sh.NotifyOff = !opts.Notify
	}
	// Monotonic: two clients read at their own pace, and the one running
	// behind must not rewind what the other has already seen.
	if opts.SeenAt != nil && (sh.SeenAt == nil || opts.SeenAt.After(*sh.SeenAt)) {
		seen := opts.SeenAt.UTC()
		sh.SeenAt = &seen
	}
	// Merely reading a catch does not edit its content or properties.
	before.SeenAt = sh.SeenAt
	if !reflect.DeepEqual(before, sh) {
		sh.markModified(time.Now())
	}
	if err := s.writeMeta(id, sh); err != nil {
		return Drop{}, err
	}
	return sh, nil
}

// SchedulePending queues a delayed change, replacing any pending action of
// the same kind.
func (s *Store) SchedulePending(id string, a PendingAction) (Drop, error) {
	return s.SchedulePendingActions(id, a)
}

// SchedulePendingActions schedules one or more pending actions in a single
// atomic meta write. A combined password+expiry edit must not half-persist:
// if it did, the client would see the whole PATCH fail while one change was
// silently left scheduled to fire later.
func (s *Store) SchedulePendingActions(id string, actions ...PendingAction) (Drop, error) {
	for _, a := range actions {
		if a.Kind != PendingPassword && a.Kind != PendingExpiry {
			return Drop{}, fmt.Errorf("unknown pending kind %q", a.Kind)
		}
	}
	defer s.lockDrop(id)()
	sh, err := s.getRaw(id)
	if err != nil {
		return Drop{}, err
	}
	applyDue(&sh, time.Now())
	for _, a := range actions {
		dropPending(&sh, a.Kind)
		sh.Pending = append(sh.Pending, a)
	}
	if len(actions) > 0 {
		sh.markModified(time.Now())
	}
	if err := s.writeMeta(id, sh); err != nil {
		return Drop{}, err
	}
	return sh, nil
}

// ReplaceEntry transfers oldPath's public slug to newPath and removes
// oldPath from the drop (meta + disk), so a link that was already sent
// keeps working with the new content — even under a different filename.
// The new file must already be committed (recordFile ran). A same-path
// "replace" is a no-op: plain re-upload already preserved the slug.
func (s *Store) ReplaceEntry(id, newPath, oldPath string) (Drop, error) {
	if !ValidRelPath(oldPath) {
		return Drop{}, fmt.Errorf("%w: %q", ErrBadPath, oldPath)
	}
	defer s.lockDrop(id)()
	sh, err := s.getRaw(id)
	if err != nil {
		return Drop{}, err
	}
	if oldPath == newPath {
		return sh, nil
	}
	oldIdx, newIdx := -1, -1
	for i := range sh.Files {
		switch sh.Files[i].Path {
		case oldPath:
			oldIdx = i
		case newPath:
			newIdx = i
		}
	}
	if oldIdx < 0 || newIdx < 0 {
		return Drop{}, fmt.Errorf("%w: replace target %q", ErrNotFound, oldPath)
	}
	// Read before the slice is rewritten: removing oldIdx shifts newIdx when
	// the old entry came first.
	donated, dropped := sh.Files[oldIdx].Slug, sh.Files[newIdx].Slug
	sh.Files[newIdx].Slug = donated
	sh.Files[newIdx].AddedAt = sh.Files[oldIdx].AddedAt
	sh.Files = append(sh.Files[:oldIdx], sh.Files[oldIdx+1:]...)
	sh.markModified(time.Now())
	if err := s.writeMeta(id, sh); err != nil {
		return Drop{}, err
	}
	// The donated slug survives but the bytes behind it do not, so its tile is
	// now a picture of content this drop no longer serves; the replaced
	// entry's own tile has nothing left to belong to.
	s.dropDerived(id, donated, dropped)
	if p, err := s.FilePath(id, oldPath); err == nil {
		_ = os.Remove(p) // blob GC reclaims the content if orphaned
		s.blobsDirty.Store(true)
	}
	return sh, nil
}

// ReplaceAll makes newPath the drop's ONLY file: every other entry leaves
// meta and disk (blob GC reclaims orphaned content). Link continuity: when
// exactly one removed file drops newPath's basename — or the drop held
// exactly one other file — newPath inherits its slug, so already-sent links
// serve the new content. A drop named after its single old file is renamed
// to the new file's basename.
func (s *Store) ReplaceAll(id, newPath string) (Drop, error) {
	if !ValidRelPath(newPath) {
		return Drop{}, fmt.Errorf("%w: %q", ErrBadPath, newPath)
	}
	defer s.lockDrop(id)()
	sh, err := s.getRaw(id)
	if err != nil {
		return Drop{}, err
	}
	newIdx := -1
	var removed []FileEntry
	for i := range sh.Files {
		if sh.Files[i].Path == newPath {
			newIdx = i
		} else {
			removed = append(removed, sh.Files[i])
		}
	}
	if newIdx < 0 {
		return Drop{}, fmt.Errorf("%w: replace source %q", ErrNotFound, newPath)
	}
	keep := sh.Files[newIdx]
	newBase := path.Base(newPath)
	matchIdx := -1
	for i, f := range removed {
		if path.Base(f.Path) == newBase {
			if matchIdx >= 0 {
				matchIdx = -2 // ambiguous — nobody donates
				break
			}
			matchIdx = i
		}
	}
	switch {
	case matchIdx >= 0:
		keep.Slug = removed[matchIdx].Slug
		keep.AddedAt = removed[matchIdx].AddedAt
	case matchIdx == -1 && len(removed) == 1:
		keep.Slug = removed[0].Slug
		keep.AddedAt = removed[0].AddedAt
	}
	if len(removed) == 1 && sh.Name == path.Base(removed[0].Path) {
		sh.Name = newBase // auto-derived name follows the content
	}
	sh.Files = []FileEntry{keep}
	sh.markModified(time.Now())
	if err := s.writeMeta(id, sh); err != nil {
		return Drop{}, err
	}
	// Every entry that left takes its tile, and so does the one that stayed:
	// its slug may have been donated, and its bytes are new either way.
	s.dropDerived(id, keep.Slug)
	for _, f := range removed {
		s.dropDerived(id, f.Slug)
		if p, err := s.FilePath(id, f.Path); err == nil {
			_ = os.Remove(p)
		}
	}
	if len(removed) > 0 {
		s.blobsDirty.Store(true)
	}
	return sh, nil
}

// CancelPending removes pending actions: one kind, or all with kind "all".
func (s *Store) CancelPending(id, kind string) (Drop, error) {
	defer s.lockDrop(id)()
	sh, err := s.getRaw(id)
	if err != nil {
		return Drop{}, err
	}
	applyDue(&sh, time.Now())
	previousCount := len(sh.Pending)
	if kind == "all" {
		sh.Pending = nil
	} else {
		dropPending(&sh, kind)
	}
	if len(sh.Pending) != previousCount {
		sh.markModified(time.Now())
	}
	if err := s.writeMeta(id, sh); err != nil {
		return Drop{}, err
	}
	return sh, nil
}
