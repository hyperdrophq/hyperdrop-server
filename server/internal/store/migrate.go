// Store primitives used only by server-to-server migration: the two global
// mode flags, blob presence and resumable blob writes, share fingerprints for
// the delta pass, verbatim share import, and secret replacement.
package store

// SetReadOnly switches the store between accepting and refusing mutations.
// Reads are never affected — during a migration cutover the source must go on
// serving downloads while it stops accepting new shares.
func (s *Store) SetReadOnly(v bool) { s.readOnly.Store(v) }

// ReadOnly reports whether mutations are currently refused.
func (s *Store) ReadOnly() bool { return s.readOnly.Load() }

// SetImporting marks a migration import in progress, which suspends the
// sweepers. See the field comment on Store.importing for why.
func (s *Store) SetImporting(v bool) { s.importing.Store(v) }

// Importing reports whether a migration import is in progress.
func (s *Store) Importing() bool { return s.importing.Load() }
