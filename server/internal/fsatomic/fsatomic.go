// Package fsatomic holds the one durable file-replace the server uses.
//
// It exists because the tmp + write + fsync + rename sequence was written out
// three times (share meta, user records, the migration session), each with its
// own copy of the comment explaining the fsync. That is the primitive under
// every share's meta.json, every password and token hash, and the migration
// session token, so a hardening applied to it has to land in one place rather
// than three, and the one that was inlined inside a method was the copy a
// search for the helper name would never have found.
package fsatomic

import "os"

// Write atomically replaces path with data at perm, via tmp + fsync + rename.
//
// The fsync is the point: without it a power loss right after the rename can
// leave an EMPTY file where a complete one was, since the rename can reach the
// disk before the bytes do. A failed write removes the tmp rather than leaving
// it to be mistaken for a partial record.
//
// perm is the caller's, not a constant: share metadata is world-readable 0644
// while user records and migration sessions are 0600, holding password hashes
// and bearer tokens.
func Write(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	// Close can report a deferred write error, so it must not be discarded,
	// but it must not mask an earlier one either.
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
