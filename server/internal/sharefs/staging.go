package sharefs

import (
	"crypto/sha256"
	"encoding"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"time"

	"hyperdrop/server/internal/shareid"
)

// openPart opens rel's staged part with flag, creating parts/ as needed,
// and notes the share for SweepStaleParts. Every caller holds the share's
// lock shared, which is what keeps the note and the sweep's forgetting of
// a share from crossing.
func (f *FS) openPart(r *os.Root, id, rel string, flag int) (*os.File, error) {
	if err := r.MkdirAll(partsDirName, 0o755); err != nil {
		return nil, err
	}
	f.noteStaged(id)
	return r.OpenFile(partRel(rel), flag, 0o644)
}

// removePart discards a staged part and its sidecars, best effort.
func removePart(r *os.Root, rel string) {
	p := partRel(rel)
	r.Remove(p)
	r.Remove(p + partHashExt)
	r.Remove(p + partSessionExt)
	r.Remove(p + partRangesExt)
	r.Remove(p + partPrevExt)
}

// stagePart holds the share lock in shared mode for exactly the steps that can recreate
// its directory tree, the root and the part's open, and hands both back
// with the lock already released: the copy that follows holds nothing, so a
// RemoveShare never waits behind a multi-GB body. Anything staged for rel
// goes first, the fresh body replacing it.
func (f *FS) stagePart(id, rel string) (*os.Root, *os.File, error) {
	release := f.rlockShare(id)
	defer release()
	root, err := f.ensureRoot(id)
	if err != nil {
		return nil, nil, err
	}
	removePart(root, rel)
	dst, err := f.openPart(root, id, rel, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		root.Close()
		return nil, nil, err
	}
	return root, dst, nil
}

// copyToFile copies src into f, then syncs and closes it, mapping ENOSPC to
// ErrDiskFull. Callers decide the part's fate on error.
func (f *FS) copyToFile(dst *os.File, src io.Reader) (int64, error) {
	n, err := CopyBuffer(dst, src)
	if err == nil {
		err = dst.Sync()
	}
	if closeErr := dst.Close(); err == nil {
		err = closeErr
	}
	if errors.Is(err, syscall.ENOSPC) {
		return n, f.diskFullErr()
	}
	return n, err
}

// diskFullErr wraps ErrDiskFull with the reserve percentage; the API sends
// err.Error() to clients verbatim.
func (f *FS) diskFullErr() error {
	if f.ReservePercent > 0 {
		return fmt.Errorf("%w: the server keeps %d%% of disk in reserve", ErrDiskFull, f.ReservePercent)
	}
	return ErrDiskFull
}

// Write stages a whole body for rel, replacing any staged part and its
// sidecars, hashing as it copies so Commit needs no second read. Returns the
// bytes written. A failed copy discards the part: a one-shot body has no
// resume state worth keeping.
//
// The share's lock is held shared only while the part opens, never across the copy,
// so a delete of the share does not wait for the body. A RemoveShare that
// wins that race unlinks the part, the copy finishes into an unlinked
// inode, the digest sidecar's write fails harmlessly and the Commit that
// follows answers ErrNotFound through root.
func (f *FS) Write(id, rel string, r io.Reader) (int64, error) {
	if f.ReadOnly() {
		return 0, ErrReadOnly
	}
	if !shareid.ValidRelPath(rel) {
		return 0, ErrBadPath
	}
	unlock := f.lockPath(id, rel)
	defer unlock()
	root, dst, err := f.stagePart(id, rel)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	h := sha256.New()
	n, err := f.copyToFile(dst, io.TeeReader(f.touching(id, r), h))
	if err != nil {
		removePart(root, rel)
		return 0, err
	}
	savePartDigest(root, rel, h, n)
	return n, nil
}

// Append stages a resumable chunk of rel starting at offset, which must equal
// the staged size (else *OffsetError carrying what the server has). total is
// the declared full size and must be positive; a body that runs past it is
// discarded as corrupt. A failed copy keeps the part, which is the resume
// state the client comes back for, and discards the digest sidecar because it
// may have run ahead of the bytes that landed. Returns the staged size.
//
// The session gate: a partial belongs to the session that staged it, and
// the part is keyed by relpath alone. A different session resuming at cur
// would splice its tail onto a head it never sent, with the digest sidecar
// making the commit hash cover exactly those mixed bytes, so a foreign
// resume is told its OWN resume point, 0, and a foreign fresh start takes
// the path over, whole-file last-writer-wins. A ranged part is foreign to
// every sequential writer, its own session's included: one upload session
// stays in one mode.
//
// The share's lock is held shared only while the part opens, never across the copy,
// so a delete of the share does not wait for the chunk. A RemoveShare that
// wins that race unlinks the part, the copy finishes into an unlinked
// inode, the digest sidecar's write fails harmlessly and the Commit that
// follows answers ErrNotFound through root.
func (f *FS) Append(id, rel string, r io.Reader, offset, total int64, session string) (int64, error) {
	if f.ReadOnly() {
		return 0, ErrReadOnly
	}
	if !shareid.ValidRelPath(rel) {
		return 0, ErrBadPath
	}
	if offset < 0 || total <= 0 || offset > total {
		return 0, fmt.Errorf("%w: bad offset %d / total %d", ErrBadRequest, offset, total)
	}
	unlock := f.lockPath(id, rel)
	defer unlock()
	var root *os.Root
	var dst *os.File
	err := func() error {
		release := f.rlockShare(id)
		defer release()
		var err error
		if root, err = f.ensureRoot(id); err != nil {
			return err
		}
		var cur int64
		if fi, err := root.Stat(partRel(rel)); err == nil {
			cur = fi.Size()
		}
		// A ranged part (one with a ranges sidecar) is never appended to,
		// whoever staged it: its length is the furthest byte written, not a
		// resume point, so it reads as another session's part.
		ranged := hasRangesSidecar(root, rel)
		if ranged || (cur > 0 && readPartSession(root, rel) != session) {
			if offset > 0 {
				return &OffsetError{Offset: 0}
			}
			removePart(root, rel)
			cur = 0
		}
		if offset != cur {
			return &OffsetError{Offset: cur}
		}
		if dst, err = f.openPart(root, id, rel, os.O_CREATE|os.O_WRONLY|os.O_APPEND); err != nil {
			return err
		}
		if offset == 0 {
			// Stamp ownership before any byte lands, so a crash mid-copy can
			// never leave an unowned partial a sessionless writer could adopt.
			writePartSession(root, rel, session)
		}
		return nil
	}()
	if err != nil {
		if root != nil {
			root.Close()
		}
		return 0, err
	}
	defer root.Close()
	h := loadPartDigest(root, rel, offset)
	remaining := total - offset
	// One byte past the declared remainder detects an oversized body.
	src := io.Reader(io.LimitReader(f.touching(id, r), remaining+1))
	if h != nil {
		src = io.TeeReader(src, h)
	}
	n, err := f.copyToFile(dst, src)
	if err != nil {
		root.Remove(partRel(rel) + partHashExt)
		return 0, err
	}
	if n > remaining {
		removePart(root, rel)
		return 0, fmt.Errorf("%w: body exceeds declared total %d", ErrBadRequest, total)
	}
	size := offset + n
	if h != nil {
		savePartDigest(root, rel, h, size)
	}
	return size, nil
}

// PartSize reports how many bytes of rel's upload are staged, 0 when none:
// the received bytes of a ranged part, the part's length otherwise.
func (f *FS) PartSize(id, rel string) (int64, error) {
	if !shareid.ValidRelPath(rel) {
		return 0, ErrBadPath
	}
	root, err := f.root(id)
	if errors.Is(err, ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer root.Close()
	fi, err := root.Stat(partRel(rel))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	// A ranged part is sparse: its length is the furthest byte written, not
	// how many arrived. Its recorded ranges plus the chunks still arriving
	// are what has arrived, never more than the file's size (a chunk sent
	// again over recorded bytes counts them twice while it arrives).
	if st, ok := readRanges(root, rel); ok {
		n := receivedBytes(st.Have) + f.inflight.get(inflightKey(id, rel))
		if st.Total > 0 && n > st.Total {
			n = st.Total
		}
		return n, nil
	}
	return fi.Size(), nil
}

// PartAge reports how long ago rel's staged part was last written, and
// false when nothing is staged. The stalled sweep asks it per candidate.
func (f *FS) PartAge(id, rel string) (time.Duration, bool) {
	if !shareid.ValidRelPath(rel) {
		return 0, false
	}
	root, err := f.root(id)
	if err != nil {
		return 0, false
	}
	defer root.Close()
	fi, err := root.Stat(partRel(rel))
	if err != nil {
		return 0, false
	}
	return time.Since(fi.ModTime()), true
}

// PartSession reports which upload session staged rel's pending bytes, ""
// when the partial is sessionless or there is none.
func (f *FS) PartSession(id, rel string) string {
	if !shareid.ValidRelPath(rel) {
		return ""
	}
	root, err := f.root(id)
	if err != nil {
		return ""
	}
	defer root.Close()
	return readPartSession(root, rel)
}

// Discard removes rel's staged part and sidecars. Absent is fine.
func (f *FS) Discard(id, rel string) {
	if !shareid.ValidRelPath(rel) {
		return
	}
	unlock := f.lockPath(id, rel)
	defer unlock()
	root, err := f.root(id)
	if err != nil {
		return
	}
	defer root.Close()
	removePart(root, rel)
}

// HasRecentPart reports whether any staged part of the share was written
// within window: the resume state of a live upload, which keeps an
// otherwise empty share from the empty sweep.
func (f *FS) HasRecentPart(id string, window time.Duration) bool {
	root, err := f.root(id)
	if err != nil {
		return false
	}
	defer root.Close()
	d, err := root.Open(partsDirName)
	if err != nil {
		return false
	}
	defer d.Close()
	entries, err := d.ReadDir(-1)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".part") {
			continue
		}
		if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) < window {
			return true
		}
	}
	return false
}

// The session sidecar: <part>.session records which client upload run
// staged the pending bytes. Not an optimization: it is the identity check
// that stops one session resuming another's partial, so a missing or
// unreadable sidecar reads as the empty session, which matches only another
// sessionless writer.

func readPartSession(r *os.Root, rel string) string {
	data, err := r.ReadFile(partRel(rel) + partSessionExt)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// writePartSession stamps the partial's owner. Best effort: a failed write
// leaves a sessionless partial no sessioned client can resume, so its owner
// restarts from 0, which is safe, just wasted transfer.
func writePartSession(r *os.Root, rel, session string) {
	if session == "" {
		return
	}
	if r.WriteFile(partRel(rel)+partSessionExt, []byte(session), 0o644) != nil {
		r.Remove(partRel(rel) + partSessionExt)
	}
}

// The digest sidecar: <part>.hash persists the running SHA-256 across
// requests as an 8-byte big-endian count of the bytes hashed plus the
// digest's marshaled state. Purely an optimization: anything off about it
// makes Commit hash the part from disk.

// loadPartDigest restores the digest covering exactly count bytes, or nil
// (dropping the sidecar) when there is no matching state. count 0 always
// starts a fresh digest.
func loadPartDigest(r *os.Root, rel string, count int64) hash.Hash {
	h := sha256.New()
	if count == 0 {
		return h
	}
	side := partRel(rel) + partHashExt
	data, err := r.ReadFile(side)
	if err != nil {
		return nil
	}
	if len(data) < 8 || int64(binary.BigEndian.Uint64(data)) != count ||
		h.(encoding.BinaryUnmarshaler).UnmarshalBinary(data[8:]) != nil {
		r.Remove(side)
		return nil
	}
	return h
}

// savePartDigest persists the digest state as covering count bytes. Best
// effort: on any failure the sidecar is removed, never half-written.
func savePartDigest(r *os.Root, rel string, h hash.Hash, count int64) {
	side := partRel(rel) + partHashExt
	state, err := h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		r.Remove(side)
		return
	}
	buf := make([]byte, 8, 8+len(state))
	binary.BigEndian.PutUint64(buf, uint64(count))
	if r.WriteFile(side, append(buf, state...), 0o644) != nil {
		r.Remove(side)
	}
}
