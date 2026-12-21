//go:build linux || darwin

package auditlog

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// chownFile gives f the owner uid and group gid.
func chownFile(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }

// matchOwner gives each -wal and -shm beside the database at path the
// database's mode, and, when euid is root, its owner and group through
// chown. A process that is not root creates files as itself only, so it has
// no owner to fix.
func matchOwner(path string, euid int, chown func(f *os.File, uid, gid int) error) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("audit log: the file's owner cannot be read")
	}
	return matchOwnerOf(path, euid, int(st.Uid), int(st.Gid), fi.Mode().Perm(), chown)
}

// matchOwnerOf gives each -wal and -shm beside path the mode perm and, when
// euid is root, the owner uid and group gid, where they differ. Each is
// opened without following a link and changed through that open file, so a
// link put in its place changes nothing; a sidecar that is missing or is not
// a regular file is left alone.
func matchOwnerOf(path string, euid, uid, gid int, perm fs.FileMode, chown func(f *os.File, uid, gid int) error) error {
	var errs []error
	for _, side := range []string{path + "-wal", path + "-shm"} {
		errs = append(errs, matchSidecar(side, euid, uid, gid, perm, chown))
	}
	return errors.Join(errs...)
}

func matchSidecar(side string, euid, uid, gid int, perm fs.FileMode, chown func(f *os.File, uid, gid int) error) error {
	f, err := os.OpenFile(side, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ELOOP) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return nil
	}
	if fi.Mode().Perm() != perm {
		if err := f.Chmod(perm); err != nil {
			return err
		}
	}
	if euid != 0 {
		return nil
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) == uid && int(st.Gid) == gid {
		return nil
	}
	return chown(f, uid, gid)
}
