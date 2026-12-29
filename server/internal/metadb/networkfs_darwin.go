package metadb

import "syscall"

// mntLocal is MNT_LOCAL: the filesystem is stored on this machine.
const mntLocal = 0x1000

// onNetworkFS reports whether dir is on a filesystem another machine can
// have mounted at the same time, where flock may exclude only this
// machine's processes: one the kernel does not flag local, or of type nfs,
// smbfs, afpfs or webdav. One that cannot be asked counts as such.
func onNetworkFS(dir string) bool {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return true
	}
	if st.Flags&mntLocal == 0 {
		return true
	}
	name := make([]byte, 0, len(st.Fstypename))
	for _, c := range st.Fstypename {
		if c == 0 {
			break
		}
		name = append(name, byte(c))
	}
	switch string(name) {
	case "nfs", "smbfs", "afpfs", "webdav":
		return true
	}
	return false
}
