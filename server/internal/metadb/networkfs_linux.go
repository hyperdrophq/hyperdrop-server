package metadb

import "syscall"

// networkTypes are the filesystem types (statfs f_type) another machine
// can have mounted at the same time, where flock may exclude only this
// machine's processes: NFS, SMB and CIFS, 9p, virtiofs, FUSE (whatever is
// behind it), Ceph, AFS (both of its magics), Coda, NCP, Lustre, and the
// cluster filesystems OCFS2 and GFS2.
var networkTypes = map[int64]bool{
	0x6969:     true, // NFS
	0x517B:     true, // SMB
	0xFF534D42: true, // CIFS
	0xFE534D42: true, // SMB2
	0x01021997: true, // 9p
	0x6a656a63: true, // virtiofs
	0x65735546: true, // FUSE
	0x00C36400: true, // Ceph
	0x5346414F: true, // AFS (AFS_SUPER_MAGIC)
	0x6B414653: true, // AFS (AFS_FS_MAGIC)
	0x73757245: true, // Coda
	0x564C:     true, // NCP
	0x0BD00BD0: true, // Lustre
	0x7461636F: true, // OCFS2
	0x01161970: true, // GFS2
}

// onNetworkFS reports whether dir is on a filesystem of networkTypes. One
// that cannot be asked counts as such.
func onNetworkFS(dir string) bool {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return true
	}
	return networkTypes[int64(st.Type)&0xFFFFFFFF]
}
