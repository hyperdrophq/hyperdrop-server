package metadb

import "testing"

// Every network and cluster filesystem magic of Linux's magic.h and of the
// filesystems' own headers that this build names is in the table.
func TestTheNetworkTypesHoldEveryNamedMagic(t *testing.T) {
	for name, magic := range map[string]int64{
		"NFS": 0x6969, "SMB": 0x517B, "CIFS": 0xFF534D42, "SMB2": 0xFE534D42, "9p": 0x01021997,
		"virtiofs": 0x6A656A63, "FUSE": 0x65735546, "Ceph": 0x00C36400, "AFS (super)": 0x5346414F,
		"AFS (fs)": 0x6B414653, "Coda": 0x73757245, "NCP": 0x564C, "Lustre": 0x0BD00BD0,
		"OCFS2": 0x7461636F, "GFS2": 0x01161970,
	} {
		if !networkTypes[magic] {
			t.Errorf("%s (%#x) is not taken for a network filesystem", name, magic)
		}
	}
	for name, magic := range map[string]int64{"ext4": 0xEF53, "btrfs": 0x9123683E, "XFS": 0x58465342, "overlayfs": 0x794C7630, "tmpfs": 0x01021994, "ZFS": 0x2FC12FC1} {
		if networkTypes[magic] {
			t.Errorf("%s (%#x) is taken for a network filesystem", name, magic)
		}
	}
}
