//go:build unix

package sharefs

import "syscall"

// statfsSpace reads the filesystem stats for dir. Field widths differ
// between darwin and Linux, hence the explicit conversions.
func statfsSpace(dir string) (free, total int64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	bsize := int64(st.Bsize)
	return int64(st.Bavail) * bsize, int64(st.Blocks) * bsize, nil
}
