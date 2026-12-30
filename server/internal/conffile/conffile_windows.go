package conffile

import (
	"os"
	"syscall"
)

// openNoFollow opens path for reading. Windows has no O_NOFOLLOW, so the
// guard is Read's: the path's Lstat must be a regular file, which a symbolic
// link, a junction or any other reparse point is not, and the opened file must
// be the same file, so a link swapped in between the two is refused. The link
// count, which a FileInfo does not carry on Windows, is read from the open
// handle: a file with more than one hard link is refused here.
func openNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		f.Close()
		return nil, err
	}
	if info.NumberOfLinks != 1 {
		f.Close()
		return nil, errNotPlain
	}
	return f, nil
}

// plain reports a regular file. Windows has no owner or mode bits for it to
// read, and Write's mode 0600 only clears the read-only attribute there: the
// file's access is its folder's ACL.
func plain(fi os.FileInfo) bool {
	return fi.Mode().IsRegular()
}
