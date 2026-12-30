//go:build unix

package sharefs

import (
	"errors"

	"golang.org/x/sys/unix"
)

// shareProbe answers whether a share directory under shares/ holds an entry
// (stage/, parts/), one fstatat relative to a descriptor on shares/ per
// question. An os.Root's Lstat of "<id>/<name>" opens <id> first, and that
// open costs several times the stat itself (ten times and more on APFS);
// the boot scan asks once per share before the listener opens, so on a
// volume of 100,000 shares the difference is seconds of a restart. The
// final component is not followed; <id> is, as os.OpenRoot follows it for
// every visit the answer leads to (FS.root), and an id the listing showed as
// anything but a directory is never asked about.
type shareProbe struct{ fd int }

// openShareProbe opens dir, shares/, for shareProbe's questions.
func openShareProbe(dir string) (*shareProbe, error) {
	for {
		fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return &shareProbe{fd: fd}, nil
	}
}

// has reports whether share id's directory holds an entry called name, or may:
// a question that fails is for the visit that follows to settle.
func (p *shareProbe) has(id, name string) bool {
	var st unix.Stat_t
	for {
		err := unix.Fstatat(p.fd, id+"/"+name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if !errors.Is(err, unix.EINTR) {
			return !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR)
		}
	}
}

func (p *shareProbe) Close() error { return unix.Close(p.fd) }
