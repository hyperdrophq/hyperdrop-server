package sharefs

import (
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// SweepIncoming removes the files under import-parts/ older than maxAge and
// collapses emptied directories, reporting how many files went. Nothing in
// this server writes there; a volume may still hold a bulk import's staging
// from a server that did, and Open arms this sweep when it finds the
// directory. It asks memory first: with none found at boot, it costs no
// syscalls.
func (f *FS) SweepIncoming(maxAge time.Duration) int {
	if !f.incomingDirty.Load() {
		return 0
	}
	n, live := 0, 0
	for _, kind := range []string{KindImport} {
		root := filepath.Join(f.dataDir, kind)
		var dirs []string
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if p != root {
					dirs = append(dirs, p)
				}
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return nil
			}
			if time.Since(fi.ModTime()) > maxAge {
				if os.Remove(p) == nil {
					n++
				}
				return nil
			}
			live++
			return nil
		})
		// Deepest first, so an emptied chain collapses.
		for i := len(dirs) - 1; i >= 0; i-- {
			os.Remove(dirs[i])
		}
		os.Remove(root)
	}
	if live == 0 {
		f.incomingDirty.Store(false)
	}
	return n
}
