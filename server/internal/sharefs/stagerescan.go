package sharefs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"hyperdrop/server/internal/shareid"
)

// cleanStages removes from stage/ everything but open publishes: a
// directory named like a publish id that holds its owner file. A publish
// directory without one is an OpenStage a crash interrupted; any other
// name (a retired stage, a stray file) is nobody's. It answers the
// publishes it keeps, by id, with their owners, openers, opening times and
// the bytes each part declared (its size, or its ranged total when larger).
// It runs at boot, when nothing writes. A publish it cannot read, or one
// holding a commit journal and no usable owner file, stays as it is, and
// unread reports it: its parts may be the only copy of committed bytes.
func cleanStages(r *os.Root) (kept map[string]*stageState, unread bool) {
	d, err := r.Open(stageDirName)
	if err != nil {
		return nil, !errors.Is(err, fs.ErrNotExist)
	}
	entries, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return nil, true
	}
	kept = map[string]*stageState{}
	for _, e := range entries {
		if e.IsDir() && shareid.ValidPublishID(e.Name()) {
			if o, ok := readStageOwner(r, e.Name()); ok {
				kept[e.Name()] = &stageState{owner: o.Owner, opener: o.opener(), created: o.Created,
					declared: stagedDeclarations(r, e.Name())}
				continue
			}
			if journalHeld(r, e.Name()) || !stageOwnerless(r, e.Name()) {
				unread = true
				continue
			}
		}
		r.RemoveAll(filepath.Join(stageDirName, e.Name()))
	}
	return kept, unread
}

// stageOwnerless reports whether publish pid certainly has no owner file, or
// one that names nobody, as against one that cannot be read now.
func stageOwnerless(r *os.Root, pid string) bool {
	_, err := r.ReadFile(filepath.Join(stageRel(pid), stageOwnerName))
	return err == nil || errors.Is(err, fs.ErrNotExist)
}

// stagedDeclarations reads the bytes each part of publish pid declares,
// by part name: its size, or the total its ranges record when larger.
func stagedDeclarations(r *os.Root, pid string) map[string]int64 {
	out := map[string]int64{}
	d, err := r.Open(stageRel(pid))
	if err != nil {
		return out
	}
	entries, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".part") {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		n := fi.Size()
		if st, ok := readRanges(r, filepath.Join(stageRel(pid), e.Name())); ok && st.Total > n {
			n = st.Total
		}
		out[e.Name()] = n
	}
	return out
}
