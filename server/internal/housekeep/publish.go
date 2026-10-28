package housekeep

import (
	"errors"
	"fmt"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/sharefs"
)

// FinishPublishes settles every commit journal the boot pass found in an
// open publish (sharefs.Journals), a commit a crash or a failed rename
// stopped. It runs in main's boot sequence after Orphans and before the
// listener starts, so no request sees a half-moved publish. Each journal
// is judged under the commit's own locks (sharefs.FinishPublish) by
// publishVerdict: rolled forward when the rows already name the publish,
// and otherwise dropped, leaving the publish open to be committed again.
// A journal it cannot judge stays for the next boot. It answers how many
// commits it finished and how many publishes it reopened.
func FinishPublishes(db *metadb.DB, fs *sharefs.FS) (finished, reopened int, err error) {
	journals, err := fs.Journals()
	var errs []error
	if err != nil {
		errs = append(errs, err)
	}
	for _, s := range journals {
		forward, err := fs.FinishPublish(s.ShareID, s.PID, s.Journal, func(j sharefs.Journal) (sharefs.JournalDecision, error) {
			return publishVerdict(db, fs, s.ShareID, s.PID, j)
		})
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s/%s: %w", s.ShareID, s.PID, err))
		case forward:
			finished++
		default:
			reopened++
		}
	}
	return finished, reopened, errors.Join(errs...)
}

// publishVerdict decides whether the rows already name publish pid's
// commit j, which is true only after its transaction: every path j makes
// live has a committed row (looked up by the share's spelling of it) whose
// size and sha256 are the staged part's (or, its part already renamed,
// whose size the stored file has), and every path j deletes has no row. A
// journal naming nothing is never rolled forward. A read that fails is an
// error, so the journal stays.
func publishVerdict(db *metadb.DB, fs *sharefs.FS, id, pid string, j sharefs.Journal) (sharefs.JournalDecision, error) {
	var d sharefs.JournalDecision
	if len(j.Files)+len(j.Delete) == 0 {
		return d, nil
	}
	for _, p := range j.Files {
		to, err := db.Spelling(id, p, "")
		if err != nil {
			return d, err
		}
		row, err := db.File(id, to)
		if errors.Is(err, metadb.ErrNotFound) {
			return sharefs.JournalDecision{}, nil
		}
		if err != nil {
			return d, err
		}
		if row.Pending {
			return sharefs.JournalDecision{}, nil
		}
		if s, ok := fs.StagedFile(id, pid, p); ok {
			if s.SHA256 != row.SHA256 || s.Size != row.Size {
				return sharefs.JournalDecision{}, nil
			}
		} else if !fs.StagedGone(id, pid, p) {
			return sharefs.JournalDecision{}, nil
		} else if fi, err := fs.Stat(id, to); err != nil || fi.Size() != row.Size {
			return sharefs.JournalDecision{}, nil
		}
		d.Renames = append(d.Renames, sharefs.Rename{From: p, To: to})
	}
	for _, p := range j.Delete {
		spelled, err := db.Spelling(id, p, "")
		if err != nil {
			return d, err
		}
		if _, err := db.File(id, spelled); err == nil {
			return sharefs.JournalDecision{}, nil
		} else if !errors.Is(err, metadb.ErrNotFound) {
			return d, err
		}
		d.Removes = append(d.Removes, spelled)
	}
	d.Forward = true
	return d, nil
}
