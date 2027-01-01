package sharefs

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"hyperdrop/server/internal/shareid"
)

// A publish stages its uploads in the share's stage/<pid>/ directory: the
// same hashed part name and sidecars a plain upload keeps in parts/, never
// a row. stage/<pid>/owner marks the publish open; a finished part carries
// .hash (the digest of every byte) and .path (its relpath and type), which
// the commit reads through StagedFiles. The commit renames the parts into
// files/ with SwapIn in WithSwap's swap step, which then retires the stage
// (RetireStageLocked) for PurgeStage to remove once every lock is
// released; RemoveStage does both at once.

// Staged is a finished staged upload: what a publish's commit makes live.
type Staged struct {
	Path   string
	Size   int64
	SHA256 string
	Mime   string
}

// Rename is one staged upload a commit makes live: From is the relpath it
// was staged under, To the relpath its row names (the database's spelling,
// which keeps a stored file's on a volume that folds case).
type Rename struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// ErrNoStage answers a staged write, finish or listing for a publish that
// is not open on the share: never opened, removed, or not a publish id.
var ErrNoStage = errors.New("no such publish")

// ErrStageFull answers a staged write of a new path into a publish that
// already stages its most paths (DefaultStageMaxFiles, FS.StageMaxFiles).
var ErrStageFull = errors.New("the publish holds as many files as it can")

// ErrStageCommitting answers a staged write, finish or discard in a
// publish whose commit journal remains: its rows may already name what is
// staged, so nothing staged changes until the boot pass finishes it.
var ErrStageCommitting = errors.New("the publish is committing")

// stageRel is a publish's directory inside the share root.
func stageRel(pid string) string { return filepath.Join(stageDirName, pid) }

// stagedPartRel is where a relpath's bytes stage inside a publish.
func stagedPartRel(pid, rel string) string { return filepath.Join(stageDirName, pid, partName(rel)) }

// stageOwner is the content of stage/<pid>/owner: the account the publish's
// bytes count against (the share's owner), the account that opened it when
// that is someone else, and when it opened.
type stageOwner struct {
	Owner   string    `json:"owner"`
	Opener  string    `json:"opener,omitempty"`
	Created time.Time `json:"created"`
}

// stageState is an open publish as the FS keeps it in memory: its owner
// (whose quota its bytes spend), who opened it (whose count of open
// publishes it is), when it opened, and the bytes each staged path
// declared, by part name (a whole write's size, a ranged upload's total),
// which the quota counts until the stage goes.
type stageState struct {
	owner, opener string
	created       time.Time
	declared      map[string]int64
}

// stagedRecord is the content of a finished part's .path sidecar.
type stagedRecord struct {
	Path string `json:"path"`
	Mime string `json:"mime"`
}

// stageOpen reports whether pid is an open publish in the share: its
// directory holds its owner file.
func stageOpen(root *os.Root, pid string) bool {
	fi, err := root.Lstat(filepath.Join(stageRel(pid), stageOwnerName))
	return err == nil && fi.Mode().IsRegular()
}

// OpenStage opens publish pid on the share for opener: stage/<pid>/ and its
// owner file, holding owner (the account its bytes count against), opener
// when it is not owner, and the time, written durably last, so a directory
// without one is an interrupted open the boot pass removes. The share is
// noted among the ones that may hold a stage/ before the directory is made
// (markStageShare, which writes it to the stage list first), and a store
// CloseRecord has sealed refuses with ErrClosing and makes nothing. A share whose
// idle hold is held, or that owner no longer owns, is refused ErrShareBusy
// (busyFor), decided under the lock that records the publish open, and a
// refused publish leaves no directory.
func (f *FS) OpenStage(id, pid, owner, opener string) error {
	if !shareid.ValidPublishID(pid) {
		return ErrBadPath
	}
	if owner == "" {
		return fmt.Errorf("%w: a publish needs an owner", ErrBadRequest)
	}
	if err := f.busyFor(id, owner); err != nil {
		return err
	}
	release := f.rlockShare(id)
	defer release()
	root, err := f.ensureRoot(id)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := f.markStageShare(id); err != nil {
		return err
	}
	defer f.stageOpened(id)
	afterStageMark()
	if err := root.MkdirAll(stageDirName, 0o700); err != nil {
		return f.mapDiskErr(err)
	}
	dir := stageRel(pid)
	if err := root.Mkdir(dir, 0o700); err != nil {
		return f.mapDiskErr(err)
	}
	o := stageOwner{Owner: owner, Created: time.Now().UTC()}
	if opener != owner {
		o.Opener = opener
	}
	data, err := json.Marshal(o)
	if err == nil {
		err = f.replaceFile(root, filepath.Join(dir, stageOwnerName), data, true)
	}
	if err != nil {
		root.RemoveAll(dir)
		return f.mapDiskErr(err)
	}
	// The share's folder and stage/ may be this publish's own, and a commit
	// journal is only as durable as the folders above it.
	for _, d := range []string{stageDirName, ".", sharesParent} {
		if err := f.syncDir(root, d); err != nil {
			root.RemoveAll(dir)
			return f.mapDiskErr(err)
		}
	}
	if err := f.admitStage(id, pid, &stageState{owner: owner, opener: o.opener(), created: time.Now(), declared: map[string]int64{}}); err != nil {
		root.RemoveAll(dir)
		_ = f.syncDir(root, stageDirName) // a stage a crash brings back is swept
		return err
	}
	return nil
}

// StageOpener answers the username that opened publish pid on the share:
// the opener its owner file records, else its owner. ErrNoStage when the
// publish is not open there.
func (f *FS) StageOpener(id, pid string) (string, error) {
	o, err := f.stageOwnerFile(id, pid)
	return o.opener(), err
}

// opener is who opened the publish: Opener, else Owner.
func (o stageOwner) opener() string {
	if o.Opener == "" {
		return o.Owner
	}
	return o.Opener
}

// stageOwnerFile reads publish pid's owner file; ErrNoStage when the
// publish is not open on the share.
func (f *FS) stageOwnerFile(id, pid string) (stageOwner, error) {
	if !shareid.ValidPublishID(pid) {
		return stageOwner{}, ErrNoStage
	}
	root, err := f.root(id)
	if err != nil {
		return stageOwner{}, ErrNoStage
	}
	defer root.Close()
	o, ok := readStageOwner(root, pid)
	if !ok {
		return stageOwner{}, ErrNoStage
	}
	return o, nil
}

// readStageOwner reads publish pid's owner file: false unless it is a
// regular file naming an owner.
func readStageOwner(root *os.Root, pid string) (stageOwner, bool) {
	o, err := findStageOwner(root, pid)
	return o, err == nil
}

// findStageOwner is readStageOwner answering why there is none: errOwnerless
// for a publish with no owner file, or one that names nobody, any other
// error for one that cannot be read now.
func findStageOwner(root *os.Root, pid string) (stageOwner, error) {
	name := filepath.Join(stageRel(pid), stageOwnerName)
	fi, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) || err == nil && !fi.Mode().IsRegular() {
		return stageOwner{}, errOwnerless
	}
	var data []byte
	if err == nil {
		data, err = root.ReadFile(name)
	}
	if err != nil {
		return stageOwner{}, err
	}
	var o stageOwner
	if json.Unmarshal(data, &o) != nil || o.Owner == "" {
		return stageOwner{}, errOwnerless
	}
	return o, nil
}

var errOwnerless = errors.New("the publish has no owner")

// StageExists reports whether pid is an open publish on the share.
func (f *FS) StageExists(id, pid string) bool {
	if !shareid.ValidPublishID(pid) {
		return false
	}
	root, err := f.root(id)
	if err != nil {
		return false
	}
	defer root.Close()
	return stageOpen(root, pid)
}

// RemoveStage removes publish pid and everything staged in it: the stage
// is retired, then purged. A publish that is not there is no error. It
// takes the share lock shared, so it must not run inside WithSwap: there
// RetireStageLocked retires the stage, and PurgeStage removes it after.
func (f *FS) RemoveStage(id, pid string) error {
	if !shareid.ValidPublishID(pid) {
		return ErrBadPath
	}
	release := f.rlockShare(id)
	defer release()
	return f.removeStage(id, pid)
}

// RetireStageLocked closes publish pid in WithSwap's swap step, which
// already holds the share lock shared: it takes no lock (taking that lock a
// second time would deadlock behind a RemoveShare waiting for it). Its
// directory, journal included, is renamed to stage/.<pid>, a name no
// publish id can have, so a staged write racing it finds no stage and
// fails instead of creating a file in it. One rename and one directory
// sync: removing what was staged is PurgeStage's, after every lock is
// released. A publish that is not there is no error.
func (f *FS) RetireStageLocked(id, pid string) error {
	if !shareid.ValidPublishID(pid) {
		return ErrBadPath
	}
	return f.retireStage(id, pid)
}

// PurgeStage removes stage/.<pid>, what retiring publish pid left. It
// takes no lock: no write reaches a retired stage, and the boot pass
// removes one a crash leaves (cleanStages).
func (f *FS) PurgeStage(id, pid string) error {
	if !shareid.ValidPublishID(pid) {
		return ErrBadPath
	}
	root, err := f.root(id)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.RemoveAll(retiredStageRel(pid)); err != nil {
		return err
	}
	f.stagesMu.Lock()
	delete(f.stageRetired[id], pid)
	if len(f.stageRetired[id]) == 0 {
		delete(f.stageRetired, id)
	}
	f.stagesMu.Unlock()
	f.dropStageShare(id)
	return nil
}

// retiredStageRel is where a retired publish waits for its purge.
func retiredStageRel(pid string) string { return filepath.Join(stageDirName, "."+pid) }

// removeStage is RemoveStage's work, under the share lock the caller holds.
func (f *FS) removeStage(id, pid string) error {
	if err := f.retireStage(id, pid); err != nil {
		return err
	}
	return f.PurgeStage(id, pid)
}

// retireStage is RetireStageLocked's work.
func (f *FS) retireStage(id, pid string) error {
	root, err := f.root(id)
	if errors.Is(err, ErrNotFound) {
		f.forgetStage(id, pid)
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	doomed := retiredStageRel(pid)
	if _, err := root.Lstat(doomed); err == nil {
		if err := root.RemoveAll(doomed); err != nil {
			return err
		}
	}
	if err := root.Rename(stageRel(pid), doomed); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			f.forgetStage(id, pid)
			return nil
		}
		return err
	}
	// One a crash brings back is settled again by its journal and its rows.
	_ = f.syncDir(root, stageDirName)
	f.stagesMu.Lock()
	if f.stageRetired[id] == nil {
		f.stageRetired[id] = map[string]bool{}
	}
	f.stageRetired[id][pid] = true
	f.stagesMu.Unlock()
	f.forgetStage(id, pid)
	return nil
}
