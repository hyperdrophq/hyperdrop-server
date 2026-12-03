package sharefs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"hyperdrop/server/internal/fsatomic"
	"hyperdrop/server/internal/shareid"
)

// The stage list is what lets a boot after the process stopped without
// closing visit only the shares that may hold a stage/, as the stage record
// does after a clean close (stagerecord.go). It is <data>/stage-shares: one
// header line, {"v":1,"run":"<run>"}, then one share id a line. The boot
// writes it whole, before the listener, with the shares its visit left
// holding a stage/ (BeginStageList), and OpenStage, the one maker of a
// stage/, appends its share and syncs the file before it makes the
// directory, each time the share is noted (markStageShare). A share whose
// last publish is gone is noted no more (dropStageShare) and keeps its line
// until the file is rewritten to the noted shares, which happens when it
// holds stageListSlack lines more than twice their number
// (compactStageList). So at any instant the list names every share that
// may hold a publish, and stays within a bound of their number.
//
// Its run is the database's token for the process that wrote it
// (metadb.OpenStats.Run). A boot reads it only for the run the database
// took on trust as the last to serve the volume (metadb.OpenStats.PriorRun,
// set when the process alone stopped): a list of any other run was
// written before some other process served, and is not read.

// StageListFile is the stage list's name in the data directory.
const StageListFile = "stage-shares"

// stageListVersion is the shape of the list this build writes and the
// one shape it reads.
const stageListVersion = 1

type stageListHeader struct {
	V   int    `json:"v"`
	Run string `json:"run"`
}

// afterStageMark runs in OpenStage once the share is noted and before its
// stage/ is made. The tests' seam.
var afterStageMark = func() {}

// stageListSlack is how many lines beyond twice the noted shares the list
// may hold before it is rewritten. A variable so a test can make a small
// list compact.
var stageListSlack = 1024

// stageListSeam is called at each named step of a rewrite of the list by
// compactStageList. The tests' seam.
var stageListSeam = func(point string) {}

// stageListBytes is the list whole for run, naming ids.
func stageListBytes(run string, ids []string) ([]byte, error) {
	head, err := json.Marshal(stageListHeader{V: stageListVersion, Run: run})
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.Write(head)
	buf.WriteByte('\n')
	for _, id := range ids {
		buf.WriteString(id)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}

// notedShares answers the shares that may hold a stage/, sorted.
func (f *FS) notedShares() []string {
	f.stagesMu.Lock()
	ids := make([]string, 0, len(f.stageShares))
	for id := range f.stageShares {
		ids = append(ids, id)
	}
	f.stagesMu.Unlock()
	slices.Sort(ids)
	return ids
}

// BeginStageList writes the list whole for run, durably, naming every
// share noted so far (the ones the boot's visit left holding a stage/), and
// keeps it open for OpenStage's appends. placed, when set, is called with
// the list's path each time the store has put a new file under that name
// (the database binds its open record to the file, metadb.NoteStageList).
// The serving process calls it once
// its boot visit is done and before its listener starts. On an error the
// store keeps no list and whatever file is there names another run or
// cannot be read, so the next boot visits every share directory.
func (f *FS) BeginStageList(run string, placed func(path string)) error {
	if run == "" {
		return errors.New("a stage list needs a run")
	}
	path := filepath.Join(f.dataDir, StageListFile)
	f.listMu.Lock()
	defer f.listMu.Unlock()
	if f.stageList != nil {
		f.stageList.Close()
		f.stageList = nil
	}
	ids := f.notedShares()
	data, err := stageListBytes(run, ids)
	if err == nil {
		err = fsatomic.Write(path, data)
	}
	if err != nil {
		os.Remove(path)
		return fmt.Errorf("writing the stage list: %w", err)
	}
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		os.Remove(path)
		return fmt.Errorf("opening the stage list: %w", err)
	}
	f.stageList, f.listEnded, f.listRun, f.listLines, f.listPlaced = fh, false, run, len(ids), placed
	if placed != nil {
		placed(path)
	}
	return nil
}

// compactStageList rewrites the list to the shares noted now, under listMu,
// which every note and drop of a share holds: a temporary file written and
// synced, renamed over the list, the directory synced, the append handle
// moved to the new file, and placed told. A process that stops before the
// rename leaves the longer list, and one that stops after it the new one;
// each names every share noted. Between the rename and placed the open
// record names the file that was replaced, so a start after a stop there
// visits every share directory. A step that fails before the rename leaves
// the list as it was; one that fails after it removes the file, and the
// store keeps no list.
func (f *FS) compactStageList() {
	path := filepath.Join(f.dataDir, StageListFile)
	tmp := path + ".tmp"
	ids := f.notedShares()
	data, err := stageListBytes(f.listRun, ids)
	if err != nil {
		return
	}
	fh, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	_, err = fh.Write(data)
	if err == nil {
		err = fh.Sync()
	}
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return
	}
	stageListSeam("temporary file written")
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return
	}
	stageListSeam("renamed")
	if d, err := os.Open(f.dataDir); err == nil {
		d.Sync()
		d.Close()
	}
	stageListSeam("directory synced")
	f.stageList.Close()
	f.stageList = nil
	fh, err = os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		os.Remove(path)
		return
	}
	f.stageList, f.listLines = fh, len(ids)
	if f.listPlaced != nil {
		f.listPlaced(path)
	}
	stageListSeam("record bound")
}

// listStage appends share id to the list and syncs it, under listMu the
// caller holds. A store that keeps no list (none begun, or one that failed
// and whose file is removed) has nothing to append to and answers nil; one
// whose list has ended answers ErrClosing, since the file it left names
// the shares a start may visit alone.
func (f *FS) listStage(id string) error {
	if f.stageList == nil {
		if f.listEnded {
			return ErrClosing
		}
		return nil
	}
	if _, err := f.stageList.WriteString(id + "\n"); err != nil {
		return f.mapDiskErr(err)
	}
	if err := f.stageList.Sync(); err != nil {
		return f.mapDiskErr(err)
	}
	f.listLines++
	return nil
}

// endStageList closes the list's handle; the store appends no more, and
// notes no share the list it leaves does not name (listStage).
func (f *FS) endStageList() {
	f.listMu.Lock()
	defer f.listMu.Unlock()
	if f.stageList != nil {
		f.stageList.Close()
		f.stageList = nil
		f.listEnded = true
	}
}

// ReadStageList reads the list the process of run left: the shares
// that may hold a stage/, and whether the list is that run's and reads
// whole (a header of stageListVersion naming run, every line a share
// id). A last line with no newline is an append its process did not
// finish, whose stage/ was never made, and is left out; a share listed
// more than once (noted again after its last stage went) is answered once.
// Anything else
// answers false, and the boot then visits every share directory (BootScan).
func (f *FS) ReadStageList(run string) (ids []string, ok bool) {
	if run == "" {
		return nil, false
	}
	data, err := os.ReadFile(filepath.Join(f.dataDir, StageListFile))
	if err != nil {
		return nil, false
	}
	return parseStageList(data, run)
}

// parseStageList is ReadStageList over the file's bytes.
func parseStageList(data []byte, run string) (ids []string, ok bool) {
	end := bytes.LastIndexByte(data, '\n')
	if end < 0 {
		return nil, false
	}
	lines := bytes.Split(data[:end], []byte{'\n'})
	var head stageListHeader
	if json.Unmarshal(lines[0], &head) != nil || head.V != stageListVersion || head.Run != run {
		return nil, false
	}
	ids = make([]string, 0, len(lines)-1)
	for _, line := range lines[1:] {
		id := string(line)
		if !shareid.ValidID(id) {
			return nil, false
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return slices.Compact(ids), true
}
