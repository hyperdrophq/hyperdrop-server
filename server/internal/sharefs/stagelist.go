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
// directory, the first time the share is noted (markStageShare). So at any
// instant the list names every share that may hold one.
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
	f.stagesMu.Lock()
	ids := make([]string, 0, len(f.stageShares))
	for id := range f.stageShares {
		ids = append(ids, id)
	}
	f.stagesMu.Unlock()
	slices.Sort(ids)
	head, err := json.Marshal(stageListHeader{V: stageListVersion, Run: run})
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	buf.Write(head)
	buf.WriteByte('\n')
	for _, id := range ids {
		buf.WriteString(id)
		buf.WriteByte('\n')
	}
	path := filepath.Join(f.dataDir, StageListFile)
	f.listMu.Lock()
	defer f.listMu.Unlock()
	if f.stageList != nil {
		f.stageList.Close()
		f.stageList = nil
	}
	if err := fsatomic.Write(path, buf.Bytes()); err != nil {
		os.Remove(path)
		return fmt.Errorf("writing the stage list: %w", err)
	}
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		os.Remove(path)
		return fmt.Errorf("opening the stage list: %w", err)
	}
	f.stageList, f.listPlaced = fh, placed
	if placed != nil {
		placed(path)
	}
	return nil
}

// listStage appends share id to the list and syncs it; nothing when
// the store keeps none.
func (f *FS) listStage(id string) error {
	f.listMu.Lock()
	defer f.listMu.Unlock()
	if f.stageList == nil {
		return nil
	}
	if _, err := f.stageList.WriteString(id + "\n"); err != nil {
		return f.mapDiskErr(err)
	}
	return f.mapDiskErr(f.stageList.Sync())
}

// endStageList closes the list's handle; the store appends no more.
func (f *FS) endStageList() {
	f.listMu.Lock()
	defer f.listMu.Unlock()
	if f.stageList != nil {
		f.stageList.Close()
		f.stageList = nil
	}
}

// ReadStageList reads the list the process of run left: the shares
// that may hold a stage/, and whether the list is that run's and reads
// whole (a header of stageListVersion naming run, every line a share
// id). A last line with no newline is an append its process did not
// finish, whose stage/ was never made, and is left out. Anything else
// answers false, and the boot then visits every share directory (BootScan).
func (f *FS) ReadStageList(run string) (ids []string, ok bool) {
	if run == "" {
		return nil, false
	}
	data, err := os.ReadFile(filepath.Join(f.dataDir, StageListFile))
	if err != nil {
		return nil, false
	}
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
	return ids, true
}
