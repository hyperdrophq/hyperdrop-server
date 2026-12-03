package sharefs

import (
	"encoding/json"
	"slices"

	"hyperdrop/server/internal/shareid"
)

// The stage record is what lets a boot after a clean close visit only the
// shares that may hold a stage/, rather than every share directory: CloseRecord
// writes down stageShares at the close, and the database keeps it inside its
// clean-close record (metadb.CleanCloseFile, "volume"), which every serving
// open of every release takes. A boot holds it only when the record was
// trusted, so the process that wrote it was the last one to serve the volume,
// and that process kept stageShares complete: its own boot visit found every
// stage/ (by the full scan, or by the record before it, the same argument one
// close earlier), and OpenStage, the one maker of a stage/ directory, notes
// its share before it makes one and refuses once the record is written.

// stageRecordVersion is the shape of the stage record this build writes and
// the one shape it reads; a record of any other is not trusted, so the boot
// visits every share directory.
const stageRecordVersion = 1

// stageRecord is CloseRecord's answer.
type stageRecord struct {
	V           int      `json:"v"`
	StageShares []string `json:"stageShares"`
}

// markStageShare notes share id among the ones that may hold a stage/,
// before OpenStage makes one, in the stage list first when the store
// keeps one (listStage) and for a share not yet noted; ErrClosing once
// CloseRecord has sealed the store, and the list's error when it cannot
// take the share, which then is not noted.
func (f *FS) markStageShare(id string) error {
	f.stagesMu.Lock()
	sealed, noted := f.stagesSealed, f.stageShares[id]
	f.stagesMu.Unlock()
	switch {
	case sealed:
		return ErrClosing
	case noted:
		return nil
	}
	if err := f.listStage(id); err != nil {
		return err
	}
	f.stagesMu.Lock()
	defer f.stagesMu.Unlock()
	if f.stagesSealed {
		return ErrClosing
	}
	f.stageShares[id] = true
	return nil
}

// CloseRecord ends the stage list, seals the store against new publishes
// (OpenStage answers ErrClosing from then on) and answers the stage record: every share that
// may hold a stage/, for the database's clean-close record. The serving
// process calls it once, after its listeners and request handlers have
// stopped and before it closes the database.
func (f *FS) CloseRecord() json.RawMessage {
	f.endStageList()
	f.stagesMu.Lock()
	f.stagesSealed = true
	ids := make([]string, 0, len(f.stageShares))
	for id := range f.stageShares {
		ids = append(ids, id)
	}
	f.stagesMu.Unlock()
	slices.Sort(ids)
	data, err := json.Marshal(stageRecord{V: stageRecordVersion, StageShares: ids})
	if err != nil {
		return nil
	}
	return data
}

// StageShares reads a stage record CloseRecord wrote: the shares that may
// hold a stage/, and whether raw is a record this build reads (of
// stageRecordVersion, every id valid). A nil or foreign record answers
// false, and the boot then visits every share directory (BootScan).
func StageShares(raw json.RawMessage) (ids []string, ok bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var rec stageRecord
	if json.Unmarshal(raw, &rec) != nil || rec.V != stageRecordVersion || rec.StageShares == nil {
		return nil, false
	}
	for _, id := range rec.StageShares {
		if !shareid.ValidID(id) {
			return nil, false
		}
	}
	return rec.StageShares, true
}
