package migrate

import (
	"encoding/json"
	"os"
	"time"
)

// Phase is where a migration has got to. Persisted, so it survives a restart.
type Phase string

const (
	PhaseIdle      Phase = ""
	PhasePreflight Phase = "preflight"
	PhaseSeed      Phase = "seed"
	PhaseBulk      Phase = "bulk"
	PhaseDelta     Phase = "delta"
	// PhaseCopied: the copy has converged and the source is still live and
	// writable. Deliberately NOT Active — leaving Run parked in "delta" made
	// the migration look permanently in progress, so a second delta pass and
	// the cutover were both refused with 409 "already running".
	PhaseCopied    Phase = "copied"
	PhaseCutover   Phase = "cutover"
	PhaseDone      Phase = "done"
	PhaseFailed    Phase = "failed"
	PhaseCancelled Phase = "cancelled"
)

// State is the source's whole migration, persisted to <data>/migration.json
// before every phase transition.
type State struct {
	Phase        Phase  `json:"phase"`
	DestBaseURL  string `json:"destBaseURL,omitempty"`
	DestToken    string `json:"destToken,omitempty"`
	DestServerID string `json:"destServerID,omitempty"`
	// ReadOnly must be persisted. A source that crashed during cutover and
	// came back writable while DNS pointed at the destination would be a split
	// brain, and the writes it silently swallowed would be the owner's own new
	// shares.
	ReadOnly     bool   `json:"readOnly,omitempty"`
	BytesDone    int64  `json:"bytesDone"`
	BytesTotal   int64  `json:"bytesTotal"`
	FilesDone    int64  `json:"filesDone"`
	FilesTotal   int64  `json:"filesTotal"`
	CurrentShare string `json:"currentShare,omitempty"`
	// StalledErr is set while the destination is unreachable: the migration
	// keeps retrying and says why, rather than failing.
	StalledErr string    `json:"stalledErr,omitempty"`
	Err        string    `json:"error,omitempty"`
	StartedAt  time.Time `json:"startedAt,omitempty"`
	UpdatedAt  time.Time `json:"updatedAt,omitempty"`
}

// Active reports whether work is in flight — the guard that stops a second
// migration starting on top of a running one.
func (st State) Active() bool {
	switch st.Phase {
	case PhasePreflight, PhaseSeed, PhaseBulk, PhaseDelta, PhaseCutover:
		return true
	}
	return false
}

// LoadState reads the state file. A missing OR unreadable file yields an idle
// state rather than an error: a torn write must not wedge the server at boot,
// and idle is the safe interpretation (the source simply serves normally).
//
// The one thing this must not lose is ReadOnly — which is why SaveState writes
// tmp + fsync + rename, so the file is never observed half-written.
func LoadState(path string) (State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return State{Phase: PhaseIdle}, nil
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return State{Phase: PhaseIdle}, nil
	}
	return st, nil
}

// SaveState atomically replaces the state file.
func SaveState(path string, st State) error {
	st.UpdatedAt = time.Now()
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeSync(path, data)
}
