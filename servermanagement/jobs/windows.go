package jobs

import (
	"errors"
	"sync"

	"hyperdrop/servermanagement/flow"
)

// ErrJobEnded is Windows.Show's answer for a job that has ended: its page
// is closed and no window can show it.
var ErrJobEnded = &flow.CodedError{Code: "job-ended", Message: "the job has ended; its window is closed"}

// Windows opens the windows of one front end's jobs, so two waits of one
// job never open two windows. Launch opens a window on a job's record;
// Launch (the function) is the real one.
type Windows struct {
	Launch func(configDir, id string) error

	mu       sync.Mutex
	launched map[string]bool
}

// Show makes sure j's page is served and a window shows it. A job whose
// window has never been opened gets one on the page's first token. A
// window already open is left alone, and so is one opened but not yet
// connected (still loading). A window that connected and was closed is
// replaced by a new one on a fresh token, since the first window spent
// the token it opened with. reopen always opens a new window on a fresh
// token. An ended job answers ErrJobEnded, as does one whose page has
// ended before its State reports the end, and a failed launch its error.
func (w *Windows) Show(j *Job, reopen bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	state := j.State()
	if Ended(state) {
		return ErrJobEnded
	}
	launched := w.launched[j.ID()]
	var err error
	switch {
	case reopen:
		if _, err = j.Serve(); err == nil {
			_, err = j.Reopen()
		}
	case state.Window == "open":
		return nil
	case !launched:
		_, err = j.Serve()
	case state.Window == "none":
		return nil
	default:
		_, err = j.Reopen()
	}
	if err != nil {
		if errors.Is(err, errPageEnded) || Ended(j.State()) {
			return ErrJobEnded
		}
		return err
	}
	if err := w.Launch(j.configDir, j.ID()); err != nil {
		return err
	}
	if w.launched == nil {
		w.launched = map[string]bool{}
	}
	w.launched[j.ID()] = true
	return nil
}

// Ended reports whether s is a job's final state.
func Ended(s State) bool {
	switch s.Status {
	case StatusDone, StatusFailed, StatusCancelled:
		return true
	}
	return false
}
