package dsmpage

// The Storage tab. HyperDrop's data lives in a DSM shared folder, and DSM
// itself moves a shared folder to another volume (Control Panel, Shared
// Folder, Edit, Location). This page guides that move rather than doing it:
// POST /api/storage/stop stops HyperDrop and records "stopped-for-move",
// the owner moves the folder in DSM, and POST /api/storage/start starts
// HyperDrop again and waits for it as a Save does. Both are jobs of the
// worker Save uses, under the same lock. The start script resolves the
// folder through DSM's link at every start, so HyperDrop follows the folder
// to its new volume.

import (
	"net/http"
	"regexp"
	"strings"
	"syscall"
)

const (
	// stopForMoveJobKind and startJobKind are the job files' "job" for the
	// two halves of a move.
	stopForMoveJobKind = "stop-for-move"
	startJobKind       = "start"

	stoppedForMoveState = "stopped-for-move"
	finishMoveText      = "Finish the move first: start HyperDrop on the Storage tab."
	runningAgainText    = "HyperDrop is running again."
	stoppedForMoveText  = "HyperDrop is stopped for a move."
)

// volumeDir matches the directory DSM mounts a volume on.
var volumeDir = regexp.MustCompile(`^volume[0-9]+$`)

// volumeOf answers the volume a resolved path lives on: its name ("/volume2")
// and the path of the volume's directory, or "" and the path itself when it
// names no volume.
func volumeOf(path string) (name, dir string) {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if volumeDir.MatchString(part) {
			return "/" + part, strings.Join(parts[:i+1], "/")
		}
	}
	return "", path
}

// moveHeld answers 409 and true while HyperDrop waits on a storage move.
func (p *page) moveHeld(w http.ResponseWriter) bool {
	if c := p.lastChange(); c != nil && c.HoldsMove {
		writeError(w, http.StatusConflict, finishMoveText)
		return true
	}
	return false
}

// jobFile is a job that carries nothing but its kind.
type jobFile struct {
	Job string `json:"job"`
}

// serveStorage answers where the data folder lives: {"folder", "path",
// "volume", "freeBytes", "available": true}; {"folder", "available": true,
// "locked": true, "text"} when the folder does not resolve; and
// {"available": false} for a package with no shared folder.
func (p *page) serveStorage(w http.ResponseWriter, r *http.Request, user string) {
	folder := readConf(p.deps.ConfPath)["SHARED_FOLDER"]
	if folder == "" {
		writeJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	dir, ok := p.dataDir(folder)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"folder": folder, "available": true, "locked": true, "text": lockedText})
		return
	}
	volume, volDir := volumeOf(dir)
	out := map[string]any{"folder": folder, "path": dir, "volume": volume, "available": true}
	var fs syscall.Statfs_t
	if syscall.Statfs(volDir, &fs) == nil {
		out["freeBytes"] = uint64(fs.Bavail) * uint64(fs.Bsize)
	}
	writeJSON(w, http.StatusOK, out)
}

// serveStopForMove starts the worker that stops HyperDrop for a move.
func (p *page) serveStopForMove(w http.ResponseWriter, r *http.Request, user string) {
	p.startJob(w, stopForMoveJobKind, jobFile{Job: stopForMoveJobKind})
}

// serveStartAfterMove starts the worker that starts HyperDrop again.
func (p *page) serveStartAfterMove(w http.ResponseWriter, r *http.Request, user string) {
	p.startJob(w, startJobKind, jobFile{Job: startJobKind})
}

// StopForMove stops the server and records "stopped-for-move". A server
// that does not stop is started again and the change "failed".
func (p *page) StopForMove(svc Service, clk Clock) LastChange {
	p.record(LastChange{State: "applying", At: clk.Now().Unix(), Job: stopForMoveJobKind})
	if err := svc.Stop(); err != nil {
		svc.Start()
		return p.record(LastChange{State: "failed", Reason: notStoppedText, At: clk.Now().Unix(), Job: stopForMoveJobKind})
	}
	return p.record(LastChange{State: stoppedForMoveState, At: clk.Now().Unix(), Job: stopForMoveJobKind})
}

// StartAfterMove starts the server and waits for it as Save does. A server
// that does not come up leaves the change "failed" with the reason the
// start left, such as the start script's refusal of a folder DSM is still
// moving.
func (p *page) StartAfterMove(svc Service, clk Clock) LastChange {
	p.record(LastChange{State: "applying", At: clk.Now().Unix(), Job: startJobKind})
	if reason, ok := p.startAndWait(svc, clk); !ok {
		return p.record(LastChange{State: "failed", Reason: reason, At: clk.Now().Unix(), Job: startJobKind})
	}
	return p.record(LastChange{State: "done", At: clk.Now().Unix(), Job: startJobKind})
}
