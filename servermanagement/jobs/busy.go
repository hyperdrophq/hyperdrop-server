package jobs

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

// busyLock is the lock in the config directory that every job and every
// step that dials a box holds shared (HoldBusy) and a self-update takes
// exclusive (LockUpdate), so Server Management never replaces itself while it
// works on a box.
const busyLock = "busy.lock"

// busyDir holds one record per shared holder of busyLock, naming what it
// runs; LockUpdate reads them to say what keeps it out. The records sit
// beside the lock rather than in it because Windows refuses reads of a
// locked range.
const busyDir = "busy"

// maxBusyRecord bounds how much of one record LockUpdate reads.
const maxBusyRecord = 512

// busyWait is how long HoldBusy and LockUpdate wait for the lock before
// refusing: long enough to ride out UpdateFree's probe, which holds it
// exclusive for an instant, and short beside a real holder, which holds it
// for the length of a job or an update.
const busyWait = 250 * time.Millisecond

// Doing is the sentence a job of kind on host records while it holds the
// busy lock: "an install on 203.0.113.7 is running".
func Doing(kind Kind, host string) string {
	switch kind {
	case KindInstall:
		return "an install on " + host + " is running"
	case KindResetTwoFactor:
		return "a two-factor reset on " + host + " is running"
	case KindRescueAccount:
		return "an account rescue on " + host + " is running"
	case KindRemove:
		return "a removal from " + host + " is running"
	case KindConfirmIdentity:
		return "a check of " + host + "'s identity is running"
	}
	return "a job on " + host + " is running"
}

// Checking is the sentence a connection check of host records while it
// holds the busy lock.
func Checking(host string) string { return "a check of " + host + " is running" }

// SwitchingAutoUpdate is the sentence a change of host's automatic-update
// switch records.
func SwitchingAutoUpdate(host string) string {
	return "a change of " + host + "'s automatic updates is running"
}

// HoldBusy holds <configDir>/busy.lock shared until unlock, recording what
// (Doing's sentence; empty records nothing) for LockUpdate to name. Any
// number of holders, in this process or others, hold it at once. While a
// self-update holds it, HoldBusy refuses updating after waiting at most
// busyWait.
func HoldBusy(configDir, what string) (unlock func(), err error) {
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return nil, err
	}
	release, err := servers.LockShared(filepath.Join(configDir, busyLock), busyWait)
	if errors.Is(err, servers.ErrLockHeld) {
		return nil, &flow.CodedError{Code: "updating",
			Message: "Server Management is updating itself; try again once it has restarted"}
	}
	if err != nil {
		return nil, err
	}
	record := writeBusyRecord(configDir, what)
	return func() {
		if record != "" {
			os.Remove(record)
		}
		release()
	}, nil
}

// writeBusyRecord writes what into a fresh file under busyDir and answers
// its path, or "" when what is empty or the file cannot be written (the
// holder is then named generically).
func writeBusyRecord(configDir, what string) string {
	if what == "" {
		return ""
	}
	dir := filepath.Join(configDir, busyDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ""
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	path := filepath.Join(dir, hex.EncodeToString(b[:])+".txt")
	if err := os.WriteFile(path, []byte(what), 0o600); err != nil {
		return ""
	}
	return path
}

// LockUpdate takes <configDir>/busy.lock exclusive, waiting at most
// busyWait, for a self-update's download and swap. While any job or dialing step holds it
// shared, it refuses busy naming what runs ("an install on 203.0.113.7 is
// running"), or "a setup job is running" when no holder left a record.
// Holding it, every record under busy/ belongs to a holder that died, and
// they are removed.
func LockUpdate(configDir string) (unlock func(), err error) {
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return nil, err
	}
	unlock, err = servers.LockFile(filepath.Join(configDir, busyLock), busyWait)
	if errors.Is(err, servers.ErrLockHeld) {
		running := busyRecords(configDir)
		if len(running) == 0 {
			running = []string{"a setup job is running"}
		}
		return nil, &flow.CodedError{Code: "busy",
			Message: strings.Join(running, "; ") + ": update Server Management once it has ended"}
	}
	if err != nil {
		return nil, err
	}
	os.RemoveAll(filepath.Join(configDir, busyDir))
	return unlock, nil
}

// UpdateFree reports whether a self-update could take <configDir>/busy.lock
// now: it takes the lock exclusive without waiting and lets go at once,
// leaving the records under busy/ alone. A job or a check starting in that
// instant waits it out (busyWait). False when anything holds the lock, or
// it cannot be opened.
func UpdateFree(configDir string) bool {
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return false
	}
	unlock, err := servers.LockFile(filepath.Join(configDir, busyLock), 0)
	if err != nil {
		return false
	}
	unlock()
	return true
}

// busyRecords are the distinct sentences the holders recorded, sorted.
func busyRecords(configDir string) []string {
	entries, err := os.ReadDir(filepath.Join(configDir, busyDir))
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".txt") {
			continue
		}
		f, err := os.Open(filepath.Join(configDir, busyDir, e.Name()))
		if err != nil {
			continue
		}
		buf := make([]byte, maxBusyRecord)
		n, _ := f.Read(buf)
		f.Close()
		s := strings.TrimSpace(printableLine(string(buf[:n])))
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// printableLine is s with every control character dropped.
func printableLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}
