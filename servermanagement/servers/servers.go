// Package servers keeps Server Management's file-locked list of the servers it
// installed or added, at <ConfigDir>/servers.json. The file holds no secret:
// a password, passphrase, token, admin password or join code never appears
// in it.
package servers

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// ErrLockHeld is what LockFile's error wraps when another holder, in this
// process or another, keeps the lock past the wait.
var ErrLockHeld = errors.New("timed out waiting for another process")

// Row is one server Server Management installed or added. It holds no secret.
type Row struct {
	ID        string    `json:"id"`   // 6 lowercase hex characters, unique in the file
	Host      string    `json:"host"` // the SSH host, an IPv4 address or name
	Port      int       `json:"port"`
	User      string    `json:"user"`
	Auth      string    `json:"auth"` // "key", "agent" or "password" (the fact only)
	KeyPath   string    `json:"keyPath,omitempty"`
	HostKey   string    `json:"hostKey,omitempty"` // the pinned SSH fingerprint, when known
	Domain    string    `json:"domain,omitempty"`
	AdminUser string    `json:"adminUser,omitempty"`
	ServerID  string    `json:"serverID,omitempty"`
	Version   string    `json:"version,omitempty"`
	State     string    `json:"state"` // "installed", "added" or "unknown" (an install that did not finish)
	Since     time.Time `json:"since"` // installed or added
}

// fileVersion is the servers.json schema. A file at any other version is
// refused rather than read.
const fileVersion = 1

type fileFormat struct {
	Version int   `json:"version"`
	Servers []Row `json:"servers"`
}

// Store is the server list at a single path, normally <ConfigDir>/servers.json.
type Store struct{ Path string }

// Load returns the stored rows. A missing file loads as no rows. A file
// that does not parse, or whose version is not the one this package writes,
// is an error naming the path; the file is never rewritten by Load.
func (s Store) Load() ([]Row, error) {
	data, err := os.ReadFile(s.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var f fileFormat
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", s.Path, err)
	}
	if f.Version != fileVersion {
		return nil, fmt.Errorf("%s: unsupported servers.json version %d", s.Path, f.Version)
	}
	return f.Servers, nil
}

// Update reads the current rows, applies fn, and writes the result back,
// all under an exclusive lock on a sibling ".lock" file so two processes
// never interleave a read-modify-write. It waits up to 5 seconds for the
// lock and releases it once the write finishes.
func (s Store) Update(fn func(rows []Row) ([]Row, error)) error {
	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	unlock, err := LockFile(s.Path+".lock", 5*time.Second)
	if err != nil {
		return err
	}
	defer unlock()

	rows, err := s.Load()
	if err != nil {
		return err
	}
	rows, err = fn(rows)
	if err != nil {
		return err
	}
	return s.write(rows)
}

// write replaces the file atomically: a temp file in the same directory,
// mode 0600, then a rename over the destination.
func (s Store) write(rows []Row) error {
	if rows == nil {
		rows = []Row{}
	}
	data, err := json.MarshalIndent(fileFormat{Version: fileVersion, Servers: rows}, "", "  ")
	if err != nil {
		return err
	}

	dir := filepath.Dir(s.Path)
	tmp, err := os.CreateTemp(dir, ".servers-*.json.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // no-op once the rename below succeeds

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, s.Path)
}

// Upsert replaces the row with the same Host and Port, keeping its existing
// ID, else appends r with a fresh ID.
func Upsert(rows []Row, r Row) []Row {
	for i, row := range rows {
		if row.Host == r.Host && row.Port == r.Port {
			r.ID = row.ID
			out := make([]Row, len(rows))
			copy(out, rows)
			out[i] = r
			return out
		}
	}
	r.ID = newID(rows)
	out := make([]Row, len(rows), len(rows)+1)
	copy(out, rows)
	return append(out, r)
}

// Merge is Upsert for a run that knows less than the row it replaces: the
// row with the same Host and Port keeps its ID and, wherever r leaves them
// empty, its ServerID, Version, HostKey, AdminUser and Domain. Every other
// field is r's. Without such a row, r is appended with a fresh ID.
func Merge(rows []Row, r Row) []Row {
	for _, row := range rows {
		if row.Host != r.Host || row.Port != r.Port {
			continue
		}
		for _, f := range []struct{ dst, src *string }{
			{&r.ServerID, &row.ServerID}, {&r.Version, &row.Version}, {&r.HostKey, &row.HostKey},
			{&r.AdminUser, &row.AdminUser}, {&r.Domain, &row.Domain},
		} {
			if *f.dst == "" {
				*f.dst = *f.src
			}
		}
		break
	}
	return Upsert(rows, r)
}

// Remove drops the row with the given Host and Port, if any.
func Remove(rows []Row, host string, port int) []Row {
	out := make([]Row, 0, len(rows))
	for _, row := range rows {
		if row.Host == host && row.Port == port {
			continue
		}
		out = append(out, row)
	}
	return out
}

// Key is the host:port key Find takes for host and port; a port of 0 is 22.
func Key(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(cmp.Or(port, 22)))
}

// Listed is the row the list holds for host and port (a port of 0 is 22); a
// list that cannot be read holds none.
func (s Store) Listed(host string, port int) (Row, bool) {
	rows, err := s.Load()
	if err != nil {
		return Row{}, false
	}
	return Find(rows, Key(host, port))
}

// Find looks a row up by ID, by a bare host (implying port 22), or by
// host:port.
func Find(rows []Row, key string) (Row, bool) {
	host, port, hasPort := splitHostPort(key)
	for _, row := range rows {
		if row.ID == key {
			return row, true
		}
		if hasPort && row.Host == host && row.Port == port {
			return row, true
		}
		if !hasPort && row.Host == key && row.Port == 22 {
			return row, true
		}
	}
	return Row{}, false
}

func splitHostPort(key string) (host string, port int, ok bool) {
	h, p, err := net.SplitHostPort(key)
	if err != nil {
		return "", 0, false
	}
	port, err = strconv.Atoi(p)
	if err != nil {
		return "", 0, false
	}
	return h, port, true
}

// newID returns 6 lowercase hex characters not already used as an ID among
// rows, regenerating on the rare collision.
func newID(rows []Row) string {
	b := make([]byte, 3)
	for {
		_, _ = rand.Read(b)
		id := hex.EncodeToString(b)
		if _, used := findByID(rows, id); !used {
			return id
		}
	}
}

func findByID(rows []Row, id string) (Row, bool) {
	for _, row := range rows {
		if row.ID == id {
			return row, true
		}
	}
	return Row{}, false
}
