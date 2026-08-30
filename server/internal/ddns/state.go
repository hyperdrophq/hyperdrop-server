// Package ddns holds the server's free-name address: the name it was given,
// the token that lets it move that name, and what the last attempt to do so
// did. The names service itself lives in names/ and is versioned separately.
package ddns

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
)

// Zone is where free names live. One constant, because a name and its FQDN
// must never disagree between the route, the updater and the log.
const Zone = "hyperdrop.link"

func FQDN(name string) string { return name + "." + Zone }

// nameShape is what the names service issues: 5 to 32 characters of
// lowercase letters, digits and hyphens, never starting or ending with one.
var nameShape = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{3,30})[a-z0-9]$`)

// ValidName reports whether name is a shape the names service issues.
// Checked here once so a name accepted at one call site and refused at
// another can never happen: PUT /api/ddns and the boot-time HYPERDROP_DDNS_NAME
// both call this single definition.
func ValidName(name string) bool {
	return nameShape.MatchString(name) && !strings.Contains(name, "--")
}

// State is what is persisted. ExpiresAt is what the service last told us,
// not a value computed here: when updates start failing it stops advancing,
// which is exactly what a warning must count down to. LastIP and LastProbe
// are two different observers of the same address and are kept apart on
// purpose: LastIP is what the names service saw on its own connection,
// LastProbe is what this server's own probe last reported, and the two can
// legitimately disagree forever (a multi-homed server, an intercepting
// resolver) without the server's address having moved at all.
type State struct {
	Name       string `json:"name"`
	Token      string `json:"token"`
	LastUpdate int64  `json:"lastUpdate,omitempty"`
	LastIP     string `json:"lastIP,omitempty"`
	LastProbe  string `json:"lastProbe,omitempty"`
	LastError  string `json:"lastError,omitempty"`
	ExpiresAt  int64  `json:"expiresAt,omitempty"`
}

type Store struct {
	path string
	mu   sync.Mutex
	st   State
}

// Load reads the state, treating an absent file as "no name", which is the
// state every server that never took one is in.
func Load(path string) (*Store, error) {
	s := &Store{path: path}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.st); err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	return s, nil
}

func (s *Store) Snapshot() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st
}

func (s *Store) Configured() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.Name != "" && s.st.Token != ""
}

// Set adopts a name and its token, discarding any earlier name's history:
// the last update of a name we no longer hold would misreport this one.
func (s *Store) Set(name, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st = State{Name: strings.ToLower(strings.TrimSpace(name)), Token: strings.TrimSpace(token)}
	return s.write()
}

func (s *Store) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st = State{}
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Record stores the outcome of one attempt: ip is what the names service
// reported, probe is what this server's own address probe reported at the
// same tick. A failure never disturbs the last success, including
// LastProbe, because the warning in the app counts from that and the next
// tick's move comparison must still be against the last CONFIRMED probe.
func (s *Store) Record(ip, probe string, at, expiresAt int64, failure string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Name == "" {
		return nil
	}
	if failure != "" {
		s.st.LastError = failure
		return s.write()
	}
	s.st.LastError = ""
	s.st.LastUpdate = at
	s.st.LastIP = ip
	s.st.LastProbe = probe
	s.st.ExpiresAt = expiresAt
	return s.write()
}

// write replaces the file atomically, so a crash mid-write cannot leave the
// token half on disk and the name unusable.
func (s *Store) write() error {
	b, err := json.Marshal(s.st)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
