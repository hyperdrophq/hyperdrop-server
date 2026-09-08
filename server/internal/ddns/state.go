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
// are observations made over separate connections and are kept apart on
// purpose: LastIP is what the authenticated update saw, while LastProbe is
// what the preceding credential-free /v1/ip request saw. A multi-homed
// server can route those connections differently without its address moving.
type State struct {
	AssignedName string       `json:"assignedName,omitempty"`
	Custom       *HTTPConfig  `json:"custom,omitempty"`
	Connectivity Connectivity `json:"connectivity,omitempty"`
	Name         string       `json:"name"`
	Token        string       `json:"token"`
	Pending      bool         `json:"pending,omitempty"`
	ServerID     string       `json:"serverID,omitempty"`
	LastUpdate   int64        `json:"lastUpdate,omitempty"`
	LastIP       string       `json:"lastIP,omitempty"`
	LastProbe    string       `json:"lastProbe,omitempty"`
	LastError    string       `json:"lastError,omitempty"`
	ExpiresAt    int64        `json:"expiresAt,omitempty"`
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
	if s.st.AssignedName == "" && s.st.Name != "" && !s.st.Pending {
		s.st.AssignedName = s.st.Name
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
	return s.st.Name != "" && s.st.Token != "" && !s.st.Pending
}

// BeginClaim durably stages the locally generated token before the central
// registry sees it. A lost response or process restart can therefore repeat
// the exact claim without stranding a reservation whose token was never saved.
func (s *Store) BeginClaim(name, token, serverID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := State{Name: strings.ToLower(strings.TrimSpace(name)), Token: strings.TrimSpace(token),
		Pending: true, ServerID: strings.TrimSpace(serverID)}
	if err := s.write(next); err != nil {
		return err
	}
	s.st = next
	return nil
}

func (s *Store) ConfirmClaim() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.st.Pending {
		return nil
	}
	next := s.st
	next.Pending = false
	next.AssignedName = next.Name
	next.ServerID = ""
	if err := s.write(next); err != nil {
		return err
	}
	s.st = next
	return nil
}

// Set adopts a name and its token, discarding any earlier name's history:
// the last update of a name we no longer hold would misreport this one.
func (s *Store) Set(name, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := State{Name: strings.ToLower(strings.TrimSpace(name)), Token: strings.TrimSpace(token), AssignedName: strings.ToLower(strings.TrimSpace(name)), Connectivity: s.st.Connectivity}
	if err := s.write(next); err != nil {
		return err
	}
	s.st = next
	return nil
}

func (s *Store) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := State{AssignedName: s.st.AssignedName, Connectivity: s.st.Connectivity}
	if err := s.write(next); err != nil {
		return err
	}
	s.st = next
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
	next := s.st
	if failure != "" {
		next.LastError = failure
	} else {
		next.LastError = ""
		next.LastUpdate = at
		next.LastIP = ip
		next.LastProbe = probe
		next.ExpiresAt = expiresAt
	}
	if err := s.write(next); err != nil {
		return err
	}
	s.st = next
	return nil
}

// write replaces the file atomically, so a crash mid-write cannot leave the
// token half on disk and the name unusable.
func (s *Store) write(next State) error {
	b, err := json.Marshal(next)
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
