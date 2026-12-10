// Package forward holds the address this server last left: the one old
// domain whose hosts still answer and redirect to the current domain. The
// state is the file <dataDir>/forwards, beside the domain and the free name,
// so a release that does not know the file leaves it untouched.
//
// The file is a list because the wire is one. Two kinds of entry can stand
// in it: at most one whose domain is not the current one, which is the
// address that forwards, and, while a free name is being replaced, the
// current free name parked with its token until the replacement connects or
// is given up. An entry naming the current domain never forwards; every
// reader that takes the current domain filters it out.
package forward

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"strings"
	"sync"

	"hyperdrop/server/internal/fsatomic"
)

const (
	// KindOwn is a domain whose DNS its owner manages.
	KindOwn = "own"
	// KindFree is a name of the names service, held by Token.
	KindFree = "free"

	// StateForwarding: the old hosts answer and redirect.
	StateForwarding = "forwarding"
	// StateWaiting: an own domain whose records no longer point here, or
	// whose certificate keeps failing. It resumes when they point here again.
	StateWaiting = "waiting"
	// StateFailing: a free name whose heartbeat the names service refuses
	// for now.
	StateFailing = "failing"

	// releasingKept bounds the disconnects still owed to the names service.
	// One is added per replaced free entry and removed when the service
	// answers, so more than a few means the service has been unreachable
	// across that many moves; the oldest is then dropped.
	releasingKept = 8
)

// Entry is one old address. Name, Token and LastIP belong to a free name:
// its label and the machine token that moves its records. Recipe belongs
// to an own domain that kept the DDNS recipe it had when the server left
// it. LastUpdate, LastProbe, LastError, RetryAt and Failures describe the
// last heartbeat of a free name or the last run of an own domain's recipe.
type Entry struct {
	Domain    string `json:"domain"`
	Kind      string `json:"kind"`
	Since     int64  `json:"since"`
	State     string `json:"state"`
	Detail    string `json:"detail,omitempty"`
	CheckedAt int64  `json:"checkedAt,omitempty"`

	Name  string `json:"name,omitempty"`
	Token string `json:"token,omitempty"`
	// Recipe is the ddns package's recipe for an old own domain, provider
	// credentials included, kept as it stores it: the file is mode 0600, like
	// the free name's.
	Recipe     json.RawMessage `json:"recipe,omitempty"`
	LastUpdate int64           `json:"lastUpdate,omitempty"`
	LastIP     string          `json:"lastIP,omitempty"`
	LastProbe  string          `json:"lastProbe,omitempty"`
	LastError  string          `json:"lastError,omitempty"`
	RetryAt    int64           `json:"retryAt,omitempty"`
	Failures   int             `json:"failures,omitempty"`
}

// Free reports whether e is a free name this server still holds a token for.
func (e Entry) Free() bool { return e.Kind == KindFree && e.Name != "" && e.Token != "" }

// Recipes reports whether e is an own domain that keeps a DDNS recipe.
func (e Entry) Recipes() bool { return e.Kind == KindOwn && len(e.Recipe) != 0 }

// Release is a free name's disconnect still owed to the names service: the
// name stopped forwarding and its records are withdrawn once the service
// answers.
type Release struct {
	Name  string `json:"name"`
	Token string `json:"token"`
}

type document struct {
	V         int       `json:"v"`
	Names     []Entry   `json:"names"`
	Releasing []Release `json:"releasing,omitempty"`
}

// Store is the forwards file and its copy in memory. A nil Store holds
// nothing and refuses every write.
type Store struct {
	// Changed, when set, is told after every write, once the store's lock is
	// released. It can run under the domain manager's lock (a move writes the
	// list from the manager's hooks), so it must not call into the manager.
	// Set it before the store is shared.
	Changed func()

	path  string
	mu    sync.RWMutex
	doc   document
	dirty bool
}

// unlock releases the write lock and reports a write made under it.
func (s *Store) unlock() {
	wrote := s.dirty
	s.dirty = false
	s.mu.Unlock()
	if wrote && s.Changed != nil {
		s.Changed()
	}
}

var errNoStore = errors.New("forward: no store")

// Load reads the file; a missing one is an empty list. A file that does not
// parse is set aside as <path>.corrupt and the server starts with no old
// address, like the free name's file: the set-aside copy keeps a free name's
// token for an operator.
func Load(path string) (*Store, error) {
	s := &Store{path: path, doc: document{V: 1}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var doc document
	if err := json.Unmarshal(b, &doc); err != nil {
		aside := path + ".corrupt"
		if rerr := os.Rename(path, aside); rerr != nil {
			log.Printf("forward: %s does not parse (%v) and could not be set aside (%v); starting with no old address", path, err, rerr)
		} else {
			log.Printf("forward: %s does not parse (%v); set aside as %s, starting with no old address", path, err, aside)
		}
		return s, nil
	}
	doc.V = 1
	kept := doc.Names[:0]
	for _, e := range doc.Names {
		e.Domain = normalize(e.Domain)
		if e.Domain == "" || (e.Kind != KindOwn && e.Kind != KindFree) {
			continue
		}
		kept = append(kept, e)
	}
	doc.Names = kept
	s.doc = doc
	return s, nil
}

func normalize(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

// Entries is every entry in the file, oldest first, the current domain's
// parked entry included.
func (s *Store) Entries() []Entry {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Entry(nil), s.doc.Names...)
}

// Forwarding is the entries that forward while current is the server's
// domain: every entry but one naming current.
func (s *Store) Forwarding(current string) []Entry {
	if s == nil {
		return nil
	}
	current = normalize(current)
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Entry
	for _, e := range s.doc.Names {
		if e.Domain != current {
			out = append(out, e)
		}
	}
	return out
}

// Forwards reports whether domain is an old address while current is the
// server's domain.
func (s *Store) Forwards(domain, current string) bool {
	if s == nil {
		return false
	}
	domain, current = normalize(domain), normalize(current)
	if domain == "" || domain == current {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.doc.Names {
		if e.Domain == domain {
			return true
		}
	}
	return false
}

// Get is the entry for domain.
func (s *Store) Get(domain string) (Entry, bool) {
	if s == nil {
		return Entry{}, false
	}
	domain = normalize(domain)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.doc.Names {
		if e.Domain == domain {
			return e, true
		}
	}
	return Entry{}, false
}

// Releasing is the disconnects still owed to the names service.
func (s *Store) Releasing() []Release {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Release(nil), s.doc.Releasing...)
}

// Put lists e as the newest entry, replacing an entry for the same domain.
func (s *Store) Put(e Entry) error {
	if s == nil {
		return errNoStore
	}
	e.Domain = normalize(e.Domain)
	if e.Domain == "" {
		return errors.New("forward: an entry needs a domain")
	}
	if e.Kind != KindFree {
		e = Entry{Domain: e.Domain, Kind: KindOwn, Since: e.Since, State: e.State, Detail: e.Detail, CheckedAt: e.CheckedAt,
			Recipe: e.Recipe, LastUpdate: e.LastUpdate, LastProbe: e.LastProbe,
			LastError: e.LastError, RetryAt: e.RetryAt, Failures: e.Failures}
		if len(e.Recipe) == 0 {
			e.Recipe, e.LastUpdate, e.LastProbe, e.LastError, e.RetryAt, e.Failures = nil, 0, "", "", 0, 0
		}
	}
	if e.State == "" {
		e.State = StateForwarding
	}
	s.mu.Lock()
	defer s.unlock()
	next := s.copyLocked()
	next.Names = append(without(next.Names, e.Domain), e)
	return s.commitLocked(next)
}

// Change edits the entry for domain in place and reports whether there was
// one.
func (s *Store) Change(domain string, edit func(*Entry)) (bool, error) {
	if s == nil {
		return false, errNoStore
	}
	domain = normalize(domain)
	s.mu.Lock()
	defer s.unlock()
	next := s.copyLocked()
	for i := range next.Names {
		if next.Names[i].Domain != domain {
			continue
		}
		edit(&next.Names[i])
		next.Names[i].Domain = domain
		return true, s.commitLocked(next)
	}
	return false, nil
}

// Remove unlists domain and answers the entry it held. Nothing is owed to
// the names service for it: the caller either disconnected the name already
// or still holds it elsewhere.
func (s *Store) Remove(domain string) (Entry, bool, error) {
	if s == nil {
		return Entry{}, false, errNoStore
	}
	domain = normalize(domain)
	s.mu.Lock()
	defer s.unlock()
	for _, e := range s.doc.Names {
		if e.Domain == domain {
			next := s.copyLocked()
			next.Names = without(next.Names, domain)
			return e, true, s.commitLocked(next)
		}
	}
	return Entry{}, false, nil
}

// Trim keeps one old address while current is the server's domain: the
// newest entry not naming current. Every older one stops forwarding and is
// answered; a free one's disconnect joins the releasing queue in the same
// write. An entry naming current is left for the caller.
func (s *Store) Trim(current string) ([]Entry, error) {
	if s == nil {
		return nil, nil
	}
	current = normalize(current)
	s.mu.Lock()
	defer s.unlock()
	newest := -1
	for i, e := range s.doc.Names {
		if e.Domain != current {
			newest = i
		}
	}
	var ended []Entry
	next := s.copyLocked()
	next.Names = next.Names[:0]
	for i, e := range s.doc.Names {
		if e.Domain == current || i == newest {
			next.Names = append(next.Names, e)
			continue
		}
		ended = append(ended, e)
		if e.Free() {
			next.Releasing = append(next.Releasing, Release{Name: e.Name, Token: e.Token})
		}
	}
	if len(ended) == 0 {
		return nil, nil
	}
	if over := len(next.Releasing) - releasingKept; over > 0 {
		for _, r := range next.Releasing[:over] {
			log.Printf("forward: giving up disconnecting %s from the names service; connect or release it in the names account", r.Name)
		}
		next.Releasing = next.Releasing[over:]
	}
	return ended, s.commitLocked(next)
}

// Released drops one owed disconnect once the names service answered it.
func (s *Store) Released(r Release) error {
	if s == nil {
		return errNoStore
	}
	s.mu.Lock()
	defer s.unlock()
	next := s.copyLocked()
	next.Releasing = next.Releasing[:0]
	found := false
	for _, have := range s.doc.Releasing {
		if have == r {
			found = true
			continue
		}
		next.Releasing = append(next.Releasing, have)
	}
	if !found {
		return nil
	}
	return s.commitLocked(next)
}

func without(names []Entry, domain string) []Entry {
	out := names[:0]
	for _, e := range names {
		if e.Domain != domain {
			out = append(out, e)
		}
	}
	return out
}

// copyLocked is a document whose slices the caller may edit. The caller
// holds s.mu.
func (s *Store) copyLocked() document {
	return document{V: 1,
		Names:     append([]Entry(nil), s.doc.Names...),
		Releasing: append([]Release(nil), s.doc.Releasing...)}
}

// commitLocked writes next atomically and, once it is on disk, makes it the
// state in memory. The caller holds s.mu.
func (s *Store) commitLocked(next document) error {
	if next.Names == nil {
		next.Names = []Entry{}
	}
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := fsatomic.Write(s.path, append(b, '\n')); err != nil {
		return err
	}
	s.doc = next
	s.dirty = true
	return nil
}
