// Package live holds shares that exist only while their owner's client is
// connected. Nothing here touches the disk, deliberately: the whole feature
// is that the server relays and stores nothing. See
// the design notes
package live

import (
	"errors"
	"sync"
	"time"
)

const (
	defaultGrace        = 5 * time.Minute
	defaultOfflineAfter = 10 * time.Second
	defaultMaxPerOwner  = 3
)

var ErrTooMany = errors.New("too many live shares for this account")

type File struct {
	Path  string
	Size  int64
	Mime  string
	MTime time.Time
	Slug  string // minted by Create
}

type Record struct {
	ID           string
	Name         string
	Owner        string
	Folder       bool
	PasswordHash string
	ZipSize      int64
	CreatedAt    time.Time
	Files        []File
	// Listing forces the file listing on a share of ONE file, which
	// /share/{id} otherwise redirects straight to the file. Redundant on a
	// share of several files, which lists by default.
	Listing bool
	// Media marks a gallery: /share/{id} opens the pictures. Mutually
	// exclusive with Listing.
	Media bool
	// ExpiresAt is when public links 404, the same clock a stored share
	// uses. Nil means the share lasts until the relay stops.
	ExpiresAt *time.Time
}

type Config struct {
	Grace        time.Duration    // 0 = 5 * time.Minute
	OfflineAfter time.Duration    // 0 = 10 * time.Second
	MaxPerOwner  int              // 0 = 3
	NewID        func() string    // store.NewID
	NewSlug      func() string    // store.NewUUID
	Now          func() time.Time // tests inject a fake clock
}

type Registry struct {
	cfg Config

	mu     sync.Mutex
	shares map[string]*liveShare
	// drained is closed by Drain and never replaced: a closed channel wins
	// every later select, so parked polls release and new ones never park.
	drained chan struct{}
}

// liveShare is the mutable server-side state around an immutable Record.
type liveShare struct {
	rec      Record
	lastSeen time.Time
	// parked counts polls currently held on this share. While one
	// is parked the share is online whatever lastSeen says.
	parked int
	// jobs tracks transfers awaiting a response.
	jobs *jobSet
}

func NewRegistry(cfg Config) *Registry {
	if cfg.Grace <= 0 {
		cfg.Grace = defaultGrace
	}
	if cfg.OfflineAfter <= 0 {
		cfg.OfflineAfter = defaultOfflineAfter
	}
	if cfg.MaxPerOwner <= 0 {
		cfg.MaxPerOwner = defaultMaxPerOwner
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Registry{cfg: cfg, shares: map[string]*liveShare{}, drained: make(chan struct{})}
}

// sweepLocked drops every share whose grace has expired. Called at the top of
// every public method rather than from a ticker: lazy expiry needs no
// goroutine and no Stop, and a 404 on read is exactly as good as a timely
// delete for state nobody is paying for.
func (g *Registry) sweepLocked() {
	now := g.cfg.Now()
	for id, s := range g.shares {
		expired := s.rec.ExpiresAt != nil && now.After(*s.rec.ExpiresAt)
		if expired || (s.parked == 0 && now.Sub(s.lastSeen) > g.cfg.Grace) {
			s.jobs.failAll("live-share-ended")
			delete(g.shares, id)
		}
	}
}

func (g *Registry) Create(rec Record) (Record, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweepLocked()
	n := 0
	for _, s := range g.shares {
		if s.rec.Owner == rec.Owner {
			n++
		}
	}
	if n >= g.cfg.MaxPerOwner {
		return Record{}, ErrTooMany
	}
	rec.ID = g.cfg.NewID()
	rec.CreatedAt = g.cfg.Now()
	for i := range rec.Files {
		rec.Files[i].Slug = g.cfg.NewSlug()
	}
	g.shares[rec.ID] = &liveShare{rec: rec, lastSeen: rec.CreatedAt, jobs: newJobSet()}
	return rec, nil
}

func (g *Registry) Get(id string) (Record, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweepLocked()
	s, ok := g.shares[id]
	if !ok {
		return Record{}, false
	}
	return s.rec, true
}

func (g *Registry) Online(id string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweepLocked()
	s, ok := g.shares[id]
	if !ok {
		return false
	}
	return s.parked > 0 || g.cfg.Now().Sub(s.lastSeen) < g.cfg.OfflineAfter
}

func (g *Registry) MarkSeen(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if s, ok := g.shares[id]; ok {
		s.lastSeen = g.cfg.Now()
	}
}

func (g *Registry) Delete(id, owner string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	s, ok := g.shares[id]
	if !ok || s.rec.Owner != owner {
		return false
	}
	s.jobs.failAll("live-share-ended")
	delete(g.shares, id)
	return true
}

func (g *Registry) CountFor(owner string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweepLocked()
	n := 0
	for _, s := range g.shares {
		if s.rec.Owner == owner {
			n++
		}
	}
	return n
}
