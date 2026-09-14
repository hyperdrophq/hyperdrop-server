package stream

import (
	"errors"
	"time"
)

// ErrNoSuchShare is returned when the id names no stream share this account
// owns. One error for "wrong id" and "not yours", so an id cannot be probed.
var ErrNoSuchShare = errors.New("no such stream share")

// AddFiles hands more files to a relay that is already running. The share's id
// and every link already given out keep working, and each new file gets a slug
// of its own so it has a link like the first ones.
//
// A path the relay ALREADY serves is replaced in place and keeps its slug, the
// same rule `add` follows for a stored share: the point of both is that a link
// already sent keeps resolving, to the new bytes.
//
// The relay's own client is what serves the bytes, so this only widens what the
// server will hand out job for; a client that has not learned about the new
// files yet simply fails those jobs the way it fails any file it cannot read.
// zipSize > 0 replaces the archive length the share was created with: /zip
// declares it as Content-Length before a byte moves, so a wider file list owes
// a new figure or the archive ends short of what was promised.
func (g *Registry) AddFiles(id, owner string, files []File, zipSize int64) (Record, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweepLocked()
	s, ok := g.shares[id]
	if !ok || s.rec.Owner != owner {
		return Record{}, ErrNoSuchShare
	}
	for _, f := range files {
		if i := indexOfPath(s.rec.Files, f.Path); i >= 0 {
			// Keep the slug, take everything else: the link is the promise.
			f.Slug = s.rec.Files[i].Slug
			s.rec.Files[i] = f
			continue
		}
		f.Slug = g.cfg.NewSlug()
		s.rec.Files = append(s.rec.Files, f)
	}
	if zipSize > 0 {
		s.rec.ZipSize = zipSize
	}
	return s.rec, nil
}

func indexOfPath(files []File, path string) int {
	for i, f := range files {
		if f.Path == path {
			return i
		}
	}
	return -1
}

// SetListing records whether /share/{id} opens the file listing even for a
// share of ONE file. The share's id and every link already given out keep
// working: listing only changes what /share/{id} itself resolves to.
func (g *Registry) SetListing(id, owner string, listing bool) (Record, error) {
	return g.patch(id, owner, func(rec *Record) {
		rec.Listing = listing
		if listing {
			rec.Media = false
		}
	})
}

// Meta is the share-level fields a PATCH can change without touching files.
type Meta struct {
	Listing, Media *bool
	// Entry: nil = unchanged, pointer to "" = no website, otherwise the page.
	Entry *string
	Name  *string
	// PasswordHash: nil = unchanged, pointer to "" = remove, otherwise set.
	PasswordHash *string
	SetExpiry    bool
	ExpiresAt    *time.Time
}

func (g *Registry) PatchMeta(id, owner string, meta Meta) (Record, error) {
	return g.patch(id, owner, func(rec *Record) {
		if meta.Listing != nil {
			rec.Listing = *meta.Listing
		}
		if meta.Media != nil {
			rec.Media = *meta.Media
		}
		if meta.Entry != nil {
			rec.Entry = *meta.Entry
		}
		// A last-resort clamp, not the validation. What a link opens is one
		// question, and the API refuses a PATCH whose RESULTING state answers
		// it twice (see refuseOpens in the api package), so this is
		// unreachable from a request. It stays so the registry cannot hold a
		// record claiming to be both, and it clears Listing rather than Media
		// because a gallery IS the landing page.
		if rec.Listing && rec.Media {
			rec.Listing = false
		}
		if meta.Name != nil {
			rec.Name = *meta.Name
		}
		if meta.PasswordHash != nil {
			rec.PasswordHash = *meta.PasswordHash
		}
		if meta.SetExpiry {
			rec.ExpiresAt = meta.ExpiresAt
		}
	})
}

// ReplaceFiles swaps the whole file list, keeping slugs for paths the relay
// already served so a link already sent still resolves.
func (g *Registry) ReplaceFiles(id, owner string, files []File, zipSize int64) (Record, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweepLocked()
	s, ok := g.shares[id]
	if !ok || s.rec.Owner != owner {
		return Record{}, ErrNoSuchShare
	}
	out := make([]File, 0, len(files))
	for _, f := range files {
		if i := indexOfPath(s.rec.Files, f.Path); i >= 0 {
			f.Slug = s.rec.Files[i].Slug
		} else {
			f.Slug = g.cfg.NewSlug()
		}
		out = append(out, f)
	}
	s.rec.Files = out
	if zipSize > 0 {
		s.rec.ZipSize = zipSize
	}
	return s.rec, nil
}

func (g *Registry) patch(id, owner string, fn func(*Record)) (Record, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweepLocked()
	s, ok := g.shares[id]
	if !ok || s.rec.Owner != owner {
		return Record{}, ErrNoSuchShare
	}
	fn(&s.rec)
	return s.rec, nil
}
