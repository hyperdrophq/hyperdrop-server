package liveshare

import (
	"slices"
	"time"
)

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
	return g.patch(id, owner, func(rec *Record) {
		for _, f := range files {
			if i := indexOfPath(rec.Files, f.Path); i >= 0 {
				// Keep the slug, take everything else: the link is the promise.
				f.Slug = rec.Files[i].Slug
				rec.Files[i] = f
				continue
			}
			f.Slug = g.cfg.NewSlug()
			rec.Files = append(rec.Files, f)
		}
		if zipSize > 0 {
			rec.ZipSize = zipSize
		}
	})
}

func indexOfPath(files []File, path string) int {
	return slices.IndexFunc(files, func(f File) bool { return f.Path == path })
}

// Meta is the share-level fields a PATCH can change without touching files.
type Meta struct {
	Listing, Media *bool
	// Entry: nil = unchanged, pointer to "" = no web page, otherwise the page.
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
		// it twice (linkOpens.refuse in the api package), so this is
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
			rec.PasswordGen++
		}
		if meta.SetExpiry {
			rec.ExpiresAt = meta.ExpiresAt
		}
	})
}

// ReplaceFiles swaps the whole file list, keeping slugs for paths the relay
// already served so a link already sent still resolves.
func (g *Registry) ReplaceFiles(id, owner string, files []File, zipSize int64) (Record, error) {
	return g.patch(id, owner, func(rec *Record) {
		out := make([]File, 0, len(files))
		for _, f := range files {
			if i := indexOfPath(rec.Files, f.Path); i >= 0 {
				f.Slug = rec.Files[i].Slug
			} else {
				f.Slug = g.cfg.NewSlug()
			}
			out = append(out, f)
		}
		rec.Files = out
		if zipSize > 0 {
			rec.ZipSize = zipSize
		}
	})
}

// patch applies fn to the live share's record under the registry lock. The
// id must name a live share this account owns; "wrong id" and "not yours"
// are one error (ErrNoShare), so an id cannot be probed.
func (g *Registry) patch(id, owner string, fn func(*Record)) (Record, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweepLocked()
	s, ok := g.shares[id]
	if !ok || s.rec.Owner != owner {
		return Record{}, ErrNoShare
	}
	fn(&s.rec)
	return s.rec, nil
}
