package live

import "errors"

// ErrNoSuchShare is returned when the id names no live share this account
// owns. One error for "wrong id" and "not yours", so an id cannot be probed.
var ErrNoSuchShare = errors.New("no such live share")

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
