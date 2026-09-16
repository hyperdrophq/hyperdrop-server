package store

import (
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
)

// ClaimCatchName picks the path a catch upload commits under and holds
// it (with the sender's declared size) until release is called. The name
// itself when free; otherwise the first free numbered variant (report.pdf,
// report-2.pdf, report-3.pdf): a blind drop's second sender must never
// overwrite the first, so a collision renames instead of upserting the way
// an owner's own re-upload does. "Taken" is the union of the drop's live
// entries (committed or pending) and every name another in-flight catch
// upload has claimed and not yet released, which also keeps two
// simultaneous uploads off one staging .part (parts are keyed by relpath).
//
// Claiming and releasing both wake the owner's watch stream, so the app
// learns an upload STARTED (and can render IncomingCatch progress), not
// only that one committed.
//
// The caller must call release exactly once, when the upload settles
// (commit or error); after a commit the entry itself keeps the name taken.
// catchClaim is one in-flight anonymous upload: the size its sender
// declared and the visitor token grouping it with that sender's other files.
// By is empty when the sender carries no cookie.
type catchClaim struct {
	Total int64
	By    string
}

func (s *Store) ClaimCatchName(id, name string, size int64, by string) (chosen string, release func(), err error) {
	sh, err := s.getRaw(id)
	if err != nil {
		return "", nil, err
	}
	taken := make(map[string]bool, len(sh.Files))
	for _, f := range sh.Files {
		taken[f.Path] = true
	}
	s.catchMu.Lock()
	for n := range s.catchClaims[id] {
		taken[n] = true
	}
	chosen = name
	if taken[chosen] {
		ext := path.Ext(name)
		stem := strings.TrimSuffix(name, ext)
		for i := 2; ; i++ {
			chosen = fmt.Sprintf("%s-%d%s", stem, i, ext)
			if !taken[chosen] {
				break
			}
		}
	}
	if s.catchClaims == nil {
		s.catchClaims = map[string]map[string]catchClaim{}
	}
	if s.catchClaims[id] == nil {
		s.catchClaims[id] = map[string]catchClaim{}
	}
	s.catchClaims[id][chosen] = catchClaim{Total: size, By: by}
	s.catchMu.Unlock()
	owner := sh.Owner
	s.changed(owner, id, false)
	release = func() {
		s.catchMu.Lock()
		delete(s.catchClaims[id], chosen)
		if len(s.catchClaims[id]) == 0 {
			delete(s.catchClaims, id)
		}
		s.catchMu.Unlock()
		// A commit already wakes the watchers through the meta write; this
		// covers the FAILED upload, whose ghost row must disappear too.
		s.changed(owner, id, false)
	}
	return chosen, release, nil
}

// IncomingFile is one catch upload in flight: its claimed name, the bytes
// staged so far, the sender's declared total, and the sender itself.
type IncomingFile struct {
	Name  string
	Bytes int64
	Total int64
	// By groups this upload with the rest of one sender's drop. Empty for a
	// sender that carried no visitor cookie.
	By string
}

// IncomingCatch lists the catch uploads currently in flight for id:
// the live name claims plus each staged .part's size. Best-effort by
// nature (a racing commit reads 0 for one poll); the entries log is the
// authority on what actually landed.
func (s *Store) IncomingCatch(id string) []IncomingFile {
	s.catchMu.Lock()
	claims := make(map[string]catchClaim, len(s.catchClaims[id]))
	for n, cl := range s.catchClaims[id] {
		claims[n] = cl
	}
	s.catchMu.Unlock()
	out := make([]IncomingFile, 0, len(claims))
	for name, cl := range claims {
		f := IncomingFile{Name: name, Total: cl.Total, By: cl.By}
		if p, err := s.partPath(id, name); err == nil {
			if fi, err := os.Stat(p); err == nil {
				f.Bytes = fi.Size()
			}
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
