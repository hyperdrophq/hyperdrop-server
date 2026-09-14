package store

import (
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
)

// ClaimReceiveName picks the path a receive upload commits under and holds
// it (with the sender's declared size) until release is called. The name
// itself when free; otherwise the first free numbered variant (report.pdf,
// report-2.pdf, report-3.pdf): a blind drop's second sender must never
// overwrite the first, so a collision renames instead of upserting the way
// an owner's own re-upload does. "Taken" is the union of the share's live
// entries (committed or pending) and every name another in-flight receive
// upload has claimed and not yet released, which also keeps two
// simultaneous uploads off one staging .part (parts are keyed by relpath).
//
// Claiming and releasing both wake the owner's watch stream, so the app
// learns an upload STARTED (and can render IncomingReceive progress), not
// only that one committed.
//
// The caller must call release exactly once, when the upload settles
// (commit or error); after a commit the entry itself keeps the name taken.
// receiveClaim is one in-flight anonymous upload: the size its sender
// declared and the visitor token grouping it with that sender's other files.
// By is empty when the sender carries no cookie.
type receiveClaim struct {
	Total int64
	By    string
}

func (s *Store) ClaimReceiveName(id, name string, size int64, by string) (chosen string, release func(), err error) {
	sh, err := s.getRaw(id)
	if err != nil {
		return "", nil, err
	}
	taken := make(map[string]bool, len(sh.Files))
	for _, f := range sh.Files {
		taken[f.Path] = true
	}
	s.receiveMu.Lock()
	for n := range s.receiveClaims[id] {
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
	if s.receiveClaims == nil {
		s.receiveClaims = map[string]map[string]receiveClaim{}
	}
	if s.receiveClaims[id] == nil {
		s.receiveClaims[id] = map[string]receiveClaim{}
	}
	s.receiveClaims[id][chosen] = receiveClaim{Total: size, By: by}
	s.receiveMu.Unlock()
	owner := sh.Owner
	s.changed(owner, id, false)
	release = func() {
		s.receiveMu.Lock()
		delete(s.receiveClaims[id], chosen)
		if len(s.receiveClaims[id]) == 0 {
			delete(s.receiveClaims, id)
		}
		s.receiveMu.Unlock()
		// A commit already wakes the watchers through the meta write; this
		// covers the FAILED upload, whose ghost row must disappear too.
		s.changed(owner, id, false)
	}
	return chosen, release, nil
}

// IncomingFile is one receive upload in flight: its claimed name, the bytes
// staged so far, the sender's declared total, and the sender itself.
type IncomingFile struct {
	Name  string
	Bytes int64
	Total int64
	// By groups this upload with the rest of one sender's drop. Empty for a
	// sender that carried no visitor cookie.
	By string
}

// IncomingReceive lists the receive uploads currently in flight for id:
// the live name claims plus each staged .part's size. Best-effort by
// nature (a racing commit reads 0 for one poll); the entries log is the
// authority on what actually landed.
func (s *Store) IncomingReceive(id string) []IncomingFile {
	s.receiveMu.Lock()
	claims := make(map[string]receiveClaim, len(s.receiveClaims[id]))
	for n, cl := range s.receiveClaims[id] {
		claims[n] = cl
	}
	s.receiveMu.Unlock()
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
