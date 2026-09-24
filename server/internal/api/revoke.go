package api

import (
	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
)

// revokedLoss is one source one share loses, as the 409 lists it.
type revokedLoss struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Source string `json:"source"`
	Files  *int   `json:"files,omitempty"`
}

// sourceAccessChanges lists the sources of the account's linked shares that
// flip once s is applied: revoked when the resulting allowlist (or role) no
// longer grants them, restored when it grants them again. The verdict reads
// the allowlist alone (linked.Granted), never the server roots, so a volume
// that is unmounted this minute revokes nothing. losses names every revoke
// among the flips, with the share and its owner's view of how many entries
// the source lists right now; it is what a refused edit reports and what
// confirming it accepts.
//
// Only an edit that sets the allowlist or the role flips anything. An edit
// of anything else (a suspension, a password reset, a quota) leaves every
// source as it stands, even one the current list does not cover, so an
// account holding such a share can still be suspended.
func (h *handler) sourceAccessChanges(u metadb.User, s metadb.Settings) ([]metadb.SourceAccess, []revokedLoss, error) {
	if s.SourceRoots == nil && s.Role == nil {
		return nil, nil, nil
	}
	isAdmin := u.IsAdmin()
	if s.Role != nil {
		isAdmin = *s.Role == metadb.RoleAdmin
	}
	allow := u.SourceRoots
	if s.SourceRoots != nil {
		allow = *s.SourceRoots
	}
	shares, err := h.db.LinkedSharesOf(u.Username)
	if err != nil {
		return nil, nil, err
	}
	var flips []metadb.SourceAccess
	var losses []revokedLoss
	for _, d := range shares {
		for _, src := range d.Sources {
			granted := linked.Granted(isAdmin, allow, src.Path)
			switch {
			case granted && src.Revoked():
				flips = append(flips, metadb.SourceAccess{ShareID: d.ID, Source: src.Path})
			case !granted && !src.Revoked():
				files := h.listedCount(d, src.Path)
				flips = append(flips, metadb.SourceAccess{ShareID: d.ID, Source: src.Path, Revoke: true, Files: files})
				losses = append(losses, revokedLoss{ID: d.ID, Name: d.Name, Source: src.Path, Files: files})
			}
		}
	}
	return flips, losses, nil
}

// listedCount is how many entries one source of d lists right now, filter
// applied; nil when the server has no roots or the folder does not read.
func (h *handler) listedCount(d metadb.Share, source string) *int {
	if h.roots == nil {
		return nil
	}
	for _, spec := range h.dbSpecs(d) {
		if spec.Path != source {
			continue
		}
		spec.Revoked = false
		l, readable := linked.Compose(h.roots, []linked.SourceSpec{spec}, linked.MaxWalk)
		if !readable {
			return nil
		}
		n := len(l.Entries)
		return &n
	}
	return nil
}
