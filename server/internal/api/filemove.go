package api

import (
	"errors"
	"net/http"
	"path"

	"golang.org/x/text/unicode/norm"

	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/store"
)

func pathDir(p string) string { return path.Dir(p) }

// moveFile relocates ONE stored file, or every stored entry beneath one
// folder, within a share the caller owns: POST /api/shares/{id}/move
// {"from","to"}. Every moved entry keeps its slug, so the links already sent
// keep working; only the listing changes. Responds with the updated
// sanitized share.
//
// A linked entry (served live from a server folder) is the folder's, not
// the share's, so it neither moves nor gets moved onto; a destination the
// source already lists is refused exactly as an upload there would be.
func (h *handler) moveFile(w http.ResponseWriter, r *http.Request) {
	sh, u, ok := h.ownedShareMeta(w, r)
	if !ok {
		return
	}
	var body struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if !decodeJSONBody(w, r, 64<<10, &body) {
		return
	}
	// Both halves take the wire rule (core/relpath): a Mac spells an
	// accented name decomposed, and the stored path is NFC.
	from, to := norm.NFC.String(body.From), norm.NFC.String(body.To)
	if !store.ValidRelPath(from) || !store.ValidRelPath(to) {
		writeError(w, http.StatusBadRequest, "from and to must be clean relative paths")
		return
	}
	if sh.Receive {
		writeErrorCode(w, http.StatusBadRequest, "receive", "a receive link's files cannot be moved")
		return
	}
	if sh.Linked() {
		full, err := h.st.Get(sh.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !h.moveAllowedInLinked(w, full, from, to) {
			return
		}
	}
	out, err := h.st.MoveEntries(sh.ID, from, to)
	switch {
	case errors.Is(err, store.ErrIntoItself):
		writeErrorCode(w, http.StatusBadRequest, "into-itself", "a folder cannot move into itself")
	case errors.Is(err, store.ErrPathTaken):
		writeErrorCode(w, http.StatusBadRequest, "path-taken", err.Error())
	case errors.Is(err, store.ErrMovePending):
		writeErrorCode(w, http.StatusConflict, "share-incomplete", "a file still uploading cannot be moved")
	case errors.Is(err, store.ErrNotFound):
		writeErrorCode(w, http.StatusNotFound, "not-found", "file not found")
	case errors.Is(err, store.ErrBadPath):
		writeError(w, http.StatusBadRequest, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		writeJSON(w, http.StatusOK, h.resolvedRow(out, u.IsAdmin()))
	}
}

// moveAllowedInLinked refuses a move that touches what the share's sources
// serve: a linked entry at or beneath `from` (409 share-linked), a linked
// entry standing at, beneath or above a destination (400 path-taken), and a
// destination the source lists under that name (400 path-taken, the upload
// rule, asked of `to` itself: every destination sits beneath it, and the
// walked entries answer for those). Writes the refusal and answers false.
func (h *handler) moveAllowedInLinked(w http.ResponseWriter, full store.Share, from, to string) bool {
	var dests []string
	linkedPaths := make(map[string]bool)
	for _, f := range full.Files {
		if f.Linked {
			linkedPaths[f.Path] = true
		}
		if !linked.Under(f.Path, from) {
			continue
		}
		if f.Linked {
			h.refuseLinked(w, full)
			return false
		}
		dests = append(dests, to+f.Path[len(from):])
	}
	taken := func(dest string) bool {
		writeErrorCode(w, http.StatusBadRequest, "path-taken", "a source already lists under the name "+dest)
		return false
	}
	for _, dest := range dests {
		// The destination itself, or a folder above it, is a linked FILE;
		// or a linked entry sits beneath the destination.
		for dir := dest; dir != "." && dir != "/"; dir = pathDir(dir) {
			if linkedPaths[dir] {
				return taken(dest)
			}
		}
	}
	for p := range linkedPaths {
		if linked.Under(p, to) {
			return taken(to)
		}
	}
	return !h.refuseSourceName(w, full, to)
}
