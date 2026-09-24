package api

import (
	"io/fs"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"

	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/mimetype"
)

const browseLimit = 1000

type sourceRootOut struct {
	Path string `json:"path"`
	Name string `json:"name"`
}

// listSources answers the folders the caller may share from: every root for
// an admin, the allowlist entries that currently resolve for a user. ?all=1
// (admin only) lists every server root regardless, for the users editor.
func (h *handler) listSources(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	if r.URL.Query().Get("all") == "1" && !u.IsAdmin() {
		writeErrorCode(w, http.StatusForbidden, "source-forbidden", "admin only")
		return
	}
	roots := h.roots.List()
	paths := linked.VisibleRoots(u.IsAdmin(), u.SourceRoots, roots)
	out := make([]sourceRootOut, 0, len(paths))
	for _, p := range paths {
		out = append(out, sourceRootOut{Path: p, Name: path.Base(p)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"roots": out})
}

// sourceAllowed applies both boundaries to a root-relative path and writes
// the refusal itself: 400 for a malformed path, 403 when the account may
// not reach it.
func (h *handler) sourceAllowed(w http.ResponseWriter, u metadb.User, rel string) bool {
	status, code, msg := h.sourceRefusal(u, rel)
	if status == 0 {
		return true
	}
	writeErrorCode(w, status, code, msg)
	return false
}

// sourceRefusal is sourceAllowed for a caller that answers the refusal
// itself: the status, the machine-readable code and the message one source
// is turned away with, or a zero status when the account may share from it.
func (h *handler) sourceRefusal(u metadb.User, rel string) (int, string, string) {
	if status, code, msg := h.sourcePathRefusal(rel); status != 0 {
		return status, code, msg
	}
	if !linked.Allowed(u.IsAdmin(), u.SourceRoots, h.roots.List(), rel) {
		return http.StatusForbidden, "source-forbidden", "this account may not share from " + rel
	}
	return 0, "", ""
}

// sourcePathRefusal is the half of sourceRefusal that asks nothing of the
// account: the path's shape, its hidden segments, and whether a server root
// lists it. A restore applies this half alone, because it decides the
// account's grant by revoking rather than refusing.
func (h *handler) sourcePathRefusal(rel string) (int, string, string) {
	if !linked.ValidRel(rel) {
		return http.StatusBadRequest, "bad-source", "source must be a clean root-relative path"
	}
	// A hidden segment is refused at the SOURCE too, not only inside a walk:
	// a share pointed straight at #recycle or .git would otherwise publish
	// what the listing rule exists to keep out of every share.
	if linked.Hidden(rel) {
		return http.StatusBadRequest, "bad-source", "source names a hidden folder"
	}
	if !linked.Allowed(true, nil, h.roots.List(), rel) {
		return http.StatusForbidden, "source-forbidden", "no folder this server shares holds " + rel
	}
	return 0, "", ""
}

type browseDir struct {
	Name  string    `json:"name"`
	MTime time.Time `json:"mtime"`
}

type browseFile struct {
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	MTime    time.Time `json:"mtime"`
	Viewable bool      `json:"viewable"`
}

// browseSource lists ONE level below path: the folders and files an admin,
// or a user's allowlisted root, can turn into a linked share right there,
// not a recursive walk.
func (h *handler) browseSource(w http.ResponseWriter, r *http.Request) {
	rel := r.URL.Query().Get("path")
	if !h.sourceAllowed(w, reqUser(r), rel) {
		return
	}
	root, sub, err := h.roots.Open(rel)
	if err != nil {
		writeErrorCode(w, http.StatusNotFound, "source-missing", "no such folder")
		return
	}
	defer root.Close()
	// Read a budget at a time and sort what came back: a shared folder with
	// a million files in it costs the cap, not the folder. A listing that
	// overran the cap is a window of the directory rather than its
	// alphabetical head, which is what truncated tells the client.
	ents, more, err := linked.ReadDirCapped(root, sub, browseLimit)
	if err != nil {
		writeErrorCode(w, http.StatusNotFound, "source-missing", "no such folder")
		return
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	dirs, files := []browseDir{}, []browseFile{}
	truncated := more
	for _, e := range ents {
		name := e.Name()
		if len(dirs)+len(files) >= browseLimit {
			truncated = true
			break
		}
		info, err := root.Stat(path.Join(sub, name))
		if err != nil {
			continue
		}
		if info.IsDir() {
			if e.Type()&fs.ModeSymlink != 0 {
				// A symlinked directory is never entered, the same rule Walk
				// applies when turning this folder into a share's live listing.
				continue
			}
			dirs = append(dirs, browseDir{Name: name, MTime: info.ModTime().UTC()})
			continue
		}
		files = append(files, browseFile{Name: name, Size: info.Size(), MTime: info.ModTime().UTC(),
			Viewable: mimetype.Viewable(mimetype.ByName(name))})
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": rel, "dirs": dirs, "files": files, "truncated": truncated})
}

// serveSource streams ONE file's bytes to the account that may share it, so
// a client can look at a pick before it becomes a share. The same two
// boundaries as browse gate it, and the answer is always an attachment, so a
// client that asked for bytes never saves a page under the file's name. A
// folder is refused rather than zipped: browse is what a folder has.
func (h *handler) serveSource(w http.ResponseWriter, r *http.Request) {
	rel := r.URL.Query().Get("path")
	if !h.sourceAllowed(w, reqUser(r), rel) {
		return
	}
	root, sub, err := h.roots.Open(rel)
	if err != nil {
		writeErrorCode(w, http.StatusNotFound, "source-missing", "no such file")
		return
	}
	defer root.Close()
	if sub == "" {
		sub = "."
	}
	// The TYPE is settled before the open: opening a FIFO blocks until
	// somebody writes to it, which would hang the request.
	st, err := root.Stat(sub)
	if err != nil {
		writeErrorCode(w, http.StatusNotFound, "source-missing", "no such file")
		return
	}
	if st.IsDir() {
		writeErrorCode(w, http.StatusBadRequest, "bad-source", "a folder has no bytes to serve; browse it instead")
		return
	}
	if !st.Mode().IsRegular() {
		writeErrorCode(w, http.StatusNotFound, "source-missing", "no such file")
		return
	}
	f, err := root.Open(sub)
	if err != nil {
		writeErrorCode(w, http.StatusNotFound, "source-missing", "no such file")
		return
	}
	defer f.Close()
	name := path.Base(rel)
	mimeType := mimetype.ByName(name)
	if mimeType == "" {
		mimeType = mimetype.Detect(f, name)
	}
	w.Header().Set("Content-Type", mimeType)
	w.Header().Set("Content-Disposition", dispositionHeader(false, name))
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, "", st.ModTime(), f)
}

// checkSources applies both boundaries to every source and resolves each,
// writing the refusal itself: a share of "what could be read" would list
// something other than what was picked, so one failing source refuses the
// whole list. Two sources of one base name would list on top of each other
// once prefixed, so they are refused too. Answers whether any is a folder.
func (h *handler) checkSources(w http.ResponseWriter, u metadb.User, sources []string) (anyDir bool, ok bool) {
	anyDir, status, code, msg := h.sourceListRefusal(u, sources)
	if status != 0 {
		writeErrorCode(w, status, code, msg)
		return false, false
	}
	return anyDir, true
}

// sourceListRefusal is checkSources for a caller that answers the refusal
// itself; the status is zero when every source resolves.
func (h *handler) sourceListRefusal(u metadb.User, sources []string) (anyDir bool, status int, code, msg string) {
	const missing = "no such file or folder on the server"
	names := map[string]bool{}
	for _, source := range sources {
		if status, code, msg := h.sourceRefusal(u, source); status != 0 {
			return false, status, code, msg
		}
		roots := h.roots
		if roots == nil {
			return false, http.StatusNotFound, "source-missing", missing
		}
		root, sub, err := roots.Open(source)
		if err != nil {
			return false, http.StatusNotFound, "source-missing", missing
		}
		info, err := root.Stat(sub)
		root.Close()
		if err != nil {
			return false, http.StatusNotFound, "source-missing", missing
		}
		if info.IsDir() {
			anyDir = true
		}
		base := path.Base(source)
		if names[base] {
			return false, http.StatusBadRequest, "bad-source", "two sources share the name " + base
		}
		names[base] = true
	}
	return anyDir, 0, "", ""
}

// realignSlugs answers how a linked share's slug map moves onto the names its
// NEW source list produces. A share of one folder lists that folder's entries bare; a
// second source joining lists each source under its base name, and the last
// extra source leaving un-prefixes the one that stays. The slug is keyed by
// the name the share LISTS an entry under, so without this every entry is
// minted a fresh slug on the next read and every link copied before the edit
// dies.
//
// Only a change in whether the share prefixes moves anything: several sources
// before and after list the same way, and so do one and one. A FILE source
// lists as its own name either way, so nothing moves for it.
//
// The answer is the rekey metadb.SetSources applies inside the transaction
// that changes the rows, or nil when nothing moves.
func (h *handler) realignSlugs(before, after []string) func(rel string) string {
	prefixed := len(after) > 1
	if len(before) > 1 == prefixed {
		return nil
	}
	single := before
	if len(after) == 1 {
		single = after
	}
	if len(single) != 1 || h.roots == nil {
		return nil
	}
	root, sub, err := h.roots.Open(single[0])
	if err != nil {
		return nil
	}
	st, err := root.Stat(sub)
	root.Close()
	if err != nil || !st.IsDir() {
		return nil
	}
	base := path.Base(single[0]) + "/"
	return func(rel string) string {
		switch {
		case prefixed && !strings.HasPrefix(rel, base):
			return base + rel
		case !prefixed && strings.HasPrefix(rel, base):
			return strings.TrimPrefix(rel, base)
		}
		return rel
	}
}

// sourceCollides answers whether an upload named rel would list on top of
// an entry one of the share's sources already serves, or beneath one of its
// files (linked.Collides). A folder the source serves is open: an upload
// inside it lists beside the folder's own files. ONE rule, so the
// single-file PUT and the batch refuse the same names.
func (h *handler) sourceCollides(v shareView, rel string) bool {
	return v.Linked() && h.roots != nil && linked.Collides(h.roots, h.dbSpecs(v.Share), v.Prefixed(), rel)
}

// refuseSourceName writes sourceCollides's 400 and answers whether it did.
func (h *handler) refuseSourceName(w http.ResponseWriter, v shareView, rel string) bool {
	if !h.sourceCollides(v, rel) {
		return false
	}
	writeErrorCode(w, http.StatusBadRequest, "path-taken", "a source already lists under the name "+rel)
	return true
}

// refuseSourceSpecName is refuseSourceName over specs a caller composed
// itself, for the create path, which has no share to read them off yet.
func (h *handler) refuseSourceSpecName(w http.ResponseWriter, specs []linked.SourceSpec, prefixed bool, rel string) bool {
	if h.roots == nil || !linked.Collides(h.roots, specs, prefixed, rel) {
		return false
	}
	writeErrorCode(w, http.StatusBadRequest, "path-taken", "a source already lists under the name "+rel)
	return true
}

// prepareUpload is what every upload into a linked share calls first: the
// one refusal a source imposes on an upload's name (refuseSourceName).
func (h *handler) prepareUpload(w http.ResponseWriter, v shareView, rel string) bool {
	return !h.refuseSourceName(w, v, rel)
}

// refuseLinked answers 409 for a write that would put bytes into a linked
// share: its content is the folder's, never uploaded.
func (h *handler) refuseLinked(w http.ResponseWriter, v shareView) bool {
	if !v.Linked() {
		return false
	}
	writeErrorCode(w, http.StatusConflict, "share-linked", "this share serves a server folder; add files there instead")
	return true
}
