package api

import (
	"io/fs"
	"net/http"
	"path"
	"sort"
	"time"

	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/mimetype"
	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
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
	roots := h.st.LinkedRoots().List()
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
func (h *handler) sourceAllowed(w http.ResponseWriter, u users.User, rel string) bool {
	if !linked.ValidRel(rel) {
		writeErrorCode(w, http.StatusBadRequest, "bad-source", "source must be a clean root-relative path")
		return false
	}
	// A hidden segment is refused at the SOURCE too, not only inside a walk:
	// a share pointed straight at #recycle or .git would otherwise publish
	// what the listing rule exists to keep out of every share.
	if linked.Hidden(rel) {
		writeErrorCode(w, http.StatusBadRequest, "bad-source", "source names a hidden folder")
		return false
	}
	if !linked.Allowed(u.IsAdmin(), u.SourceRoots, h.st.LinkedRoots().List(), rel) {
		writeErrorCode(w, http.StatusForbidden, "source-forbidden", "this account may not share from "+rel)
		return false
	}
	return true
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
	root, sub, err := h.st.LinkedRoots().Open(rel)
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
	root, sub, err := h.st.LinkedRoots().Open(rel)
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
func (h *handler) checkSources(w http.ResponseWriter, u users.User, sources []string) (anyDir bool, ok bool) {
	names := map[string]bool{}
	for _, source := range sources {
		if !h.sourceAllowed(w, u, source) {
			return false, false
		}
		roots := h.st.LinkedRoots()
		if roots == nil {
			writeErrorCode(w, http.StatusNotFound, "source-missing", "no such file or folder on the server")
			return false, false
		}
		root, sub, err := roots.Open(source)
		if err != nil {
			writeErrorCode(w, http.StatusNotFound, "source-missing", "no such file or folder on the server")
			return false, false
		}
		info, err := root.Stat(sub)
		root.Close()
		if err != nil {
			writeErrorCode(w, http.StatusNotFound, "source-missing", "no such file or folder on the server")
			return false, false
		}
		if info.IsDir() {
			anyDir = true
		}
		base := path.Base(source)
		if names[base] {
			writeErrorCode(w, http.StatusBadRequest, "bad-source", "two sources share the name "+base)
			return false, false
		}
		names[base] = true
	}
	return anyDir, true
}

// refuseSourceName answers 400 for an upload that would list on top of an
// entry a source already serves. In a prefixed share (several sources) each
// source lists under its base-name folder, so an upload named that, or below
// it, collides (PathTakenBySource). In a flat single-source share the source's
// own entries sit at the top level, so an upload whose first segment names one
// of them collides (UploadCollidesWithSource); the source's folder name itself
// is free, since it is no longer a listing entry.
func (h *handler) refuseSourceName(w http.ResponseWriter, sh store.Share, rel string) bool {
	taken := sh.PathTakenBySource(rel)
	if !sh.LinkedPrefixed() {
		taken = h.st.UploadCollidesWithSource(sh, rel)
	}
	if !taken {
		return false
	}
	writeErrorCode(w, http.StatusBadRequest, "path-taken", "a source already lists under the name "+rel)
	return true
}

// prepareUpload is what every upload into a linked share calls first: the
// share's entries move under the folder's name the moment it stops being
// one bare folder, and their slugs move with them (store.PrepareUploadInto).
func (h *handler) prepareUpload(w http.ResponseWriter, sh store.Share, rel string) bool {
	if !sh.Linked() {
		return true
	}
	if h.refuseSourceName(w, sh, rel) {
		return false
	}
	if err := h.st.PrepareUploadInto(sh.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return false
	}
	return true
}

// refuseLinked answers 409 for a write that would put bytes into a linked
// share: its content is the folder's, never uploaded.
func (h *handler) refuseLinked(w http.ResponseWriter, sh store.Share) bool {
	if !sh.Linked() {
		return false
	}
	writeErrorCode(w, http.StatusConflict, "share-linked", "this share serves a server folder; add files there instead")
	return true
}
