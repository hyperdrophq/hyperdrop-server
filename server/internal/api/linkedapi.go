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

// refuseLinked answers 409 for a write that would put bytes into a linked
// share: its content is the folder's, never uploaded.
func (h *handler) refuseLinked(w http.ResponseWriter, sh store.Share) bool {
	if !sh.Linked() {
		return false
	}
	writeErrorCode(w, http.StatusConflict, "share-linked", "this share serves a server folder; add files there instead")
	return true
}
