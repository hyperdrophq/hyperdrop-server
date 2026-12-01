package api

import (
	"net/http"
	"strings"
)

// The lean file lists: GET /api/shares/files?ids=a,b,c answers, for each
// named share of the caller's, every file it holds with only what a client
// keeps to find a file and reach it: path, size, slug, viewable, and its
// direct-link key and linked mark when it has them. The hash, the dates, the
// sender grouping and the tile mark stay with GET /api/shares/{id}.
//
// It exists for a client completing its copy of an account: one request for
// many shares in place of one each, and a third of the bytes per file.

const (
	// shareFilesMaxIDs bounds how many shares one request names.
	shareFilesMaxIDs = 100
)

// shareFilesBudget is how many files one answer carries between its shares.
// The share that crosses it is answered whole, and the ids after it come
// back in rest for the client to ask again. A var only so a test can shrink
// it; nothing on the request path writes it.
var shareFilesBudget = 100000

// leanShareFiles is one share's files in the lean shape.
type leanShareFiles struct {
	ID    string    `json:"id"`
	Files []fileOut `json:"files"`
}

// shareFilesOut is the answer: the shares read, in the order asked, and the
// ids the budget left unread. An id that names no share of the caller's is
// in neither.
type shareFilesOut struct {
	Shares []leanShareFiles `json:"shares"`
	Rest   []string         `json:"rest,omitempty"`
}

func (h *handler) shareFiles(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	raw := r.URL.Query().Get("ids")
	if raw == "" {
		writeError(w, http.StatusBadRequest, "ids names the shares to read")
		return
	}
	ids := strings.Split(raw, ",")
	if len(ids) > shareFilesMaxIDs {
		writeError(w, http.StatusBadRequest, "ids takes at most 100 shares")
		return
	}
	out := shareFilesOut{Shares: []leanShareFiles{}}
	files := 0
	for i, id := range ids {
		if files >= shareFilesBudget {
			out.Rest = ids[i:]
			break
		}
		v, _, err := h.shareFor(id, u, rightOwner, h.view)
		if err != nil {
			// Not the caller's, gone, or not an id: left out, as a listing
			// leaves it out.
			continue
		}
		so := toShareOut(v)
		h.fillFileKeys(&so)
		lean := make([]fileOut, len(so.Files))
		for j, f := range so.Files {
			lean[j] = fileOut{Path: f.Path, Size: f.Size, Slug: f.Slug, Viewable: f.Viewable,
				Pending: f.Pending, Linked: f.Linked, FileKey: f.FileKey}
		}
		files += len(lean)
		out.Shares = append(out.Shares, leanShareFiles{ID: v.ID, Files: lean})
	}
	writeJSON(w, http.StatusOK, out)
}
