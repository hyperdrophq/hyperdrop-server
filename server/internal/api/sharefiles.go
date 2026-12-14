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
// The share that crosses it, or shareFilesBytes, is answered whole, and the ids after it come
// back in rest for the client to ask again. A var only so a test can shrink
// it; nothing on the request path writes it.
var shareFilesBudget = 100000

// shareFilesBytes bounds the same answer by what its files weigh, so it
// stays well inside the 16 MB a client reads of one response whatever the
// paths' length: a file is counted as its path, slug and key and
// leanFileOverhead for the rest of its JSON. A var for the same reason.
var shareFilesBytes = 8 << 20

const leanFileOverhead = 96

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
	files, weight := 0, 0
	asked := make(map[string]bool, len(ids))
	for i, id := range ids {
		if files >= shareFilesBudget || weight >= shareFilesBytes {
			out.Rest = ids[i:]
			break
		}
		// An id named twice is read once.
		if asked[id] {
			continue
		}
		asked[id] = true
		// Whose it is comes from the share's row alone, so an id that is
		// not the caller's costs no read of its files.
		if _, _, err := h.shareFor(id, u, rightOwner, h.viewMeta); err != nil {
			// Not the caller's, gone, or not an id: left out, as a listing
			// leaves it out.
			continue
		}
		v, err := h.view(id)
		if err != nil {
			continue
		}
		so := toShareOut(v)
		h.fillFileKeys(&so, v.FileKeys)
		lean := make([]fileOut, len(so.Files))
		for j, f := range so.Files {
			lean[j] = toLeanFileOut(f)
			weight += len(f.Path) + len(f.Slug) + len(f.FileKey) + leanFileOverhead
		}
		files += len(lean)
		out.Shares = append(out.Shares, leanShareFiles{ID: v.ID, Files: lean})
	}
	writeJSON(w, http.StatusOK, out)
}

// toLeanFileOut keeps of a file what the lean list carries.
func toLeanFileOut(f fileOut) fileOut {
	return fileOut{Path: f.Path, Size: f.Size, Slug: f.Slug, Viewable: f.Viewable,
		Pending: f.Pending, Linked: f.Linked, FileKey: f.FileKey}
}
