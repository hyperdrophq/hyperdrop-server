package api

import (
	"mime"
	"net/http"
	"os"
	"path"

	"hyperdrop/server/internal/mimetype"
)

// openStoredFile opens a stored file for reading, rejecting directories.
func (h *handler) openStoredFile(id, rel string) (*os.File, os.FileInfo, error) {
	abs, err := h.st.FilePath(id, rel)
	if err != nil {
		return nil, nil, err
	}
	f, err := os.Open(abs)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		f.Close()
		return nil, nil, os.ErrNotExist
	}
	return f, fi, nil
}

// serveStoredFile streams from disk with correct MIME + disposition and full
// Range support. The caller has already verified rel exists in the share and
// passes the entry's commit-time mime — the same one the viewable verdict
// came from; sniffing is only the fallback for pre-mime metadata. sha256 (the
// stored content hash) becomes a strong ETag so a Range-resumed download
// can't splice old and new bytes across a content replacement (If-Range).
func (h *handler) serveStoredFile(w http.ResponseWriter, r *http.Request, id, rel, mimeType, sha256 string, inline bool) {
	f, fi, err := h.openStoredFile(id, rel)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	name := path.Base(rel)
	if mimeType == "" {
		mimeType = mimetype.Detect(f, name)
	}
	if sha256 != "" {
		w.Header().Set("ETag", `"`+sha256+`"`)
	}
	w.Header().Set("Content-Type", mimeType)
	w.Header().Set("Content-Disposition", dispositionHeader(inline, name))
	http.ServeContent(w, r, "", fi.ModTime(), f)
}

func dispositionHeader(inline bool, name string) string {
	disp := "attachment"
	if inline {
		disp = "inline"
	}
	return mime.FormatMediaType(disp, map[string]string{"filename": name})
}
