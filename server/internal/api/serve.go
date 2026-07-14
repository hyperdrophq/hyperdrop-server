package api

import (
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"strings"
)

// openStoredFile opens a stored file for reading (zip streaming).
func (h *handler) openStoredFile(id, rel string) (io.ReadCloser, int64, error) {
	abs, err := h.st.FilePath(id, rel)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(abs)
	if err != nil {
		return nil, 0, err
	}
	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		f.Close()
		return nil, 0, os.ErrNotExist
	}
	return f, fi.Size(), nil
}

// serveStoredFile streams from disk with correct MIME + disposition and full
// Range support. The caller has already verified rel exists in the share.
func (h *handler) serveStoredFile(w http.ResponseWriter, r *http.Request, id, rel string, inline bool) {
	abs, err := h.st.FilePath(id, rel)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(abs)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		http.NotFound(w, r)
		return
	}
	name := path.Base(rel)
	w.Header().Set("Content-Type", detectMIME(f, name))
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

// detectMIME resolves by extension first, sniffing content only as fallback.
func detectMIME(f *os.File, name string) string {
	if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
		return ct
	}
	buf := make([]byte, 512)
	n, _ := f.Read(buf)
	f.Seek(0, 0)
	ct := http.DetectContentType(buf[:n])
	if strings.HasPrefix(ct, "text/plain") {
		return "text/plain; charset=utf-8"
	}
	return ct
}
