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
	sandboxDocument(w, mimeType)
	negotiable := canNegotiateFile(r, mimeType, inline)
	enc := ""
	if negotiable {
		enc = negotiateEncoding(r.Header.Get("Accept-Encoding"))
	}
	if sha256 != "" {
		tag := sha256
		if enc != "" {
			// A content-coded response is a DIFFERENT representation and owes a
			// different entity tag. Sharing one would let a cache holding the
			// compressed body validate a Range request against it — and a Range
			// request is always answered with identity bytes, so the two would
			// splice.
			tag += "-" + enc
		}
		w.Header().Set("ETag", `"`+tag+`"`)
	}
	w.Header().Set("Content-Type", mimeType)
	w.Header().Set("Content-Disposition", dispositionHeader(inline, name))
	if enc == "" {
		if negotiable {
			// This client took identity, but the response still varies: a
			// shared cache must not hand these bytes to a client that would
			// have been sent zstd.
			w.Header().Set("Vary", "Accept-Encoding")
		}
		http.ServeContent(w, r, "", fi.ModTime(), f)
		return
	}
	cw := &compressingWriter{ResponseWriter: w, encoding: enc}
	defer cw.finish()
	http.ServeContent(cw, r, "", fi.ModTime(), f)
}

// sandboxCSP puts an uploaded page in an opaque origin. It keeps the things
// a shared page legitimately does — running its own script, submitting a
// form, opening a link — and drops the one thing that makes uploads dangerous
// to each other: being same-origin with files.<domain>. allow-same-origin
// hands that straight back, and allow-popups-to-escape-sandbox launders it
// through a new window, so neither may ever appear here.
const sandboxCSP = "sandbox allow-scripts allow-forms allow-popups allow-modals allow-downloads"

// documentTypes are the uploaded MIME types a browser will turn into a
// scriptable document. Anything else — an image, a video, a PDF, a download —
// has no way to read another response, so sandboxing it would cost it its own
// origin for nothing.
var documentTypes = map[string]bool{
	"text/html": true, "application/xhtml+xml": true, "image/svg+xml": true,
	"text/xml": true, "application/xml": true, "text/xsl": true,
}

// sandboxDocument applies the sandbox to uploaded content that could run as a
// page. The origin split (origins.go) already keeps that page off the app's
// hostname; this keeps it away from every OTHER upload, which the split alone
// does not, since all uploads share the one file origin. It is set on
// /download as well as /view: a disposition is a request, not a guarantee.
func sandboxDocument(w http.ResponseWriter, mimeType string) {
	mt, _, err := mime.ParseMediaType(mimeType)
	if err != nil || !documentTypes[mt] {
		return
	}
	w.Header().Set("Content-Security-Policy", sandboxCSP)
}

// canNegotiateFile reports whether this file response may carry a content
// encoding. Three conditions, each load-bearing:
//
//   - inline: the VIEW route only. /download and /zip stay byte-exact by
//     design: a download's progress bar needs the real Content-Length, and a
//     zip is already compressed. (inline is also false for a /view URL on a
//     type the browser can't render, which degrades to a download.)
//   - no Range: resume semantics count ORIGINAL bytes, so a ranged response is
//     always identity.
//   - a compressible type: see mimetype.Compressible.
func canNegotiateFile(r *http.Request, mimeType string, inline bool) bool {
	return inline && r.Header.Get("Range") == "" && mimetype.Compressible(mimeType)
}

func dispositionHeader(inline bool, name string) string {
	disp := "attachment"
	if inline {
		disp = "inline"
	}
	return mime.FormatMediaType(disp, map[string]string{"filename": name})
}
