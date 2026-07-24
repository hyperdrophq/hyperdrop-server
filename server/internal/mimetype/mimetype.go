// Package mimetype resolves stored files' MIME types (extension first,
// content sniff fallback) and decides whether a browser renders a type
// inline — the basis of the per-file "viewable" flag in API responses.
package mimetype

import (
	"mime"
	"net/http"
	"os"
	"path"
	"strings"
)

// Detect resolves by extension first, sniffing content only as fallback.
// The file's read position is restored to the start.
func Detect(f *os.File, name string) string {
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

// DetectPath opens fsPath and Detects with name (the share-visible filename,
// which carries the extension). Empty when the file can't be opened — empty
// reads as non-viewable downstream, never as an error.
func DetectPath(fsPath, name string) string {
	f, err := os.Open(fsPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	return Detect(f, name)
}

// ByName guesses a MIME type from the filename's extension alone — for
// pending (declared-but-not-uploaded) manifest entries where no bytes
// exist yet. Empty for unknown extensions; the commit-time Detect verdict
// overwrites it either way.
func ByName(name string) string {
	return mime.TypeByExtension(path.Ext(name))
}

// Viewable reports whether browsers render this MIME type inline. Anything
// else downloads either way, so a View link would be meaningless. Empty or
// unparseable MIME is not viewable.
func Viewable(mimeType string) bool {
	mt, _, err := mime.ParseMediaType(mimeType)
	if err != nil {
		return false
	}
	switch {
	case strings.HasPrefix(mt, "image/"),
		strings.HasPrefix(mt, "video/"),
		strings.HasPrefix(mt, "audio/"),
		strings.HasPrefix(mt, "text/"):
		return true
	}
	switch mt {
	case "application/pdf", "application/json", "application/xml":
		return true
	}
	return strings.HasSuffix(mt, "+xml") || strings.HasSuffix(mt, "+json")
}
