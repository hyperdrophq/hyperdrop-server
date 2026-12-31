// Package links composes a share's public links from the server's base URL,
// the share's id and its files' slugs. It is pure (net/url's escaping and
// nothing else), so core/api and the browser compose them one way.
package links

import (
	"net/url"
	"strings"
)

// Links are a share's or a file's public links.
type Links struct {
	// View is the immutable /share/{id} URL for a stored or live share.
	// It is empty only on surfaces with no public View at all (inboxes,
	// or a file-specific result for an unviewable member of a larger share).
	View     string `json:"view,omitempty"`
	Download string `json:"download"`
}

// For builds a share's links: View is the share's permanent /share/{id};
// Download is the file itself for a share of exactly one file
// (/download/{id}/{slug}), and the archive (/zip/{id}) otherwise. base is
// the server's base URL, with or without its trailing slash. Download never
// controls what View opens as.
func For(base, shareID string, slugs []string) Links {
	base = strings.TrimRight(base, "/") + "/"
	id := url.PathEscape(shareID)
	links := Links{View: base + "share/" + id}
	if len(slugs) == 1 {
		links.Download = base + "download/" + id + "/" + slugs[0]
		return links
	}
	links.Download = base + "zip/" + id
	return links
}

// ForFile builds the links to ONE file by its file key: View is
// <base>/f/<key> and Download is <base>/f/<key>/download. Neither names the
// share or the file path, and neither depends on what the share opens as.
// base is the server base URL, with or without its trailing slash.
func ForFile(base, fileKey string) Links {
	base = strings.TrimRight(base, "/") + "/f/" + url.PathEscape(fileKey)
	return Links{View: base, Download: base + "/download"}
}
