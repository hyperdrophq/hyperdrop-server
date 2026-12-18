package links

import (
	"net/url"
	"strings"

	"hyperdrop/core/wirenames"
)

// A search for a share's link finds that share. The query is read as a link
// when it is an http or https address (the scheme may be left off) whose
// path is one a server or its web app gives a share or a file:
//
//	/share/<id>  /view/<id>/…  /download/<id>/…  /zip/<id>  /site/<id>/…
//	/receive/<id>                                   an inbox
//	/f/<key>  /f/<key>/download                     one file's own link
//	/app/shares/<id>  /app/shared/<id>  /app/inboxes/<id>
//
// The host is not compared: a listing is one account's, an id is random and
// long, and the same server answers at more than one address.

// ShareLink is what a link names: a share by its id, or a file by
// its key.
type ShareLink struct {
	ID, FileKey string
}

// sharePathHeads are the first path segments after which a share's id
// stands.
var sharePathHeads = map[string]bool{"share": true, "view": true, "download": true, "zip": true, "site": true, "receive": true}

// appPathHeads are the web app's sections after which a share's id stands.
var appPathHeads = map[string]bool{"shares": true, "shared": true, "inboxes": true}

// ParseShareLink reads query as a link to a share or a file. ok is false
// for anything else, which is then searched as words.
func ParseShareLink(query string) (t ShareLink, ok bool) {
	query = strings.TrimSpace(query)
	if query == "" || strings.ContainsAny(query, " \t\n") || !strings.Contains(query, "/") {
		return ShareLink{}, false
	}
	if !strings.Contains(query, "://") {
		query = "https://" + query
	}
	u, err := url.Parse(query)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ShareLink{}, false
	}
	seg := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(seg) >= 3 && seg[0] == "app" && appPathHeads[seg[1]] {
		seg = []string{"share", seg[2]}
	}
	if len(seg) < 2 {
		return ShareLink{}, false
	}
	switch {
	case seg[0] == "f" && wirenames.ValidFileKey(seg[1]):
		return ShareLink{FileKey: seg[1]}, true
	case sharePathHeads[seg[0]] && wirenames.ValidID(seg[1]):
		return ShareLink{ID: seg[1]}, true
	}
	return ShareLink{}, false
}
