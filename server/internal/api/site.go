package api

import (
	"mime"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/text/unicode/norm"

	"hyperdrop/server/internal/store"
)

// A public file link is /view/{id}/{slug}, and a slug is a UUIDv4. So a
// browser showing an uploaded index.html resolves href="style.css" to
// /view/{id}/style.css, which names nothing: every relative reference in a
// shared page is dead, and a folder of HTML renders unstyled with its
// internal links broken.
//
// /site/{id}/{relpath} is the second way to address the same bytes. It
// changes which URL resolves and nothing else: the sandbox, the origin split,
// the access gate and the byte-serving path are all the ones /view already
// uses, so a file reached this way is indistinguishable from the same file
// reached by slug.
//
// It is NOT gated on Share.Entry. That value decides what /share opens; this
// route has to answer for any share, because it cannot know which of a
// share's files a visitor will click View on. The cost is that a share's
// filenames are routable once its ID is known, which gives away nothing:
// /share already lists every filename in plain text to anyone holding the
// link.

// indexName is the file a directory request resolves to. The comparison is
// exact and case-sensitive, so Index.html is not an index: the server stores
// on Linux and serves back what it was sent.
const indexName = "index.html"

// siteResolve addresses a file by its relative path, with directory requests
// resolving to their index.
func siteResolve(r *http.Request, sh store.Share) resolution {
	waitForAll := sh.Entry != "" && sh.AnyPending()
	// The client mints every relpath as NFC (core/relpath), but a browser
	// sends whatever the page's author typed, and a Mac very often stores an
	// accented name decomposed. Two spellings of café.css would otherwise be
	// two different files to this lookup.
	rel := norm.NFC.String(r.PathValue("path"))

	// A directory request — the share root, or any path ending in a slash.
	if rel == "" || strings.HasSuffix(rel, "/") {
		if f, ok := fileByPath(sh, rel+indexName); ok {
			return resolution{file: f, ok: true, waitForAll: waitForAll}
		}
		return siteRescue(sh, rel, waitForAll)
	}
	if f, ok := fileByPath(sh, rel); ok {
		return resolution{file: f, ok: true, waitForAll: waitForAll}
	}
	// Not a file, but a directory that holds an index. Send the browser to
	// the trailing-slash form rather than serving it here: without the slash,
	// a relative href inside that page resolves against its PARENT, so every
	// asset would be looked up one directory too high.
	if _, ok := fileByPath(sh, rel+"/"+indexName); ok {
		return resolution{redirect: sitePath(sh.ID, rel+"/"), waitForAll: waitForAll}
	}
	return siteRescue(sh, rel, waitForAll)
}

// siteRescue answers an address whose percent-encoding was applied twice.
// Chrome keeps a space and any reserved character a page pre-encoded (an href
// built with encodeURIComponent writes $ as %24) encoded in the address bar
// while it shows Unicode decoded; pasting that mixed address into a chat
// client encodes the % again, so %24 arrives as %2524 and the one decoding the
// server does leaves a name no share holds.
//
// It runs only after the exact lookup above has failed, so a file whose NAME
// contains a literal %XX always wins, and it decodes exactly ONCE: a third
// layer is not rescued. A rescued request is never served in place. It
// redirects to the canonical address (a directory to its trailing-slash form),
// so the visitor's address bar, and every relative href resolved against it,
// hold the address the share's own links use.
func siteRescue(sh store.Share, rel string, waitForAll bool) resolution {
	if !hasPercentEscape(rel) {
		return resolution{}
	}
	dec, err := url.PathUnescape(rel)
	if err != nil || dec == rel {
		return resolution{}
	}
	dec = norm.NFC.String(dec)
	if strings.HasSuffix(dec, "/") {
		if _, ok := fileByPath(sh, dec+indexName); ok {
			return resolution{redirect: sitePath(sh.ID, dec), waitForAll: waitForAll}
		}
		return resolution{}
	}
	if _, ok := fileByPath(sh, dec); ok {
		return resolution{redirect: sitePath(sh.ID, dec), waitForAll: waitForAll}
	}
	if _, ok := fileByPath(sh, dec+"/"+indexName); ok {
		return resolution{redirect: sitePath(sh.ID, dec+"/"), waitForAll: waitForAll}
	}
	return resolution{}
}

// hasPercentEscape reports whether the path still holds a % followed by two
// hex digits, which is the only shape a second decoding can change.
func hasPercentEscape(rel string) bool {
	for i := 0; i+2 < len(rel); i++ {
		if rel[i] == '%' && isHexDigit(rel[i+1]) && isHexDigit(rel[i+2]) {
			return true
		}
	}
	return false
}

func isHexDigit(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// fileByPath finds a committed-or-pending entry by its stored relative path.
// Matching against the stored list IS the traversal defence: a path the share
// does not contain cannot be served however it was spelled, so "../etc/passwd"
// simply fails to match. ValidRelPath is kept anyway so a planted meta.json
// cannot introduce a path the rest of the store would refuse.
func fileByPath(sh store.Share, rel string) (store.FileEntry, bool) {
	if !store.ValidRelPath(rel) {
		return store.FileEntry{}, false
	}
	for _, f := range sh.Files {
		if f.Path == rel {
			return f, true
		}
	}
	return store.FileEntry{}, false
}

// sitePath builds a /site URL path, escaping each segment: rel arrives
// decoded and may hold spaces, #, ? or non-ASCII.
func sitePath(id, rel string) string {
	u := url.URL{Path: "/site/" + id + "/" + rel}
	return u.String()
}

// siteEntryURL is the /site URL /share/{id} opens instead of its listing, or
// "" when this share has no site to open. Three conditions, each for its own
// reason:
//
//   - Entry is set. Empty is every share that never asked for anything else.
//   - It names a file the share actually holds. The value is stored without
//     being checked against the file list (it is set at creation, when a
//     manifest's files are all still pending), so this is where it is
//     resolved. Pending counts, but the site stays on the whole-share waiting
//     page until every asset is committed.
//   - No password. /site refuses a protected share outright, so redirecting
//     to it would be a redirect to a 404.
func siteEntryURL(sh store.Share) string {
	if sh.Entry == "" || sh.PasswordHash != "" {
		return ""
	}
	if _, ok := fileByPath(sh, sh.Entry); !ok {
		return ""
	}
	return sitePath(sh.ID, sh.Entry)
}

// noSiteReason explains a share that holds HTML and renders as a file list
// anyway. Only the password case is worth a line: it is the one where the
// share COULD have been a site and something the owner chose took it away.
func noSiteReason(sh store.Share) string {
	if sh.PasswordHash == "" || sh.Entry == "" {
		return ""
	}
	return "This share has a password, so its pages open as files: " +
		"a page's stylesheets and scripts cannot be unlocked with it."
}

// viewURL is a file's View link on the listing page. HTML is addressed by
// RELPATH, because that is the only address a relative href inside it can
// resolve against; everything else keeps the slug, which is the identity a
// content replacement donates. A protected share keeps slug links throughout,
// /site being closed to it.
func viewURL(sh store.Share, f store.FileEntry) string {
	if sh.PasswordHash == "" && isHTML(f.Mime) {
		return sitePath(sh.ID, f.Path)
	}
	return "/view/" + sh.ID + "/" + f.Slug
}

// isHTML reports whether this entry is a page whose relative references need
// to resolve. Deliberately narrower than documentTypes (serve.go): an SVG or
// an XML file is sandboxed for the same reason but is not something a person
// browses between.
func isHTML(mimeType string) bool {
	mt, _, err := mime.ParseMediaType(mimeType)
	if err != nil {
		return false
	}
	return mt == "text/html" || mt == "application/xhtml+xml"
}

// siteFile serves a share's file by relative path. A password-protected share
// answers 404 on every path here, including its index: the page itself would
// load (a navigation carries dest=document, which the cookie rule honours) and
// then every stylesheet and script under it would be refused, because
// openDests deliberately excludes style, script and font on the file origin.
// That is an unstyled page with no explanation, which is worse than not
// offering it. See the spec's "Password-protected shares".
//
// A stream share answers 404 here too: the stream share design spec excludes the
// site route deliberately, a stream share's scope being password and name only.
func (h *handler) siteFile(w http.ResponseWriter, r *http.Request) {
	h.serveFile(w, r, fileRoute{inline: true, refuseProtected: true, refuseStream: true, resolve: siteResolve})
}

// siteRoot redirects /site/{id} to /site/{id}/. Same reason as the directory
// redirect above: relative references in the index need the trailing slash to
// resolve inside the share rather than beside it.
func (h *handler) siteRoot(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !store.ValidID(id) {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, sitePath(id, ""), http.StatusMovedPermanently)
}
