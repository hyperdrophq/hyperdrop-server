package api

import (
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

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

// siteCtx is one /site request after the gate: the relative path to
// resolve and the address prefix every redirect keeps, "/site/{id}/" or
// "/site/{id}/{grant}/". A redirect that dropped the grant would send a
// protected page's relative references to addresses the gate refuses.
type siteCtx struct {
	rel  string
	base string
}

// siteResolve addresses a file by its relative path, with directory requests
// resolving to their index.
func siteResolve(sh store.Share, sc siteCtx) resolution {
	waitForAll := sh.Entry != "" && sh.AnyPending()
	// The client mints every relpath as NFC (core/relpath), but a browser
	// sends whatever the page's author typed, and a Mac very often stores an
	// accented name decomposed. Two spellings of café.css would otherwise be
	// two different files to this lookup.
	rel := norm.NFC.String(sc.rel)

	// A directory request — the share root, or any path ending in a slash.
	if rel == "" || strings.HasSuffix(rel, "/") {
		if f, ok := fileByPath(sh, rel+indexName); ok {
			return resolution{file: f, ok: true, waitForAll: waitForAll}
		}
		return siteRescue(sh, sc.base, rel, waitForAll)
	}
	if f, ok := fileByPath(sh, rel); ok {
		return resolution{file: f, ok: true, waitForAll: waitForAll}
	}
	// Not a file, but a directory that holds an index. Send the browser to
	// the trailing-slash form rather than serving it here: without the slash,
	// a relative href inside that page resolves against its PARENT, so every
	// asset would be looked up one directory too high.
	if _, ok := fileByPath(sh, rel+"/"+indexName); ok {
		return resolution{redirect: siteAddr(sc.base, rel+"/"), waitForAll: waitForAll}
	}
	return siteRescue(sh, sc.base, rel, waitForAll)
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
func siteRescue(sh store.Share, base, rel string, waitForAll bool) resolution {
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
			return resolution{redirect: siteAddr(base, dec), waitForAll: waitForAll}
		}
		return resolution{}
	}
	if _, ok := fileByPath(sh, dec); ok {
		return resolution{redirect: siteAddr(base, dec), waitForAll: waitForAll}
	}
	if _, ok := fileByPath(sh, dec+"/"+indexName); ok {
		return resolution{redirect: siteAddr(base, dec+"/"), waitForAll: waitForAll}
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
	return siteAddr(siteBase(id, ""), rel)
}

// siteBase is the prefix a share's /site addresses share: with a grant when
// the share is protected, so every relative reference inside a page
// resolves to a granted address, and bare otherwise.
func siteBase(id, grant string) string {
	if grant == "" {
		return "/site/" + id + "/"
	}
	return "/site/" + id + "/" + grant + "/"
}

// siteAddr appends a relative path to a site base, escaping it.
func siteAddr(base, rel string) string {
	u := url.URL{Path: base + rel}
	return u.String()
}

// A grant is the access cookie's value carried in the address instead of in
// a cookie: "<expUnix>.<hex HMAC>", bound to the share, its password
// generation and an expiry by signAccess. A protected site needs it because
// its pages run in the sandbox's opaque origin, so their stylesheet, script
// and font requests arrive cross-site and carry no cookie, and the cookie
// gate deliberately refuses those destinations anyway (openDests). Carried
// in the path, the grant is inherited by every relative reference the page
// makes. Changing the password bumps the generation and revokes every grant
// with it, exactly as it revokes every cookie.
//
// Its cost is the one the site spec named: a granted address opens the
// share for anyone it is pasted to until it expires, the same 12 hours a
// cookie lasts. Referrer-Policy: no-referrer on granted responses keeps it
// out of the Referer of anything the page loads elsewhere.

// splitGrant separates a leading grant segment from the rest of a /site
// path. Recognition is by shape alone; whether it VERIFIES is the gate's
// question. A share file whose top-level folder is spelled like a grant is
// not addressable through /site, which nothing real is named.
func splitGrant(path string) (grant, rest string) {
	seg, tail, found := strings.Cut(path, "/")
	if !isGrantShaped(seg) {
		return "", path
	}
	if !found {
		return seg, ""
	}
	return seg, tail
}

// isGrantShaped reports whether seg is "<digits>.<64 hex>", the shape
// signAccess emits.
func isGrantShaped(seg string) bool {
	dot := strings.IndexByte(seg, '.')
	if dot < 1 || len(seg)-dot-1 != 64 {
		return false
	}
	for _, c := range seg[:dot] {
		if c < '0' || c > '9' {
			return false
		}
	}
	for i := dot + 1; i < len(seg); i++ {
		if !isHexDigit(seg[i]) || seg[i] >= 'A' && seg[i] <= 'F' {
			return false
		}
	}
	return true
}

// grantFor mints a fresh grant for a protected share, or "" for an open
// one, whose site addresses carry none.
func (h *handler) grantFor(sh store.Share) string {
	if sh.PasswordHash == "" {
		return ""
	}
	return h.signAccess(sh.ID, sh.PasswordGen, time.Now().Add(accessTTL))
}

// siteGate is /site's password gate, in place of the cookie gate serveFile
// applies to the slug routes. It answers with the request's site context,
// whether access is already proven (a verified grant), and whether it wrote
// the response itself.
//
//   - An open share resolves the path as given. A grant-shaped segment on it
//     is a stale address from before the password was removed, redirected to
//     the plain form of the same page.
//   - A protected share with a grant that verifies is proven, and its
//     responses carry no Referer.
//   - Otherwise the cookie gate decides (enforceAccess: cookie, ?pw=, or the
//     password form), and a visitor it admits is redirected to the same page
//     under a fresh grant, which is where the page's own references resolve.
func (h *handler) siteGate(w http.ResponseWriter, r *http.Request, sh store.Share) (sc siteCtx, proven, done bool) {
	grant, rest := splitGrant(r.PathValue("path"))
	if sh.PasswordHash == "" {
		if grant != "" {
			http.Redirect(w, r, sitePath(sh.ID, rest), http.StatusMovedPermanently)
			return sc, false, true
		}
		return siteCtx{rel: rest, base: siteBase(sh.ID, "")}, false, false
	}
	if grant != "" && h.accessValueValid(grant, sh.ID, sh.PasswordGen) {
		w.Header().Set("Referrer-Policy", "no-referrer")
		return siteCtx{rel: rest, base: siteBase(sh.ID, grant)}, true, false
	}
	if _, ok := h.enforceAccess(w, r, sh); !ok {
		return sc, false, true
	}
	http.Redirect(w, r, siteAddr(siteBase(sh.ID, h.grantFor(sh)), rest), http.StatusFound)
	return sc, false, true
}

// siteEntryURL is the /site URL /share/{id} opens instead of its listing, or
// "" when this share has no site to open. Two conditions, each for its own
// reason:
//
//   - Entry is set. Empty is every share that never asked for anything else.
//   - It names a file the share actually holds. The value is stored without
//     being checked against the file list (it is set at creation, when a
//     manifest's files are all still pending), so this is where it is
//     resolved. Pending counts, but the site stays on the whole-share waiting
//     page until every asset is committed.
//
// A password is not a condition: it decides who may open the link, never
// what it opens. grant is the share's grant (grantFor), "" for an open share.
func siteEntryURL(sh store.Share, grant string) string {
	if sh.Entry == "" {
		return ""
	}
	if _, ok := fileByPath(sh, sh.Entry); !ok {
		return ""
	}
	return siteAddr(siteBase(sh.ID, grant), sh.Entry)
}

// viewURL is a file's View link on the listing page. HTML is addressed by
// RELPATH, because that is the only address a relative href inside it can
// resolve against; everything else keeps the slug, which is the identity a
// content replacement donates. On a protected share the relpath address
// carries the grant.
func viewURL(sh store.Share, f store.FileEntry, grant string) string {
	if isHTML(f.Mime) {
		return siteAddr(siteBase(sh.ID, grant), f.Path)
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

// siteFile serves a share's file by relative path. A protected share is
// gated by siteGate rather than by the cookie: its pages are served under a
// grant carried in the address, which their relative references inherit.
//
// A stream share's pages come the same way, relayed off the sharer's Mac
// through serveFile's stream twin: the sandbox, the origin split and the
// grant are the route's, whatever holds the bytes.
func (h *handler) siteFile(w http.ResponseWriter, r *http.Request) {
	var sc siteCtx
	h.serveFile(w, r, fileRoute{inline: true,
		gate: func(w http.ResponseWriter, r *http.Request, sh store.Share) (proven, done bool) {
			sc, proven, done = h.siteGate(w, r, sh)
			return proven, done
		},
		resolve: func(_ *http.Request, sh store.Share) resolution { return siteResolve(sh, sc) },
	})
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
