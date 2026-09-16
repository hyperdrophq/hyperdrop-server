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
// It is NOT gated on Drop.Entry. That value decides what /drop opens; this
// route has to answer for any drop, because it cannot know which of a
// drop's files a visitor will click View on. The cost is that a drop's
// filenames are routable once its ID is known, which gives away nothing:
// /drop already lists every filename in plain text to anyone holding the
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
func siteResolve(sh store.Drop, sc siteCtx) resolution {
	waitForAll := sh.Entry != "" && sh.AnyPending()
	// The client mints every relpath as NFC (core/relpath), but a browser
	// sends whatever the page's author typed, and a Mac very often stores an
	// accented name decomposed. Two spellings of café.css would otherwise be
	// two different files to this lookup.
	rel := norm.NFC.String(sc.rel)

	// A directory request — the drop root, or any path ending in a slash.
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
// server does leaves a name no drop holds.
//
// It runs only after the exact lookup above has failed, so a file whose NAME
// contains a literal %XX always wins, and it decodes exactly ONCE: a third
// layer is not rescued. A rescued request is never served in place. It
// redirects to the canonical address (a directory to its trailing-slash form),
// so the visitor's address bar, and every relative href resolved against it,
// hold the address the drop's own links use.
func siteRescue(sh store.Drop, base, rel string, waitForAll bool) resolution {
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
// Matching against the stored list IS the traversal defence: a path the drop
// does not contain cannot be served however it was spelled, so "../etc/passwd"
// simply fails to match. ValidRelPath is kept anyway so a planted meta.json
// cannot introduce a path the rest of the store would refuse.
func fileByPath(sh store.Drop, rel string) (store.FileEntry, bool) {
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

// siteBase is the prefix a drop's /site addresses drop. Page addresses are
// bare so they stay copyable. A leftover grant segment is kept only while
// resolving relative assets of an already-open tab.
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

// A grant is the access cookie's value in the shape "<expUnix>.<hex HMAC>",
// bound to the drop, its password generation and an expiry by signAccess.
// Protected site PAGES do not carry it in the address: a URL copied from the
// address bar must ask for the password, the same as /drop/{id}. Stylesheets,
// scripts and fonts of a sandboxed page cannot send the cookie (opaque origin,
// and cookieHonoured refuses those destinations on the file origin unless the
// Referer is a /site page of this drop), so a grant in the path is still
// accepted for those subresources, which lets a tab opened under an older
// granted address keep resolving its relative assets. Changing the password
// bumps the generation and revokes every grant with every cookie.

// splitGrant separates a leading grant segment from the rest of a /site
// path. Recognition is by shape alone; whether it VERIFIES is the gate's
// question. A drop file whose top-level folder is spelled like a grant is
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


// siteGate is /site's password gate, in place of the cookie gate serveFile
// applies to the slug routes. It answers with the request's site context,
// whether access is already proven (a verified grant on a subresource), and
// whether it wrote the response itself.
//
//   - An open drop resolves the path as given. A grant-shaped segment on it
//     is a stale address from before the password was removed, redirected to
//     the plain form of the same page.
//   - A protected drop's document URL is always the plain /site/{id}/{relpath}.
//     A grant in a copied address does not skip the password form.
//   - A verified grant is proven access only for stylesheet, script, font and
//     other subresource destinations, so relative assets of an already-open
//     tab keep working.
//   - Otherwise the cookie gate decides (enforceAccess: cookie, ?pw=, or the
//     password form). An admitted visitor is sent to the plain address when
//     the request still carried a grant, and served in place otherwise.
func (h *handler) siteGate(w http.ResponseWriter, r *http.Request, sh store.Drop) (sc siteCtx, proven, done bool) {
	grant, rest := splitGrant(r.PathValue("path"))
	if sh.PasswordHash == "" {
		if grant != "" {
			http.Redirect(w, r, sitePath(sh.ID, rest), http.StatusMovedPermanently)
			return sc, false, true
		}
		return siteCtx{rel: rest, base: siteBase(sh.ID, "")}, false, false
	}
	if grant != "" && h.accessValueValid(grant, sh.ID, sh.PasswordGen) && siteGrantDest(r.Header.Get("Sec-Fetch-Dest")) {
		w.Header().Set("Referrer-Policy", "no-referrer-when-downgrade")
		return siteCtx{rel: rest, base: siteBase(sh.ID, grant)}, true, false
	}
	if _, ok := h.enforceAccess(w, r, sh); !ok {
		return sc, false, true
	}
	if grant != "" {
		http.Redirect(w, r, sitePath(sh.ID, rest), http.StatusFound)
		return sc, false, true
	}
	w.Header().Set("Referrer-Policy", "no-referrer-when-downgrade")
	return siteCtx{rel: rest, base: siteBase(sh.ID, "")}, false, false
}

func siteAssetDest(dest string) bool {
	return dest == "style" || dest == "script" || dest == "font"
}

func siteGrantDest(dest string) bool {
	return siteAssetDest(dest) || openDests[dest]
}

func siteDropID(path string) (string, bool) {
	path = strings.TrimPrefix(path, "/")
	if !strings.HasPrefix(path, "site/") {
		return "", false
	}
	id, _, _ := strings.Cut(strings.TrimPrefix(path, "site/"), "/")
	return id, store.ValidID(id)
}

func siteRefererSameDrop(r *http.Request) bool {
	id, ok := siteDropID(r.URL.Path)
	if !ok {
		return false
	}
	ref := r.Referer()
	if ref == "" {
		return false
	}
	u, err := url.Parse(ref)
	if err != nil {
		return false
	}
	if !strings.EqualFold(hostOnly(u.Host), hostOnly(r.Host)) {
		return false
	}
	refID, ok := siteDropID(u.Path)
	return ok && refID == id
}

// siteEntryURL is the /site URL /drop/{id} opens instead of its listing, or
// "" when this drop has no site to open. Two conditions, each for its own
// reason:
//
//   - Entry is set. Empty is every drop that never asked for anything else.
//   - It names a file the drop actually holds. The value is stored without
//     being checked against the file list (it is set at creation, when a
//     manifest's files are all still pending), so this is where it is
//     resolved. Pending counts, but the site stays on the whole-drop waiting
//     page until every asset is committed.
//
// A password is not a condition: it decides who may open the link, never
// what it opens. grant is empty for copyable page addresses; a leftover
// granted bookmark is accepted only as a subresource.
func siteEntryURL(sh store.Drop, grant string) string {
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
// content replacement donates. Protected pages use the same copyable
// relpath address as open ones: the access cookie, not a grant in the path,
// is what lets the owner open them.
func viewURL(sh store.Drop, f store.FileEntry, grant string) string {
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

// siteFile serves a drop's file by relative path. A protected drop is
// gated by siteGate rather than by serveFile's cookie gate: page addresses
// stay copyable, and stylesheet, script and font requests of a sandboxed
// page prove access with the cookie plus a same-drop Referer.
//
// A live drop's pages come the same way, relayed off the sharer's Mac
// through serveFile's stream twin: the sandbox, the origin split and the
// access cookie are the route's, whatever holds the bytes.
func (h *handler) siteFile(w http.ResponseWriter, r *http.Request) {
	var sc siteCtx
	h.serveFile(w, r, fileRoute{inline: true,
		gate: func(w http.ResponseWriter, r *http.Request, sh store.Drop) (proven, done bool) {
			sc, proven, done = h.siteGate(w, r, sh)
			return proven, done
		},
		resolve: func(_ *http.Request, sh store.Drop) resolution { return siteResolve(sh, sc) },
	})
}

// siteRoot redirects /site/{id} to /site/{id}/. Same reason as the directory
// redirect above: relative references in the index need the trailing slash to
// resolve inside the drop rather than beside it.
func (h *handler) siteRoot(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !store.ValidID(id) {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, sitePath(id, ""), http.StatusMovedPermanently)
}
