package api

import (
	"net/http"

	"hyperdrop/server/internal/mimetype"
	"hyperdrop/server/internal/store"
)

// resolveSlug maps a public URL slug to its file entry. Public links carry
// only the slug (UUIDv4) — never the original filename; the name comes back
// via Content-Disposition when the file is served.
func resolveSlug(sh store.Drop, slug string) (store.FileEntry, bool) {
	if slug == "" {
		return store.FileEntry{}, false
	}
	for _, f := range sh.Files {
		if f.Slug == slug {
			return f, true
		}
	}
	return store.FileEntry{}, false
}

// resolution is what a route's resolver made of the request path: a file, a
// redirect to a different one, or nothing.
type resolution struct {
	file     store.FileEntry
	ok       bool
	redirect string
	// waitForAll gates a website file on the complete drop. An index.html
	// that landed first must not open a broken site while its assets are still
	// uploading.
	waitForAll bool
}

// fileRoute describes how one public payload route addresses a file and what
// it may serve. Everything AFTER resolution is shared between /view,
// /download and /site, deliberately: a file addressed by relpath has to be
// indistinguishable from the same file addressed by slug, down to the sandbox
// header and the ETag.
type fileRoute struct {
	// inline serves the bytes for the browser to render rather than save.
	inline bool
	// allowBearer lets the drop's owner (or an admin) past the password
	// gate with a token. The DOWNLOAD route only.
	allowBearer bool
	// gate, when set, decides a protected drop's access in place of the
	// cookie gate below. /site takes it (siteGate): page addresses stay
	// copyable, and sandboxed stylesheet, script and font requests prove
	// access with the cookie plus a same-drop Referer. It answers proven
	// when the request already holds that proof, and done when it wrote the
	// response itself.
	gate    func(w http.ResponseWriter, r *http.Request, sh store.Drop) (proven, done bool)
	resolve func(*http.Request, store.Drop) resolution
}

// slugResolve addresses a file by its public slug: /view and /download.
func slugResolve(r *http.Request, sh store.Drop) resolution {
	f, ok := resolveSlug(sh, r.PathValue("path"))
	return resolution{file: f, ok: ok}
}

// serveFile resolves the request path against the drop metadata, then
// streams the file from disk (with Range support). View (inline=true) lets
// the browser render what it can; types a browser can't render are served as
// attachment outright — clients don't offer View links for them, but stale or
// hand-built /view URLs still degrade into a clean download.
func (h *handler) serveFile(w http.ResponseWriter, r *http.Request, rt fileRoute) {
	noIndex(w)
	inline := rt.inline
	sh, ok := h.visibleDropAny(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	// A catch is invisible on every public read. The ONE exception
	// is its owner's own bearer fetch on the download route (Quick Look,
	// `hyperdrop fetch`): that read is authenticated, not public, and without
	// it the owner could catch files they can never open.
	if sh.Catch && !(rt.allowBearer && h.bearerOwns(r, sh)) {
		http.NotFound(w, r)
		return
	}
	proven := false
	if rt.gate != nil {
		var done bool
		if proven, done = rt.gate(w, r, sh); done {
			return
		}
	}
	// The owner's own client may fetch through the password gate on the
	// DOWNLOAD route only (`hyperdrop fetch`, the Finder mount): no cookie is
	// minted, /view stays exactly as public as it was, and an uploaded sandboxed
	// page cannot ride this — it never holds a token.
	if !proven && !(rt.allowBearer && sh.PasswordHash != "" && h.bearerOwns(r, sh)) {
		if sh, ok = h.enforceAccess(w, r, sh); !ok {
			return
		}
	}
	if sh.SourceMissing {
		// The owner's own client gets an ERROR, never the page: a bearer
		// fetch saves what it is handed, so an HTML page answered with 200
		// would land on their disk under the file's own name.
		if rt.allowBearer && h.bearerOwns(r, sh) {
			writeErrorCode(w, http.StatusNotFound, "source-missing", "the folder behind this drop is not available")
			return
		}
		h.renderUnavailable(w, sh)
		return
	}
	res := rt.resolve(r, sh)
	if res.waitForAll {
		h.renderWaiting(w, sh, nil, true)
		return
	}
	if res.redirect != "" {
		http.Redirect(w, r, res.redirect, http.StatusMovedPermanently)
		return
	}
	if !res.ok {
		http.NotFound(w, r)
		return
	}
	f := res.file
	// A link unfurler gets a metadata card instead of the bytes — it wants a
	// preview, not the file. Ahead of the pending branch so early links
	// preview from the moment they exist, and ahead of applyNoEmbed, which
	// has nothing to guard when no content is served.
	//
	// …unless this IS the card's own video fetch (ogMediaParam): a playable
	// card points og:video at this same URL, and the chat app fetches it with
	// the same bot User-Agent, so without the escape hatch we would answer our
	// own preview with HTML and the video would never play. The parameter
	// grants nothing a human with the link doesn't already have.
	//
	// A live drop never honors it, whatever the query string says: fileCard
	// (preview.go) never emits og:video for sh.LiveDrop, so no legitimate fetch
	// of this parameter can exist for one, and letting it through here would
	// be the one way a bot UA could still pull real bytes off the sharer's
	// own uplink and cause a job, the exact thing this whole branch exists
	// to prevent.
	if isUnfurler(r.UserAgent()) && (sh.LiveDrop || r.URL.Query().Get(ogMediaParam) != "1") {
		h.renderCard(w, h.fileCard(r, sh, f))
		return
	}
	if f.Pending {
		// The mime is an extension guess while pending — good enough to
		// predict whether the finished reload shows the file or downloads it.
		h.renderWaiting(w, sh, &f, inline && mimetype.Viewable(f.Mime))
		return
	}
	if h.ownerNoEmbed(sh.Owner) && !h.applyNoEmbed(w, r, sh.ID) {
		return
	}
	if inline && !mimetype.Viewable(f.Mime) {
		inline = false
	}
	// Bytes are about to move for this drop: count the request while it runs,
	// so its owner can be told someone is pulling it right now. Counted here
	// rather than at the top of the route, because a refusal, a redirect and
	// the waiting page are not downloads, and the owner's own fetch is not a
	// stranger pulling their drop.
	if !h.ownersOwnRead(r, sh) {
		defer h.dl.begin(sh.ID, sh.Owner)()
	}
	if sh.LiveDrop {
		h.serveLiveDropFile(w, r, sh, f, inline)
		return
	}
	h.serveStoredFile(w, r, sh, f.Path, f.Mime, f.SHA256, inline)
}

// ownerNoEmbed reports whether the drop owner has embedding blocked.
func (h *handler) ownerNoEmbed(owner string) bool {
	u, err := h.um.Get(owner)
	return err == nil && u.NoEmbed
}

// embedDests are the Sec-Fetch-Dest values of subresource loads — the ways a
// third-party page pulls a file INTO itself, as opposed to navigating to it.
var embedDests = map[string]bool{"image": true, "video": true, "audio": true,
	"iframe": true, "embed": true, "object": true}

// applyNoEmbed enforces the owner's no-embed setting on a file response:
// Cross-Origin-Resource-Policy makes compliant browsers refuse the bytes as
// another origin's subresource, and an explicitly cross-site embed fetch is
// redirected to the drop page instead of served. Direct opens (navigations,
// same-origin previews, curl) are untouched. Returns false when it wrote the
// redirect.
func (h *handler) applyNoEmbed(w http.ResponseWriter, r *http.Request, dropID string) bool {
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" && embedDests[r.Header.Get("Sec-Fetch-Dest")] {
		http.Redirect(w, r, "/drop/"+dropID, http.StatusFound)
		return false
	}
	return true
}

// bearerOwns reports whether the request carries a bearer token for the
// drop's owner or an admin — the authenticated client fetching its own
// bytes (the Finder mount, `hyperdrop fetch`). A missing or invalid token
// is simply "no": the request then walks the ordinary anonymous path.
func (h *handler) bearerOwns(r *http.Request, sh store.Drop) bool {
	tok := bearerToken(r)
	if tok == "" {
		return false
	}
	u, err := h.um.UserByToken(tok)
	return err == nil && (u.Username == sh.Owner || u.IsAdmin())
}

func (h *handler) viewFile(w http.ResponseWriter, r *http.Request) {
	h.serveFile(w, r, fileRoute{inline: true, resolve: slugResolve})
}

func (h *handler) downloadFile(w http.ResponseWriter, r *http.Request) {
	h.serveFile(w, r, fileRoute{allowBearer: true, resolve: slugResolve})
}
