package api

import (
	"io"
	"net/http"
	"os"

	"hyperdrop/server/internal/dropfs"
	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/mimetype"
)

// resolveSlug maps a public URL slug to its file entry. Public links carry
// only the slug (UUIDv4), never the original filename; the name comes back
// via Content-Disposition when the file is served.
func resolveSlug(v dropView, slug string) (fileView, bool) {
	return v.FileBySlug(slug)
}

// resolution is what a route's resolver made of the request path: a file, a
// redirect to a different one, or nothing.
type resolution struct {
	file     fileView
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
	// allowBearer lets the drop's owner past the password gate with a
	// token. The DOWNLOAD route only.
	allowBearer bool
	// gate, when set, decides a protected drop's access in place of the
	// cookie gate below. /site takes it (siteGate): page addresses stay
	// copyable, and sandboxed stylesheet, script and font requests prove
	// access with the cookie plus a same-drop Referer. It answers proven
	// when the request already holds that proof, and done when it wrote the
	// response itself.
	gate    func(w http.ResponseWriter, r *http.Request, v dropView) (proven, done bool)
	resolve func(*http.Request, dropView) resolution
}

// slugResolve addresses a file by its public slug: /view and /download.
func slugResolve(r *http.Request, v dropView) resolution {
	f, ok := resolveSlug(v, r.PathValue("path"))
	return resolution{file: f, ok: ok}
}

// openEntry opens one file's bytes: a stored file through the drop's root,
// a linked entry through its source's root. The closer closes both.
func (h *handler) openEntry(v dropView, f fileView) (io.ReadSeekCloser, os.FileInfo, error) {
	if !f.Linked {
		file, fi, err := h.fs.Open(v.ID, f.Path)
		if err != nil {
			return nil, nil, err
		}
		return file, fi, nil
	}
	if h.roots == nil {
		return nil, nil, dropfs.ErrNotFound
	}
	root, file, fi, err := linked.OpenEntry(h.roots, h.dbSpecs(v.Drop), v.Prefixed(), f.Path)
	if err != nil {
		return nil, nil, err
	}
	return rootedFile{File: file, root: root}, fi, nil
}

// rootedFile is a linked entry's open file plus the os.Root it was opened
// through, so closing the body closes both.
type rootedFile struct {
	*os.File
	root *os.Root
}

func (r rootedFile) Close() error {
	err := r.File.Close()
	r.root.Close()
	return err
}

// entryPath is where one file's bytes live on disk: under the drop for a
// stored file, under its source's root for a linked entry. Only the mp4
// header probe needs a path rather than a reader.
func (h *handler) entryPath(v dropView, f fileView) (string, error) {
	if !f.Linked {
		return h.fs.FilePath(v.ID, f.Path)
	}
	return "", os.ErrNotExist
}

// serveFile resolves the request path against the drop metadata, then
// streams the file from disk (with Range support). View (inline=true) lets
// the browser render what it can; types a browser can't render are served as
// attachment outright: clients don't offer View links for them, but stale or
// hand-built /view URLs still degrade into a clean download.
func (h *handler) serveFile(w http.ResponseWriter, r *http.Request, rt fileRoute) {
	noIndex(w)
	inline := rt.inline
	v, ok := h.visibleDropAny(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	// A catch is invisible on every public read. The ONE exception
	// is its owner's own bearer fetch on the download route (Quick Look,
	// `hyperdrop fetch`): that read is authenticated, not public, and without
	// it the owner could catch files they can never open.
	if v.Catch && !(rt.allowBearer && h.bearerOwns(r, v)) {
		http.NotFound(w, r)
		return
	}
	proven := false
	if rt.gate != nil {
		var done bool
		if proven, done = rt.gate(w, r, v); done {
			return
		}
	}
	// The owner's own client may fetch through the password gate on the
	// DOWNLOAD route only (`hyperdrop fetch`, the Finder mount): no cookie is
	// minted, /view stays exactly as public as it was, and an uploaded sandboxed
	// page cannot ride this, since it never holds a token.
	if !proven && !(rt.allowBearer && v.PasswordHash != "" && h.bearerOwns(r, v)) {
		if v, ok = h.enforceAccess(w, r, v); !ok {
			return
		}
	}
	if v.SourceMissing {
		// The owner's own client gets an ERROR, never the page: a bearer
		// fetch saves what it is handed, so an HTML page answered with 200
		// would land on their disk under the file's own name.
		if rt.allowBearer && h.bearerOwns(r, v) {
			writeErrorCode(w, http.StatusNotFound, "source-missing", "the folder behind this drop is not available")
			return
		}
		h.renderUnavailable(w, v)
		return
	}
	res := rt.resolve(r, v)
	if res.waitForAll {
		h.renderWaiting(w, v, nil, true)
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
	// A link unfurler gets a metadata card instead of the bytes: it wants a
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
	// (preview.go) never emits og:video for a live drop, so no legitimate
	// fetch of this parameter can exist for one, and letting it through here
	// would be the one way a bot UA could still pull real bytes off the
	// sharer's own uplink and cause a job, the exact thing this whole branch
	// exists to prevent.
	if isUnfurler(r.UserAgent()) && (v.LiveDrop || r.URL.Query().Get(ogMediaParam) != "1") {
		h.renderCard(w, h.fileCard(r, v, f))
		return
	}
	if f.Pending {
		// The mime is an extension guess while pending, good enough to
		// predict whether the finished reload shows the file or downloads it.
		h.renderWaiting(w, v, &f, inline && mimetype.Viewable(f.MimeOrGuess()))
		return
	}
	if h.ownerNoEmbed(v.Owner) && !h.applyNoEmbed(w, r, v.ID) {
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
	if !h.ownersOwnRead(r, v) {
		defer h.dl.begin(v.ID, v.Owner)()
		// A live drop whose sharer is offline answers 503 below, which is a
		// refusal rather than a read.
		if !v.LiveDrop || h.liveDropReg.Online(v.ID) {
			h.recordVisit(v, h.visitorToken(r))
		}
	}
	if v.LiveDrop {
		h.serveLiveDropFile(w, r, v, f, inline)
		return
	}
	h.serveStoredFile(w, r, v, f, inline)
}

// ownerNoEmbed reports whether the drop owner has embedding blocked.
func (h *handler) ownerNoEmbed(owner string) bool {
	u, err := h.db.User(owner)
	return err == nil && u.NoEmbed
}

// embedDests are the Sec-Fetch-Dest values of subresource loads: the ways a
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
// drop's owner: the authenticated client fetching its own bytes (the
// Finder mount, `hyperdrop fetch`). A missing or invalid token is simply
// "no": the request then walks the ordinary anonymous path.
func (h *handler) bearerOwns(r *http.Request, v dropView) bool {
	tok := bearerToken(r)
	if tok == "" {
		return false
	}
	u, err := h.db.UserByToken(tok, metadb.ClientInfo{})
	return err == nil && u.Username == v.Owner
}

func (h *handler) viewFile(w http.ResponseWriter, r *http.Request) {
	h.serveFile(w, r, fileRoute{inline: true, resolve: slugResolve})
}

func (h *handler) downloadFile(w http.ResponseWriter, r *http.Request) {
	h.serveFile(w, r, fileRoute{allowBearer: true, resolve: slugResolve})
}
