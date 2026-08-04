package api

import (
	"net/http"

	"hyperdrop/server/internal/mimetype"
	"hyperdrop/server/internal/store"
)

// resolveSlug maps a public URL slug to its file entry. Public links carry
// only the slug (UUIDv4) — never the original filename; the name comes back
// via Content-Disposition when the file is served.
func resolveSlug(sh store.Share, slug string) (store.FileEntry, bool) {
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

// serveFile resolves the slug against the share metadata, then streams the
// file from disk (with Range support). View (inline=true) lets the browser
// render what it can; types a browser can't render are served as attachment
// outright — clients don't offer View links for them, but stale or
// hand-built /v URLs still degrade into a clean download.
func (h *handler) serveFile(w http.ResponseWriter, r *http.Request, inline, allowBearer bool) {
	noIndex(w)
	sh, ok := h.visibleShare(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	// The owner's own client may fetch through the password gate on the
	// DOWNLOAD route only (`hyperdrop fetch`, the Finder mount): no cookie is
	// minted, /v stays exactly as public as it was, and an uploaded sandboxed
	// page cannot ride this — it never holds a token.
	if !(allowBearer && sh.PasswordHash != "" && h.bearerOwns(r, sh)) {
		if sh, ok = h.enforceAccess(w, r, sh); !ok {
			return
		}
	}
	f, ok := resolveSlug(sh, r.PathValue("path"))
	if !ok {
		http.NotFound(w, r)
		return
	}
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
	if isUnfurler(r.UserAgent()) && r.URL.Query().Get(ogMediaParam) != "1" {
		if sh.Kind == "note" {
			h.renderCard(w, h.noteCard(r, sh.ID))
		} else {
			h.renderCard(w, h.fileCard(r, sh, f))
		}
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
	h.serveStoredFile(w, r, sh.ID, f.Path, f.Mime, f.SHA256, inline)
}

// ownerNoEmbed reports whether the share owner has embedding blocked.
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
// redirected to the share page instead of served. Direct opens (navigations,
// same-origin previews, curl) are untouched. Returns false when it wrote the
// redirect.
func (h *handler) applyNoEmbed(w http.ResponseWriter, r *http.Request, shareID string) bool {
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" && embedDests[r.Header.Get("Sec-Fetch-Dest")] {
		http.Redirect(w, r, "/s/"+shareID, http.StatusFound)
		return false
	}
	return true
}

// bearerOwns reports whether the request carries a bearer token for the
// share's owner or an admin — the authenticated client fetching its own
// bytes (the Finder mount, `hyperdrop fetch`). A missing or invalid token
// is simply "no": the request then walks the ordinary anonymous path.
func (h *handler) bearerOwns(r *http.Request, sh store.Share) bool {
	tok := bearerToken(r)
	if tok == "" {
		return false
	}
	u, err := h.um.UserByToken(tok)
	return err == nil && (u.Username == sh.Owner || u.IsAdmin())
}

func (h *handler) viewFile(w http.ResponseWriter, r *http.Request) {
	h.serveFile(w, r, true, false)
}

func (h *handler) downloadFile(w http.ResponseWriter, r *http.Request) {
	h.serveFile(w, r, false, true)
}
