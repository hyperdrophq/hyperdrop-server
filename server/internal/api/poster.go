package api

import (
	"errors"
	"io"
	"net/http"
	"strings"

	"hyperdrop/server/internal/dropfs"
)

// CardImage is which picture a link preview shows. Chat apps and LinkedIn all
// render og:image, and only some of them render og:video, so this is the one
// thing that decides whether a shared video looks like anything at all.
type CardImage int

const (
	// CardBrand is the static HyperDrop mark: the default for everything that
	// is not a video, and the fallback whenever a poster is not available.
	CardBrand CardImage = iota
	// CardVideoGeneric is a static play-button tile. It says "there is a video
	// behind this link" WITHOUT showing a frame of it.
	CardVideoGeneric
	// CardPoster is a real frame from the video.
	CardPoster
)

// posterMaxBytes caps the uploaded poster. A 1280x720 JPEG is around 150 KB;
// this leaves generous room while keeping a stray upload from filling a drop
// directory with something no quota accounts for.
const posterMaxBytes = 4 << 20

// pickCardImage decides which image a drop's card carries.
//
// The rule that matters most is the first one. **A protected drop NEVER shows
// a frame of its own video**: the whole point of the password is that the
// content is not public, and og:image is fetched by anonymous bots that carry
// no cookies and cannot be gated. Worse, chat providers CACHE what they fetch,
// so a frame that leaked once outlives deleting the drop. A protected video
// gets the generic play tile instead, which tells the recipient there is a
// video to unlock and nothing about what is in it.
//
// That tile does disclose one bit ("this protected drop is a video"), which
// `protectedCard` otherwise withholds. Accepted deliberately: a link that
// unfurls as a blank card reads as broken, and knowing a locked thing is a
// video is not the secret the password protects.
func pickCardImage(v dropView, hasVideo, hasPoster bool) CardImage {
	if v.PasswordHash != "" {
		if hasVideo {
			return CardVideoGeneric
		}
		return CardBrand
	}
	if hasPoster {
		return CardPoster
	}
	if hasVideo {
		return CardVideoGeneric
	}
	return CardBrand
}

// path returns the URL path for the chosen image, relative to the canonical
// base. The poster is per drop; the other two are static and identical
// everywhere, so they carry no drop information at all.
func (c CardImage) path(dropID string) string {
	switch c {
	case CardPoster:
		return "/card/" + dropID + "/poster.jpg"
	case CardVideoGeneric:
		return "/card-video.png"
	default:
		return "/card.png"
	}
}

// dropHasVideo reports whether any committed file in the drop is a video,
// which is what makes the generic play tile the right fallback. Pending files
// count: an early link previews before the bytes land, and the card a chat app
// caches first is the one it keeps.
func dropHasVideo(v dropView) bool {
	for _, f := range v.Files {
		if isVideoMime(f.Mime) || isVideoExt(f.Path) {
			return true
		}
	}
	return false
}

func isVideoMime(mime string) bool {
	mt, _, _ := strings.Cut(mime, ";")
	return strings.HasPrefix(strings.TrimSpace(strings.ToLower(mt)), "video/")
}

// isVideoExt catches a pending entry, whose Mime is only an extension guess
// and may be empty until the bytes commit.
func isVideoExt(name string) bool {
	i := strings.LastIndex(name, ".")
	if i < 0 {
		return false
	}
	switch strings.ToLower(name[i+1:]) {
	case "mp4", "m4v", "mov", "webm", "mkv", "avi", "qt":
		return true
	}
	return false
}

// setPoster stores the drop's link-preview image: PUT /api/drops/{id}/poster
// with the raw JPEG as the body. Owner-scoped like every other drop write.
//
// A separate route rather than a file upload, because the poster is not one of
// the user's files: it takes no slug, never appears in a listing or a zip, and
// is not counted against the quota.
func (h *handler) setPoster(w http.ResponseWriter, r *http.Request) {
	v, _, ok := h.ownedViewMeta(w, r)
	if !ok {
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, posterMaxBytes+1))
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig), err == nil && len(data) > posterMaxBytes:
		writeError(w, http.StatusRequestEntityTooLarge, "poster too large or empty")
		return
	case err != nil:
		// The body stopped arriving (a client that hung up mid-send): that
		// is the request failing, not the poster being refused, and saying
		// "too large" would send the caller looking for a smaller picture.
		writeError(w, http.StatusBadRequest, "reading the request body: "+err.Error())
		return
	}
	switch err := h.fs.SetPoster(v.ID, data); {
	case errors.Is(err, dropfs.ErrNotFound):
		writeError(w, http.StatusNotFound, "drop not found")
	case errors.Is(err, dropfs.ErrBadRequest):
		writeError(w, http.StatusRequestEntityTooLarge, "poster too large or empty")
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// posterForOwner serves the drop's stored preview to its authenticated
// owner: GET /api/drops/{id}/poster. Unlike the public card route below, a
// password on the drop does not withhold the image here: the caller has
// proven they own the drop, and this is the thumbnail their own app shows
// beside it. Cache-Control is private so no shared cache ever holds it.
func (h *handler) posterForOwner(w http.ResponseWriter, r *http.Request) {
	v, _, ok := h.ownedViewMeta(w, r)
	if !ok {
		return
	}
	data, err := h.fs.Poster(v.ID)
	if err != nil {
		writeErrorCode(w, http.StatusNotFound, "not-found", "drop has no poster")
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.Write(data)
}

// posterImage serves a drop's preview frame: GET /card/{id}/poster.jpg.
//
// The id is its own path segment because ServeMux wildcards must be whole
// segments, and the trailing .jpg is kept because some crawlers still sniff
// the extension before the Content-Type.
//
// Unauthenticated by necessity, since the unfurler bots that fetch og:image
// carry no cookies and no token. That is exactly why the gate below is a
// REFUSAL rather than a redirect: a protected drop, a note or an expired
// drop answers 404 and shows nothing. Anything else would put a frame of
// someone's video into chat providers' preview caches, which outlive deleting
// the drop.
func (h *handler) posterImage(w http.ResponseWriter, r *http.Request) {
	// visibleView is the canonical public gate: it already answers 404 for an
	// expired drop and for a suspended or expired OWNER, so a poster cannot
	// outlive the link it previews. The META read, for the reason thumbImage
	// takes it: the image is a sidecar, so no file list and no source walk is
	// needed to answer. visibleView rather than loadPublicView, because a
	// protected drop is REFUSED here rather than shown the password form.
	v, ok := h.visibleViewVia(r, h.viewMeta)
	if !ok || v.PasswordHash != "" {
		http.NotFound(w, r)
		return
	}
	data, err := h.fs.Poster(v.ID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Robots-Tag", "noindex")
	// Short, unlike the immutable static tiles: a replaced file should not
	// leave a stale frame on a CDN for a week.
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(data)
}
