package api

import (
	"strings"

	"hyperdrop/server/internal/store"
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
// this leaves generous room while keeping a stray upload from filling a share
// directory with something no quota accounts for.
const posterMaxBytes = 4 << 20

// pickCardImage decides which image a share's card carries.
//
// The rule that matters most is the first one. **A protected share NEVER shows
// a frame of its own video**: the whole point of the password is that the
// content is not public, and og:image is fetched by anonymous bots that carry
// no cookies and cannot be gated. Worse, chat providers CACHE what they fetch,
// so a frame that leaked once outlives deleting the share. A protected video
// gets the generic play tile instead, which tells the recipient there is a
// video to unlock and nothing about what is in it.
//
// That tile does disclose one bit ("this protected share is a video"), which
// `protectedCard` otherwise withholds. Accepted deliberately: a link that
// unfurls as a blank card reads as broken, and knowing a locked thing is a
// video is not the secret the password protects.
func pickCardImage(sh store.Share, hasVideo, hasPoster bool) CardImage {
	if sh.PasswordHash != "" {
		if hasVideo {
			return CardVideoGeneric
		}
		return CardBrand
	}
	// A note is zero-knowledge and never has a poster to show.
	if sh.Kind == "note" {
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
// base. The poster is per share; the other two are static and identical
// everywhere, so they carry no share information at all.
func (c CardImage) path(shareID string) string {
	switch c {
	case CardPoster:
		return "/og/" + shareID + ".jpg"
	case CardVideoGeneric:
		return "/og-video.png"
	default:
		return "/og.png"
	}
}

// shareHasVideo reports whether any committed file in the share is a video,
// which is what makes the generic play tile the right fallback. Pending files
// count: an early link previews before the bytes land, and the card a chat app
// caches first is the one it keeps.
func shareHasVideo(sh store.Share) bool {
	for _, f := range sh.Files {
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
