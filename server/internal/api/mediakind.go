package api

import (
	"path"
	"strings"
)

// The four buckets a gallery sorts its files into. Three of them are things a
// browser plays; the fourth is everything else, which the gallery lists
// rather than tiles.
const (
	kindPhoto = "photo"
	kindVideo = "video"
	kindAudio = "audio"
	kindFile  = "file"
)

// mediaKind classifies one stored file for the gallery.
//
// The MIME the store sniffed at commit answers first, because it describes
// what the browser will actually be handed. The extension is the fallback for
// a PENDING manifest entry, whose bytes have not landed yet, and for the
// container formats a bare Linux box's mime table does not know: heic, mov,
// mkv and their neighbours resolve to "" through mime.TypeByExtension there,
// which would put a phone's whole camera roll in the file list.
func mediaKind(mimeType, name string) string {
	switch mt, _, _ := strings.Cut(mimeType, ";"); strings.ToLower(strings.TrimSpace(mt)) {
	case "image/svg+xml":
		// An SVG is a document that happens to carry an image type: it is
		// sandboxed for the reason an uploaded page is, and a photo tile is
		// not where arbitrary vector content belongs.
		return kindFile
	case "":
		// Nothing sniffed. Fall through to the extension.
	default:
		if k := kindOfBaseType(strings.ToLower(strings.TrimSpace(mt))); k != "" {
			return k
		}
		return kindFile
	}
	ext := strings.ToLower(strings.TrimPrefix(path.Ext(path.Base(name)), "."))
	if ext == "" {
		return kindFile
	}
	switch {
	case photoExtensions[ext]:
		return kindPhoto
	case videoExtensions[ext]:
		return kindVideo
	case audioExtensions[ext]:
		return kindAudio
	}
	return kindFile
}

// kindOfBaseType maps a parameter-free lowercase media type to a bucket, or
// "" when it names none of the three.
func kindOfBaseType(mt string) string {
	switch {
	case strings.HasPrefix(mt, "image/"):
		return kindPhoto
	case strings.HasPrefix(mt, "video/"):
		return kindVideo
	case strings.HasPrefix(mt, "audio/"):
		return kindAudio
	}
	return ""
}

// The extension fallbacks. Deliberately generous on the photo side: a camera
// raw is a picture even though no browser opens one, and the app converts it
// to JPEG on the way into a media share, so what lands here IS viewable. A
// raw that reached the server untouched (a terminal share) tiles as a broken
// image, which still reads better than hiding it among the PDFs.
var (
	photoExtensions = set(
		"jpg", "jpeg", "jpe", "png", "gif", "webp", "avif", "bmp", "ico",
		"heic", "heif", "heics", "heifs", "tif", "tiff",
		"dng", "cr2", "cr3", "nef", "nrw", "arw", "srf", "sr2", "raf",
		"rw2", "orf", "pef", "raw", "3fr", "erf", "mos", "x3f",
	)
	videoExtensions = set(
		"mp4", "m4v", "mov", "qt", "mkv", "webm", "avi", "mpg", "mpeg",
		"m2ts", "mts", "ts", "wmv", "flv", "3gp", "3g2", "ogv",
	)
	audioExtensions = set(
		"mp3", "m4a", "m4b", "aac", "wav", "wave", "flac", "ogg", "oga",
		"opus", "aiff", "aif", "aifc", "wma", "amr", "caf", "ape", "wv",
	)
)

func set(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[it] = true
	}
	return m
}
