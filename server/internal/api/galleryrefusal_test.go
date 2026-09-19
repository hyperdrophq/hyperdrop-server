package api

import (
	"testing"

	"hyperdrop/server/internal/store"
)

// The rule, stated directly on hand-built records so it does not depend on
// what the host's mime table happens to know. What a real server sniffs
// varies by box, which is the reason the rule reads the name as well.
func TestGalleryRefusalGatesOnlyWhatWouldBeTiled(t *testing.T) {
	file := func(path, mime string) store.FileEntry {
		return store.FileEntry{Path: path, Mime: mime}
	}
	for _, tc := range []struct {
		name  string
		files []store.FileEntry
		code  string
	}{
		{"photos a browser draws", []store.FileEntry{
			file("a.png", "image/png"), file("b.jpg", "image/jpeg")}, ""},
		{"a document beside them is listed, not tiled", []store.FileEntry{
			file("a.png", "image/png"), file("notes.pdf", "application/pdf")}, ""},
		{"an SVG is a document, whatever its type says", []store.FileEntry{
			file("a.png", "image/png"), file("logo.svg", "image/svg+xml")}, ""},
		{"a playable video", []store.FileEntry{file("clip.mp4", "video/mp4")}, ""},
		{"a container no browser plays", []store.FileEntry{
			file("clip.mov", "video/quicktime")}, "not-gallery-playable"},
		{"a HEIC the box knows", []store.FileEntry{
			file("IMG_1.heic", "image/heic")}, "not-gallery-playable"},
		// The box did not know the extension and sniffed the bytes as
		// nothing in particular. Read by MIME alone this is an ordinary file
		// and the gallery would list it; the name is what gives it away.
		{"a HEIC the box does not know", []store.FileEntry{
			file("IMG_1.heic", "application/octet-stream")}, "not-gallery-playable"},
		{"a MOV the box does not know", []store.FileEntry{
			file("clip.mov", "application/octet-stream")}, "not-gallery-playable"},
		// The mirror image: a name that says nothing, bytes that do.
		{"an extensionless photo", []store.FileEntry{file("IMG_1", "image/jpeg")}, ""},
		{"an extensionless raw", []store.FileEntry{file("IMG_1", "image/x-canon-cr2")},
			"not-gallery-playable"},
		{"nothing to show", nil, "no-pictures"},
		// A gallery with nothing to lay out is not a gallery.
		{"documents only", []store.FileEntry{file("notes.pdf", "application/pdf")},
			"no-pictures"},
		{"a website only", []store.FileEntry{
			file("index.html", "text/html"), file("style.css", "text/css")}, "no-pictures"},
	} {
		code, msg := legacyGalleryRefusal(store.Drop{Files: tc.files})
		if code != tc.code {
			t.Errorf("%s: code = %q (%s), want %q", tc.name, code, msg, tc.code)
		}
	}
}

func TestGalleryRefusalWaitsForAnUploadToFinish(t *testing.T) {
	sh := store.Drop{Files: []store.FileEntry{
		{Path: "a.png", Mime: "image/png"},
		{Path: "b.png", Pending: true},
	}}
	if code, _ := legacyGalleryRefusal(sh); code != "drop-incomplete" {
		t.Fatalf("code = %q, want drop-incomplete", code)
	}
}
