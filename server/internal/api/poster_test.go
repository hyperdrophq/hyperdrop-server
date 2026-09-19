package api

import (
	"testing"

	"hyperdrop/server/internal/metadb"
)

func videoDrop(pw string) dropView {
	return dropView{
		Drop:  metadb.Drop{ID: "abc", PasswordHash: pw},
		Files: []fileView{{File: metadb.File{Path: "clip.mp4", Mime: "video/mp4"}}},
	}
}

// A protected drop must NEVER put a frame of its own video in a link preview.
// og:image is fetched by anonymous bots that carry no cookies and cannot be
// gated, and chat providers cache what they fetch, so one leak outlives
// deleting the drop.
func TestAProtectedDropNeverShowsAFrame(t *testing.T) {
	got := pickCardImage(videoDrop("$2a$hash"), true, true)
	if got == CardPoster {
		t.Fatal("a protected drop leaked a frame of its video into the card")
	}
	if got != CardVideoGeneric {
		t.Errorf("pickCardImage = %v, want CardVideoGeneric", got)
	}
	// …and the URL it resolves to is static, carrying no drop id at all.
	if p := got.path("abc"); p != "/card-video.png" {
		t.Errorf("path = %q, want the static tile", p)
	}
}

// Even with a poster stored and the drop otherwise ordinary, protection wins.
func TestProtectionOutranksAStoredPoster(t *testing.T) {
	for _, hasVideo := range []bool{true, false} {
		sh := videoDrop("$2a$hash")
		if !hasVideo {
			sh.Files = []fileView{{File: metadb.File{Path: "notes.pdf", Mime: "application/pdf"}}}
		}
		if got := pickCardImage(sh, hasVideo, true); got == CardPoster {
			t.Errorf("hasVideo=%v: protected drop chose the poster", hasVideo)
		}
	}
}

func TestAnOpenVideoWithAPosterShowsIt(t *testing.T) {
	got := pickCardImage(videoDrop(""), true, true)
	if got != CardPoster {
		t.Fatalf("pickCardImage = %v, want CardPoster", got)
	}
	if p := got.path("abc"); p != "/card/abc/poster.jpg" {
		t.Errorf("path = %q", p)
	}
}

// Before the poster lands (or if extraction failed) an open video still says
// it is a video rather than falling back to the plain brand tile.
func TestAnOpenVideoWithoutAPosterGetsThePlayTile(t *testing.T) {
	if got := pickCardImage(videoDrop(""), true, false); got != CardVideoGeneric {
		t.Errorf("pickCardImage = %v, want CardVideoGeneric", got)
	}
}

func TestNonVideoDropsKeepTheBrandImage(t *testing.T) {
	sh := dropView{Drop: metadb.Drop{ID: "abc"},
		Files: []fileView{{File: metadb.File{Path: "a.pdf", Mime: "application/pdf"}}}}
	if got := pickCardImage(sh, false, false); got != CardBrand {
		t.Errorf("pickCardImage = %v, want CardBrand", got)
	}
}

func TestDropHasVideoByMimeAndByExtension(t *testing.T) {
	cases := []struct {
		name string
		f    fileView
		want bool
	}{
		{"committed mp4", fileView{File: metadb.File{Path: "a.mp4", Mime: "video/mp4"}}, true},
		{"mime with parameters", fileView{File: metadb.File{Path: "a", Mime: "video/mp4; codecs=avc1"}}, true},
		// A pending manifest entry has only an extension guess, and an early
		// link previews before the bytes land: the card a chat app caches
		// first is the one it keeps.
		{"pending, no mime", fileView{File: metadb.File{Path: "a.mov", Pending: true}}, true},
		{"pending webm", fileView{File: metadb.File{Path: "a.webm", Pending: true}}, true},
		{"pdf", fileView{File: metadb.File{Path: "a.pdf", Mime: "application/pdf"}}, false},
		{"no extension", fileView{File: metadb.File{Path: "README", Mime: "text/plain"}}, false},
		{"video in the name only", fileView{File: metadb.File{Path: "video.txt", Mime: "text/plain"}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sh := dropView{Files: []fileView{c.f}}
			if got := dropHasVideo(sh); got != c.want {
				t.Errorf("dropHasVideo = %v, want %v", got, c.want)
			}
		})
	}
}
