package api

import (
	"html/template"
	"net/http"
	"net/url"
	"path"
	"strings"

	"hyperdrop/server/internal/mimetype"
)

// The player page: what a browser shows for the View link of a share holding
// one video or audio file. The bytes are the file's own /view address, played
// by the browser's own controls, which keep full screen, AirPlay, casting and
// captions working; the page adds the name, Download, and words for a file
// that does not play. With scripts off it still plays.
var playerTmpl = page("player", "player.html")

type playerData struct {
	pageScript
	ID, Slug string
	Name     string
	Size     string
	// Bytes and CommittedMS name this version of the file: a replaced one
	// changes at least one of them. CommittedMS is 0 when no time is known.
	Bytes, CommittedMS int64
	// Client is the page's X-HyperDrop-Client (pageClient).
	Client string
	Audio  bool
	// Protected says the file origin admits the file by a cookie of its own,
	// which can lapse while the page's holds.
	Protected bool
	// Src and Down are the file's /view and /download addresses.
	Src, Down string
	// Again opens this page again, for a protected share by way of the
	// re-access route, which renews the file origin's cookie from the page's
	// or asks for the password.
	Again string
	OG    template.HTML
}

// playsInPage reports whether this request gets the player page for f, its
// share's only file: a browser opening the link in a tab, a type browsers
// play, and, for a live share, an owner connected to send it.
func (h *handler) playsInPage(r *http.Request, v shareView, f fileView) bool {
	return documentNavigation(r) && mimetype.PagePlayable(f.Mime) &&
		(!v.LiveShare || h.liveShareReg.Online(v.ID))
}

// playerPage writes the player page of f. It refuses every frame, which
// nothing in one is ever sent (playsInPage), and is never stored: the same
// address answers a redirect to whatever is not a browser's tab.
func (h *handler) playerPage(w http.ResponseWriter, r *http.Request, v shareView, f fileView) {
	file := v.ID + "/" + f.Slug
	d := &playerData{
		ID: v.ID, Slug: f.Slug, Client: h.pageClient(),
		Name: path.Base(f.Path), Size: humanSize(f.Size), Bytes: f.Size,
		Audio:     strings.HasPrefix(mimetype.BaseType(f.Mime), "audio/"),
		Protected: v.PasswordHash != "" || v.LinksOff(),
		Src:       h.payloadURL("/view/" + file),
		Down:      h.payloadURL("/download/" + file),
		Again:     "/share/" + v.ID,
	}
	if f.CommittedAt != nil {
		d.CommittedMS = f.CommittedAt.UnixMilli()
	}
	if d.Protected {
		d.Again = reaccessPrefix + url.PathEscape(v.ID) + "?next=" + d.Again
	}
	cv := v
	cv.Files = []fileView{f}
	d.OG = h.fileCard(r, cv, f).tags()
	h.renderPage(w, unframed, 0, true, playerTmpl, d)
}
