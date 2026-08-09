// Link previews: the Open Graph cards chat apps show when a share link is
// pasted. Cards carry metadata only — a name, a type, a size — and never a
// byte of file content, so no crawler ever decodes an untrusted file and no
// unauthenticated endpoint serves one.
//
// Single-file links point at /view and /download, which return the file
// itself, so there is no HTML for a crawler to read. Requests whose
// User-Agent names a known link unfurler get the card instead of the bytes;
// everyone else is untouched. That also stops a bot fetch of a /download or
// /zip link from costing a full transfer or a zip build.
package api

import (
	"bytes"
	"html/template"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"log"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"

	"hyperdrop/server/internal/store"
)

// unfurlerUAs are substrings identifying link-preview crawlers, matched
// case-insensitively. The list rots as apps rename their bots, and that
// failure is deliberately mild: an unrecognized crawler gets exactly what it
// gets today — the raw response, no preview. It can never leak anything and
// never breaks a human's download.
//
// Spoofable, also deliberately: a forged bot User-Agent yields the card
// instead of the file, which is strictly less than the honest request would
// have returned.
var unfurlerUAs = []string{
	"telegrambot", "slackbot", "discordbot", "facebookexternalhit", "twitterbot",
	"whatsapp", "linkedinbot", "skypeuripreview", "iframely", "redditbot",
	"vkshare", "mastodon", "bluesky", "cardyb", "embedly", "pinterest",
	"google-pagerenderer", "applebot", "signal-desktop", "nuzzel", "quora link preview",
}

func isUnfurler(ua string) bool {
	ua = strings.ToLower(ua)
	for _, bot := range unfurlerUAs {
		if strings.Contains(ua, bot) {
			return true
		}
	}
	return false
}

// ogCard is everything a preview shows. Nothing here may be transient:
// preview caches freeze whatever they see first, so a card reading
// "uploading… 40%" would read that forever.
type ogCard struct {
	Title       string
	Description string
	URL         string
	Image       string
	// Video, when set, makes the card a PLAYABLE one: chat apps that support
	// og:video fetch this URL and play the clip inline instead of showing a
	// still card. It is the file's own /view link.
	//
	// This is the one place a preview hands over file CONTENT rather than
	// metadata, so it is deliberately narrow: see videoCardFields for every
	// condition, and docs/previews.md for the trade-off. The
	// unfurler downloads the whole clip and caches a copy that outlives
	// deleting the share.
	Video       string
	VideoType   string
	VideoWidth  int
	VideoHeight int
}

// HasVideo drives the template: og:type and the player tags only appear for
// a card that really has a playable video. Exported because html/template
// can only call exported methods.
func (c ogCard) HasVideo() bool { return c.Video != "" }

// ogMediaParam marks a fetch as the card's own video request, so the
// unfurler branch hands over the bytes instead of the HTML card it would
// otherwise answer its own og:video URL with (see serveFile).
const ogMediaParam = "ogmedia"

// ogVideoMaxBytes caps what we advertise as inline-playable. Chat apps refuse
// to inline anything much larger anyway (Telegram's preview fetch gives up in
// this range), so past it the card would cost a full upload of the file for a
// preview that still falls back to the static image. Screen recordings out of
// HyperDrop's own encoder land far below it.
const ogVideoMaxBytes = 20 << 20

// videoCardFields decides whether a file may be advertised as a playable
// video, and returns the tag values when it may. Every condition exists for a
// reason a comment can name:
//
//   - MP4 only: it is the container/codec combination every unfurler and
//     browser plays, and the only one our own encoder produces. A raw .mov
//     shared from Finder would be fetched and then fail to play.
//   - committed only: a pending (early-link) file's /view serves a waiting
//     page. Preview caches freeze whatever they see first, so advertising a
//     video that isn't there yet would cache "broken" forever.
//   - size-capped: see ogVideoMaxBytes.
//
// Password-protected shares never reach here — they get protectedCard, whose
// whole point is revealing nothing.
func videoCardFields(f store.FileEntry, filePath string) (mime string, info mp4Info, ok bool) {
	mt, _, _ := strings.Cut(f.Mime, ";")
	if strings.TrimSpace(mt) != "video/mp4" || f.Pending || f.Size <= 0 || f.Size > ogVideoMaxBytes {
		return "", mp4Info{}, false
	}
	return "video/mp4", readMP4Info(filePath), true
}

const cardFooter = "Shared via HyperDrop"

// ogTagsTmpl renders the meta tags shared by the standalone card page and
// every public HTML page. noindex rides along: capability URLs are
// unguessable, but a leaked link that gets *indexed* is permanent in a way
// an unguessable one is not.
var ogTagsTmpl = template.Must(template.New("ogtags").Parse(
	`<meta name="robots" content="noindex">
<meta property="og:type" content="{{if .HasVideo}}video.other{{else}}website{{end}}">
<meta property="og:site_name" content="HyperDrop">
<meta property="og:title" content="{{.Title}}">
<meta property="og:description" content="{{.Description}}">
<meta property="og:url" content="{{.URL}}">
<meta property="og:image" content="{{.Image}}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
{{- if .HasVideo}}
<meta property="og:video" content="{{.Video}}">
<meta property="og:video:secure_url" content="{{.Video}}">
<meta property="og:video:type" content="{{.VideoType}}">
{{- if .VideoWidth}}
<meta property="og:video:width" content="{{.VideoWidth}}">
<meta property="og:video:height" content="{{.VideoHeight}}">
{{- end}}
{{- end}}
<meta name="twitter:card" content="summary">
<meta name="twitter:title" content="{{.Title}}">
<meta name="twitter:description" content="{{.Description}}">
<meta name="twitter:image" content="{{.Image}}">`))

// tags renders the card as meta tags for embedding in a page head. The
// result is template.HTML because the values are escaped here, once.
func (c ogCard) tags() template.HTML {
	var buf bytes.Buffer
	if err := ogTagsTmpl.Execute(&buf, c); err != nil {
		log.Printf("og tags: %v", err)
		return ""
	}
	return template.HTML(buf.String())
}

// cardTmpl is the standalone page served in place of file bytes. Crawlers
// read only the head; the body exists for the rare human who arrives with a
// spoofed User-Agent and would otherwise get a blank page.
var cardTmpl = template.Must(template.New("card").Parse(`<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} — HyperDrop</title>
{{.Tags}}
</head>
<body>
<h1>{{.Title}}</h1>
<p>{{.Description}}</p>
<p><a href="{{.URL}}">Open in HyperDrop</a></p>
</body>
</html>`))

// canonicalBase is the server's own public origin: the configured custom
// domain, else the public IP, else — plain-HTTP LAN mode, where the server
// has no canonical identity — the request Host. Preferring the server's own
// identity keeps the attacker-controlled Host header out of links we mint.
func (h *handler) canonicalBase(r *http.Request) string {
	if h.dom != nil {
		if d := h.dom.Current(); d != "" {
			return "https://" + d
		}
		if h.dom.IP != "" {
			return "https://" + h.dom.IP
		}
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (h *handler) newCard(r *http.Request, title, desc, urlPath string) ogCard {
	base := h.canonicalBase(r)
	return ogCard{Title: title, Description: desc, URL: base + urlPath, Image: base + "/card.png"}
}

// withImage picks the card picture for a share: a real frame when there is one
// and the share is open, a generic play tile when it is video, the brand mark
// otherwise. See pickCardImage for why a protected share never gets a frame.
func (h *handler) withImage(c ogCard, r *http.Request, sh store.Share) ogCard {
	img := pickCardImage(sh, shareHasVideo(sh), h.st.HasPoster(sh.ID))
	c.Image = h.canonicalBase(r) + img.path(sh.ID)
	return c
}

// renderCard writes the standalone card page in place of a file or zip.
func (h *handler) renderCard(w http.ResponseWriter, c ogCard) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := cardTmpl.Execute(w, map[string]any{
		"Title": c.Title, "Description": c.Description, "URL": c.URL, "Tags": c.tags(),
	}); err != nil {
		log.Printf("preview card: %v", err)
	}
}

// fileCard describes one file: its name, what kind of thing it is, and how
// big. Pending (declared-but-not-uploaded) files use their manifest size, so
// an early link previews correctly from the moment it is created.
func (h *handler) fileCard(r *http.Request, sh store.Share, f store.FileEntry) ogCard {
	name := path.Base(f.Path)
	view := "/view/" + sh.ID + "/" + f.Slug
	card := h.withImage(
		h.newCard(r, name, typeLabel(f.Mime, f.Path)+" · "+humanSize(f.Size)+" · "+cardFooter, view),
		r, sh)
	// A live share has no local blob to read a frame or duration from, and
	// og:video would hand an anonymous bot a URL that pulls real bytes off
	// the sharer's own uplink and caches them: the same job-creation an
	// unfurler must never cause anywhere else. store.Store.FilePath does not
	// check that the share exists on disk (it only validates the id and path
	// shape), so a live share's id passes it and a nonexistent path would
	// otherwise be handed to mp4meta for nothing. The static tile stands in,
	// exactly as it does for an oversized or still-pending video.
	if sh.Live {
		return card
	}
	// An MP4 gets a playable card: the clip plays inside the chat message
	// instead of a static tile. The duration goes in the description whether
	// or not the video qualifies for inline play — it is header metadata, the
	// same class of fact as the size.
	filePath, err := h.st.FilePath(sh.ID, f.Path)
	if err != nil {
		return card
	}
	mime, info, ok := videoCardFields(f, filePath)
	if info.Duration > 0 {
		card.Description = typeLabel(f.Mime, f.Path) + " · " + humanDuration(info.Duration) +
			" · " + humanSize(f.Size) + " · " + cardFooter
	}
	if !ok {
		return card
	}
	card.Video = card.URL + "?" + ogMediaParam + "=1"
	card.VideoType = mime
	card.VideoWidth, card.VideoHeight = info.Width, info.Height
	return card
}

// humanDuration renders a clip length the way a player does: "0:23", "4:07",
// "1:02:11".
func humanDuration(seconds int) string {
	if seconds < 0 {
		seconds = 0
	}
	h, m, s := seconds/3600, (seconds%3600)/60, seconds%60
	if h > 0 {
		return strconv.Itoa(h) + ":" + twoDigits(m) + ":" + twoDigits(s)
	}
	return strconv.Itoa(m) + ":" + twoDigits(s)
}

func twoDigits(n int) string {
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

// shareCard describes a whole share — the card for a folder listing or a
// zip link.
func (h *handler) shareCard(r *http.Request, sh store.Share) ogCard {
	var total int64
	for _, f := range sh.Files {
		total += f.Size
	}
	count := strconv.Itoa(len(sh.Files)) + " file"
	if len(sh.Files) != 1 {
		count += "s"
	}
	title := sh.Name
	if title == "" {
		title = count
	}
	return h.withImage(h.newCard(r, title, count+" · "+humanSize(total)+" · "+cardFooter, "/share/"+sh.ID),
		r, sh)
}

// protectedCard is what a password-protected share reveals: that it exists
// and needs a password. The name stays behind the password, where the
// sharer put it.
func (h *handler) protectedCard(r *http.Request, id string) ogCard {
	card := h.newCard(r, "Password-protected", cardFooter, "/share/"+id)
	// A locked VIDEO gets the generic play tile, so the link unfurls as
	// something rather than a blank card. Never a real frame: pickCardImage
	// refuses one for a protected share, and this reads the share only to
	// learn whether it holds video at all.
	if sh, err := h.st.Get(id); err == nil {
		img := pickCardImage(sh, shareHasVideo(sh), h.st.HasPoster(sh.ID))
		card.Image = h.canonicalBase(r) + img.path(sh.ID)
	}
	return card
}

// noteCard is deliberately as blank as the protected one. A note's contents
// are zero-knowledge, but its NAME is plaintext on the server — and a note
// is private by nature.
func (h *handler) noteCard(r *http.Request, id string) ogCard {
	return h.newCard(r, "Secure note", cardFooter, "/share/"+id)
}

// typeLabel names a file's kind for a card: its extension when it has a
// usable one ("PDF", "MP4"), else a class from the MIME type, else "File".
func typeLabel(mimeType, name string) string {
	if ext := strings.TrimPrefix(path.Ext(name), "."); ext != "" && len(ext) <= 5 {
		if isAlnum(ext) {
			return strings.ToUpper(ext)
		}
	}
	mt, _, _ := strings.Cut(mimeType, ";")
	switch mt = strings.TrimSpace(mt); {
	case strings.HasPrefix(mt, "image/"):
		return "Image"
	case strings.HasPrefix(mt, "video/"):
		return "Video"
	case strings.HasPrefix(mt, "audio/"):
		return "Audio"
	case strings.HasPrefix(mt, "text/"):
		return "Text"
	}
	return "File"
}

func isAlnum(s string) bool {
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// noIndex marks a public route as not for search engines.
func noIndex(w http.ResponseWriter) { w.Header().Set("X-Robots-Tag", "noindex") }

// ogImage serves the card image: one static picture, identical on every
// server and for every share, so it carries no share information and is safe
// to serve unauthenticated.
func (h *handler) ogImage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
	w.Write(ogPNG())
}

// ogPNG draws the card image once, on first use: the brand gradient with the
// white HyperDrop mark centred. Drawn rather than embedded as a binary blob
// — it is pure geometry (the same path as the inline SVG logo, scaled), and
// a reviewable diff beats an opaque PNG in git. No text, so no font.
var ogPNG = sync.OnceValue(func() []byte {
	const w, h = 1200, 630
	// The mark in the 64-unit viewBox of the inline SVG logo: an arrow —
	// triangle head over a rectangular stem.
	const scale, cx, cy = 9.0, 600.0, 315.0
	at := func(x, y float64) (float64, float64) {
		return cx + (x-32)*scale, cy + (y-30)*scale
	}
	ax, ay := at(32, 14)
	bx, by := at(46, 31)
	cx3, cy3 := at(18, 31)
	rx0, ry0 := at(26, 31)
	rx1, ry1 := at(38, 46)
	inMark := func(x, y float64) bool {
		if x >= rx0 && x <= rx1 && y >= ry0 && y <= ry1 {
			return true
		}
		return inTriangle(x, y, ax, ay, bx, by, cx3, cy3)
	}

	top := [3]float64{0x6B, 0x52, 0xF2} // indigo
	bot := [3]float64{0x1C, 0xAD, 0xF8} // sky
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		t := float64(y) / float64(h-1)
		var bg [3]float64
		for i := range bg {
			bg[i] = top[i] + (bot[i]-top[i])*t
		}
		for x := 0; x < w; x++ {
			// 3x3 supersample so the arrow's diagonals aren't jagged.
			hits := 0
			for sy := 0; sy < 3; sy++ {
				for sx := 0; sx < 3; sx++ {
					px := float64(x) + (float64(sx)+0.5)/3
					py := float64(y) + (float64(sy)+0.5)/3
					if inMark(px, py) {
						hits++
					}
				}
			}
			cov := float64(hits) / 9
			var px [3]uint8
			for i := range px {
				px[i] = uint8(bg[i] + (255-bg[i])*cov + 0.5)
			}
			img.SetRGBA(x, y, color.RGBA{px[0], px[1], px[2], 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		log.Printf("og image: %v", err)
	}
	return buf.Bytes()
})

// inTriangle reports whether (px,py) lies inside the triangle abc, using the
// sign of the three edge cross-products.
func inTriangle(px, py, ax, ay, bx, by, cx, cy float64) bool {
	edge := func(x0, y0, x1, y1 float64) float64 {
		return (px-x0)*(y1-y0) - (py-y0)*(x1-x0)
	}
	d1, d2, d3 := edge(ax, ay, bx, by), edge(bx, by, cx, cy), edge(cx, cy, ax, ay)
	neg := d1 < 0 || d2 < 0 || d3 < 0
	pos := d1 > 0 || d2 > 0 || d3 > 0
	return !(neg && pos)
}

// ogVideoImage serves the generic video tile: the brand card with a play
// button over it. Static and identical for every share, like /card.png, so it
// carries no share information and is safe to serve unauthenticated.
//
// It exists for PROTECTED video shares, which must never expose a real frame
// (see pickCardImage), and for open ones whose poster has not landed yet.
func (h *handler) ogVideoImage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
	w.Write(ogVideoPNG())
}

// ogVideoPNG is ogPNG with a play triangle in a translucent disc, drawn the
// same way and for the same reason: pure geometry beats an opaque binary blob
// in git, and it needs no font.
var ogVideoPNG = sync.OnceValue(func() []byte {
	base := ogPNG()
	img, err := png.Decode(bytes.NewReader(base))
	if err != nil {
		return base
	}
	b := img.Bounds()
	dst := image.NewRGBA(b)
	draw.Draw(dst, b, img, b.Min, draw.Src)

	cx, cy := float64(b.Dx())/2, float64(b.Dy())/2
	const rOuter = 132.0
	white := color.RGBA{255, 255, 255, 255}
	disc := color.RGBA{0, 0, 0, 110}
	// Triangle pointing right, centred on the disc and optically balanced by
	// nudging it off the geometric centre.
	tri := [3][2]float64{{cx - 40, cy - 58}, {cx - 40, cy + 58}, {cx + 62, cy}}
	inTriangle := func(x, y float64) bool {
		sign := func(a, b, c [2]float64) float64 {
			return (a[0]-c[0])*(b[1]-c[1]) - (b[0]-c[0])*(a[1]-c[1])
		}
		p := [2]float64{x, y}
		d1, d2, d3 := sign(p, tri[0], tri[1]), sign(p, tri[1], tri[2]), sign(p, tri[2], tri[0])
		hasNeg := d1 < 0 || d2 < 0 || d3 < 0
		hasPos := d1 > 0 || d2 > 0 || d3 > 0
		return !(hasNeg && hasPos)
	}
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			fx, fy := float64(x)+0.5, float64(y)+0.5
			dx, dy := fx-cx, fy-cy
			if dx*dx+dy*dy > rOuter*rOuter {
				continue
			}
			if inTriangle(fx, fy) {
				dst.Set(x, y, white)
			} else {
				dst.Set(x, y, blend(dst.RGBAAt(x, y), disc))
			}
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, dst); err != nil {
		return base
	}
	return out.Bytes()
})

// blend puts src over dst (src alpha only; both are opaque-background here).
func blend(dst color.RGBA, src color.RGBA) color.RGBA {
	a := float64(src.A) / 255
	mix := func(s, d uint8) uint8 { return uint8(float64(s)*a + float64(d)*(1-a)) }
	return color.RGBA{mix(src.R, dst.R), mix(src.G, dst.G), mix(src.B, dst.B), 255}
}
