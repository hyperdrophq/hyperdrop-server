package api

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"errors"
	"html/template"
	"log"
	"net/http"
)

// The public pages: HTML in .html files rather than in Go raw string literals,
// because a Go raw string cannot hold a backtick and a page's script may use
// template literals.
//
// Each page is one self-contained document with inline CSS, inline vanilla
// JS and inline SVG, requesting nothing from a THIRD PARTY: a public page
// that fetched a stylesheet would tell somebody else who opened which link.
// The one request a page does make is for this server's own tab icon, at a
// path carrying no share id, so it reaches only the operator who served the
// page already.
//
//go:embed pages/*.html pages/playpos.js
var pageFS embed.FS

// brandPartials are the pieces every page draws from: the light palette, the
// dark accent and the wordmark SVGs.
//
// Invoked as templates, not spliced as text. html/template escapes ACTIONS,
// not static text, so a define holding plain CSS renders byte-identically
// inside a <style> block; a misspelled {{template}} is an error on the first
// Execute, where a misspelled text marker would ship a literal comment and a
// page whose every var(--ink) resolves to nothing.
//
// The light palette and the dark ACCENT are shared. The rest of each dark
// block genuinely differs per page (paper #161618 / #1C1C1E / #131315, ink
// #F2F2F7 / #F5F5F7); unifying them changes what published pages look like,
// which is a product decision rather than a refactor, so each page states its
// own and the difference is visible where it is chosen.
//
// The pages are black and white. The accent is ink: #1D1D1F under white text
// in light mode, #F2F2F2 under #111111 text in dark mode ("brandTokensDark",
// which the dark block of each page built on these tokens asks for; join,
// notfound and password state the same colours as their own literals), and
// --on-accent is the text colour
// on it. Every page reaches "mark" through this one definition, so every page
// draws the same icon: website/icon.svg's tile and glyph. The folder and file
// marks are grey kind tiles: the grey on a 15% wash of it.
const brandPartials = `
{{define "brandTokens"}}--ink: #1D1D1F; --paper: #FFFFFF; --muted: #6E6E73; --hairline: #E5E5EA;
  --accent: #1D1D1F; --on-accent: #FFFFFF; --accent-hover: #3A3A3C;{{end}}
{{define "brandTokensDark"}}--accent: #F2F2F2; --on-accent: #111111; --accent-hover: #FFFFFF;{{end}}
{{define "favicon"}}<link rel="icon" href="/favicon.ico" sizes="32x32"><link rel="icon" href="/icon.svg" type="image/svg+xml"><link rel="apple-touch-icon" sizes="512x512" href="/apple-touch-icon.png">{{end}}
{{define "mark"}}<svg class="mark" width="{{.}}" height="{{.}}" viewBox="0 0 640 640" aria-hidden="true"><rect x="8" y="8" width="624" height="624" rx="140" fill="#fff" stroke="#E5E5EA" stroke-width="16"/><path fill="#1d1d1f" d="M416.82 187.3L510.1 187.3L566.7 274.18L416.5 452.7L291.87 452.7L318.01 421.52L401.98 421.52L527.95 271.81L493.2 218.48L431.4 218.48L364.46 298.68L254.51 298.68L280.93 267.5L349.87 267.5Z"/><path fill="#1d1d1f" d="M223.5 187.3L348.13 187.3L322.06 218.48L238.02 218.48L112.05 368.19L146.8 421.52L208.6 421.52L275.54 341.32L385.38 341.32L359.11 372.5L290.13 372.5L223.18 452.7L129.9 452.7L73.3 365.82Z"/></svg>{{end}}
{{define "foldermark"}}<svg class="mark mark-folder" width="{{.}}" height="{{.}}" viewBox="0 0 64 64" aria-hidden="true"><rect width="64" height="64" rx="14" fill="#8E8E93" fill-opacity=".15"/><path d="M14 22 a3 3 0 0 1 3 -3 h9 l4 4 h17 a3 3 0 0 1 3 3 v16 a3 3 0 0 1 -3 3 H17 a3 3 0 0 1 -3 -3 Z" fill="#8E8E93"/></svg>{{end}}
{{define "filemark"}}<svg class="mark mark-file" width="{{.}}" height="{{.}}" viewBox="0 0 64 64" aria-hidden="true"><rect width="64" height="64" rx="14" fill="#8E8E93" fill-opacity=".15"/><path d="M24 16 h11 l8 8 v22 a3 3 0 0 1 -3 3 H24 a3 3 0 0 1 -3 -3 V19 a3 3 0 0 1 3 -3 Z" fill="none" stroke="#8E8E93" stroke-width="3" stroke-linejoin="round"/><path d="M35 16 v8 h8" fill="none" stroke="#8E8E93" stroke-width="3" stroke-linejoin="round"/></svg>{{end}}`

// playposPartials are what the player page and the gallery share to go on where
// a person stopped: the script (pages/playpos.js) and the look of its line.
// The script is a file of its own so the web client's tests can run it.
var playposPartials = `{{define "playpos"}}` + mustReadPage("playpos.js") + `{{end}}
{{define "resumedStyle"}}.resumed { position: absolute; left: 50%; transform: translateX(-50%); z-index: 4; white-space: nowrap;
    padding: .45rem .9rem; border-radius: 999px; font-size: .85rem; color: #fff; background: rgba(0,0,0,.72); }
  .resumed button { all: unset; cursor: pointer; text-decoration: underline; text-underline-offset: 2px; }
  .resumed button:focus-visible { outline: 2px solid #fff; outline-offset: 2px; border-radius: 3px; }{{end}}`

// pageClient is the X-HyperDrop-Client a page of ours names itself by when it
// asks for the place of the account this browser is signed in to: the web
// client's, whose session cookie is taken from nothing else, at this server's
// own version.
func (h *handler) pageClient() string { return h.version + " web" }

// mustReadPage reads an embedded page file. A missing one is a build-time
// mistake: the file either shipped in the binary or the binary is wrong.
func mustReadPage(file string) string {
	src, err := pageFS.ReadFile("pages/" + file)
	if err != nil {
		panic("page " + file + ": " + err.Error())
	}
	return string(src)
}

// page builds one public page's template: the shared partials, then the page.
//
// The template keeps `name` rather than the file name, so every Execute call
// site reads as it did.
func page(name, file string) *template.Template {
	t := template.Must(template.New(name).Parse(brandPartials))
	t = template.Must(t.Parse(playposPartials))
	return template.Must(t.Parse(mustReadPage(file)))
}

// pageFraming says whether a page of ours may be shown inside another site's
// frame.
type pageFraming bool

const (
	// framable is every page an owner may put in an <iframe> on their own
	// site: a listing, a gallery, a Receive Inbox, and the pages those reach.
	framable pageFraming = true
	// unframed is a page worth clickjacking: the password form, which takes
	// a password, and the join page, which shows a sign-in. Each refuses
	// every frame.
	unframed pageFraming = false
)

// pageScript is embedded by the data of every page that runs inline script.
// renderPage fills Nonce, and the page's <script nonce="{{.Nonce}}"> is then
// the one script its policy lets run.
type pageScript struct {
	Nonce string
}

func (p *pageScript) setScriptNonce(n string) { p.Nonce = n }

// scriptedPage is the data of a page that runs inline script: a pointer to a
// struct embedding pageScript.
type scriptedPage interface {
	setScriptNonce(string)
}

// newScriptNonce mints the nonce of one response: 128 random bits in hex,
// which an HTML attribute carries without escaping.
func newScriptNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// pageCSP is the Content-Security-Policy of every page this server renders.
//
// Everything is refused (default-src 'none') and each kind of content a
// page loads is named:
//
//   - Script runs only from an inline block carrying this response's nonce.
//     A page whose data is no scriptedPage has nonce "" and runs none, so
//     markup that reached a page through an escaping mistake does not run.
//   - Style is the pages' own inline <style> and the style attributes the
//     gallery writes on its tiles, hence 'unsafe-inline'.
//   - Pictures and media are the icons, thumbnails and files this server
//     serves. A gallery on the app origin names them by path and
//     originRouter's 308 carries each to files.<domain>, so both origins are
//     listed: a browser checks a redirect's target against the policy too.
//   - A page's script talks only to the origin that served it: the waiting
//     page's status poll and the Receive Inbox upload.
//   - No <base> (base-uri), and forms post only to this server. The one
//     form, the password form, renders on either origin and always posts to
//     the app origin (passwordFormAction). The unlock's 303 and the
//     redirects after it can end on files.<domain>: a single-file share's
//     /share/{id} goes on to its /view, which originRouter's 308 carries
//     there. Chrome checks form-action on every hop of that chain and
//     refuses the submit when one leaves the list, so both origins are
//     named whichever one the form rendered on.
//
// Without the split there is one origin, 'self'.
//
// A model page alone also frames the model viewer and reads the model from the
// file origin (modelpage.go).
func pageCSP(o Origins, f pageFraming, nonce string, model bool) string {
	served := "'self'"
	if o.Split() {
		served += " https://" + o.App + " https://" + o.File
	}
	csp := "default-src 'none'"
	if nonce != "" {
		csp += "; script-src 'nonce-" + nonce + "'"
	}
	csp += "; style-src 'unsafe-inline'; img-src " + served + "; media-src " + served +
		"; connect-src 'self'"
	if model {
		if o.Split() {
			csp += " https://" + o.File
		}
		// Holds the viewer's frame to this origin: another site that frames
		// this page cannot lead that frame to a page of its own and be handed
		// the model's bytes.
		csp += "; frame-src 'self'"
	}
	csp += "; base-uri 'none'; form-action " + served
	if f == unframed {
		csp += "; frame-ancestors 'none'"
	}
	return csp
}

// renderPage writes one page response: the HTML content type, noindex (no
// page this server renders is meant for a search index), the page policy
// (pageCSP; an unframed page also sends X-Frame-Options for a browser that
// predates frame-ancestors), no-store when the page reports a state that
// changes under it, the status (0 for 200), and tmpl executed over data; a
// nil tmpl writes the headers alone, which is what a HEAD gets. An Execute
// failure is logged under the template's name.
//
// The policy replaces any Content-Security-Policy already on the response:
// a page of ours rendered where a file would have been served (the password
// form or the 404 in place of a /view) is our page, not the upload.
func (h *handler) renderPage(w http.ResponseWriter, f pageFraming, status int, noStore bool, tmpl *template.Template, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	noIndex(w)
	_, model := data.(*modelData)
	nonce := ""
	if p, ok := data.(scriptedPage); ok {
		nonce = newScriptNonce()
		p.setScriptNonce(nonce)
	}
	w.Header().Set("Content-Security-Policy", pageCSP(h.origins(), f, nonce, model))
	if f == unframed {
		w.Header().Set("X-Frame-Options", "DENY")
	}
	if noStore {
		w.Header().Set("Cache-Control", "no-store")
	}
	if status != 0 {
		w.WriteHeader(status)
	}
	if tmpl == nil {
		return
	}
	if err := tmpl.Execute(w, data); err != nil && !errors.Is(err, http.ErrBodyNotAllowed) {
		log.Printf("%s page: %v", tmpl.Name(), err)
	}
}
