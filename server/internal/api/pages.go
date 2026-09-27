package api

import (
	"embed"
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
//go:embed pages/*.html
var pageFS embed.FS

// brandPartials are the pieces every page draws from: the light palette and
// the wordmark SVGs.
//
// Invoked as templates, not spliced as text. html/template escapes ACTIONS,
// not static text, so a define holding plain CSS renders byte-identically
// inside a <style> block; a misspelled {{template}} is an error on the first
// Execute, where a misspelled text marker would ship a literal comment and a
// page whose every var(--ink) resolves to nothing.
//
// Only the LIGHT palette is shared. The dark blocks genuinely differ per page
// (paper #161618 / #1C1C1E / #131315, ink #F2F2F7 / #F5F5F7); unifying them
// changes what already-published pages look like, which is a product decision
// rather than a refactor, so each page states its own and the difference is
// visible where it is chosen.
//
// Every page reaches "mark" through this one definition, so no page renders a
// flat rectangle where the others draw the gradient.
const brandPartials = `
{{define "brandTokens"}}--ink: #1D1D1F; --paper: #FFFFFF; --muted: #6E6E73; --hairline: #E5E5EA;
  --indigo: #6B52F2; --sky: #1CADF8;{{end}}
{{define "favicon"}}<link rel="icon" href="/favicon.ico" sizes="32x32"><link rel="icon" href="/icon.svg" type="image/svg+xml">{{end}}
{{define "mark"}}<svg class="mark" width="{{.}}" height="{{.}}" viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="g{{.}}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#6B52F2"/><stop offset="1" stop-color="#1CADF8"/></linearGradient></defs><rect width="64" height="64" rx="14" fill="url(#g{{.}})"/><path d="M32 14 L46 31 H38 V46 H26 V31 H18 Z" fill="#fff"/></svg>{{end}}
{{define "foldermark"}}<svg class="mark" width="{{.}}" height="{{.}}" viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="gdir{{.}}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#6B52F2"/><stop offset="1" stop-color="#1CADF8"/></linearGradient></defs><rect width="64" height="64" rx="14" fill="url(#gdir{{.}})"/><path d="M12 20 a3 3 0 0 1 3 -3 h11 l5 5 h18 a3 3 0 0 1 3 3 v19 a3 3 0 0 1 -3 3 H15 a3 3 0 0 1 -3 -3 Z" fill="#fff"/></svg>{{end}}
{{define "filemark"}}<svg class="mark" width="{{.}}" height="{{.}}" viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="gdoc{{.}}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#6B52F2"/><stop offset="1" stop-color="#1CADF8"/></linearGradient></defs><rect width="64" height="64" rx="14" fill="url(#gdoc{{.}})"/><path d="M22 14 h13 l9 9 v25 a3 3 0 0 1 -3 3 H22 a3 3 0 0 1 -3 -3 V17 a3 3 0 0 1 3 -3 Z" fill="#fff"/><path d="M35 14 l9 9 h-9 Z" fill="#6B52F2" fill-opacity=".45"/></svg>{{end}}`

// page builds one public page's template: the shared partials, then the page.
//
// The template keeps `name` rather than the file name, so every Execute call
// site reads as it did.
func page(name, file string) *template.Template {
	src, err := pageFS.ReadFile("pages/" + file)
	if err != nil {
		// A missing page is a build-time mistake: the file is embedded, so it
		// either shipped in the binary or the binary is wrong.
		panic("page " + file + ": " + err.Error())
	}
	t := template.Must(template.New(name).Parse(brandPartials))
	return template.Must(t.Parse(string(src)))
}

// renderPage writes one page response: the HTML content type, noindex (no
// page this server renders is meant for a search index), no-store when the
// page reports a state that changes under it, the status (0 for 200), and
// tmpl executed over data; a nil tmpl writes the headers alone, which is
// what a HEAD gets. An Execute failure is logged under the template's name.
func renderPage(w http.ResponseWriter, status int, noStore bool, tmpl *template.Template, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	noIndex(w)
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
