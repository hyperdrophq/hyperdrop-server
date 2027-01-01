package api

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"html/template"
	"net/http"
	"net/url"
	"path"
	"strings"

	"hyperdrop/server/internal/mimetype"
)

// The model page: a 3D model (mimetype.IsModel) in a viewer the visitor turns
// and zooms. It is what a browser gets for the View link of a share holding
// one model, and what a model's row in a file list opens (?model=<slug>).
//
// Three documents take part. This page, on the app origin, reads the file's
// own /view address and hands the bytes to the viewer in a frame. The viewer
// (modelviewer.html) parses what a stranger uploaded, so its frame is
// sandboxed into an opaque origin: it reaches no cookie, no page and no
// network, and is told no name and no address.
var modelTmpl = page("model", "model.html")

// modelViewer is platforms/model-viewer/assets/model.html, the viewer every
// HyperDrop app carries, byte for byte (TestTheIconMatchesTheSiteCopy). The
// server is its own Go module and cannot embed across the repository.
//
//go:embed modelviewer.html
var modelViewer []byte

var modelViewerStamp = func() string {
	sum := sha256.Sum256(modelViewer)
	return hex.EncodeToString(sum[:8])
}()

// modelMaxBytes is the largest model the page opens: the parsed model takes
// several times the file's size of the visitor's memory. A larger one is
// offered as a download.
const modelMaxBytes = 48 << 20

// serveModelViewer answers GET /model-viewer: a static document that never
// varies by share, viewer or origin. The sandbox holds for a direct visit as
// it does in the page's frame; what the document may load is its own <meta>
// policy.
func serveModelViewer(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	noIndex(w)
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "sandbox allow-scripts")
	// The page names the version it wants (?v=), so a new viewer is a new
	// address.
	h.Set("Cache-Control", "public, max-age=604800")
	_, _ = w.Write(modelViewer)
}

type modelData struct {
	pageScript
	Name string
	Size string
	// Bytes is the size the progress counts towards, Max the most the page
	// reads.
	Bytes, Max int64
	TooLarge   bool
	// Format is the extension the viewer picks its reader by.
	Format string
	// Viewer, Src and Down are the viewer's, the file's /view and its
	// /download addresses.
	Viewer, Src, Down string
	// List is the folder of the share's file list that holds the file, "" on
	// the page of a share's only file.
	List string
	// Protected says the file origin admits the file by a cookie of its own,
	// which can lapse while the page's holds. Again opens this page again,
	// for a protected share by way of the re-access route, which renews that
	// cookie or asks for the password.
	Protected bool
	Again     string
	OG        template.HTML
}

// modelShows reports whether f opens on the model page: a format the viewer
// reads, and, for a live share, an owner connected to send it. Without one the
// file's own address says that the owner is offline.
func (h *handler) modelShows(v shareView, f fileView) bool {
	return !f.Pending && mimetype.IsModel(f.Path) && (!v.LiveShare || h.liveShareReg.Online(v.ID))
}

// modelFormat is a model's extension as the viewer names it: "stl".
func modelFormat(name string) string {
	return strings.ToLower(strings.TrimPrefix(path.Ext(name), "."))
}

func modelAddress(id, slug string) string {
	return "/share/" + id + "?" + url.Values{"model": {slug}}.Encode()
}

// modelHref is the address of f's model page in a share of several files.
func modelHref(id string, f fileView) string { return modelAddress(id, f.Slug) }

// modelFilePage answers /share/{id}?model=<slug>: the model page of that file,
// the file itself while the page has nothing to show it with (an offline live
// share, a file renamed to another type), and a 404 for a slug the share does
// not hold. Unlike a share's own link this address was made for a browser, so
// it asks for no Fetch Metadata, which a browser omits on plain http.
func (h *handler) modelFilePage(w http.ResponseWriter, r *http.Request, p *publicShare, slug string, opened func()) {
	v := p.v
	// A live share's files live in the page's own copy, not in its view.
	held := v
	if v.LiveShare {
		held.Files = p.mem
	}
	files, err := h.lookupFor(held)
	if err != nil {
		h.pageError(w, err)
		return
	}
	f, ok := files.bySlug(slug)
	if !ok {
		h.notFoundPage(w, r)
		return
	}
	opened()
	if !h.modelShows(v, f) {
		http.Redirect(w, r, h.payloadURL(viewURL(v, f)), http.StatusFound)
		return
	}
	h.modelPage(w, r, v, f, true)
}

// modelPage writes the model page of f. fromList says it is one file of a
// list. The page may be framed, since the list it opens from may be.
func (h *handler) modelPage(w http.ResponseWriter, r *http.Request, v shareView, f fileView, fromList bool) {
	file := v.ID + "/" + f.Slug
	d := &modelData{
		Name: path.Base(f.Path), Size: humanSize(f.Size),
		Bytes: f.Size, Max: modelMaxBytes, TooLarge: f.Size > modelMaxBytes,
		Format:    modelFormat(f.Path),
		Viewer:    "/model-viewer?v=" + modelViewerStamp,
		Src:       h.payloadURL("/view/" + file),
		Down:      h.payloadURL("/download/" + file),
		Protected: v.PasswordHash != "" || v.LinksOff(),
		Again:     "/share/" + v.ID,
	}
	if fromList {
		dir := path.Dir(f.Path)
		if dir == "." {
			dir = ""
		}
		d.List = folderHref(v.ID, dir, v.Media || v.Entry != "")
		d.Again = modelHref(v.ID, f)
	}
	if d.Protected {
		d.Again = reaccessPrefix + url.PathEscape(v.ID) + "?" + url.Values{"next": {d.Again}}.Encode()
	}
	cv := v
	cv.Files = []fileView{f}
	d.OG = h.fileCard(r, cv, f).tags()
	h.renderPage(w, framable, 0, true, modelTmpl, d)
}

// askedByAppPage reports whether a page of this server's app origin asked for
// the request, by the Origin its browser names. It is never so without the
// split, where an uploaded page could share the origin.
func (h *handler) askedByAppPage(r *http.Request) bool {
	o := h.origins()
	return o.Split() && r.Header.Get("Origin") == "https://"+o.App
}

// allowModelPage lets the model page read a model's bytes from the file
// origin, with the cookies that open a protected share there. Only the app
// origin is ever named, where no uploaded byte is served, so an uploaded page
// or another site reads nothing by it. It is set on the file's own answer
// alone: a password form in its place is unreadable to the page, which then
// renews its access.
func (h *handler) allowModelPage(w http.ResponseWriter, r *http.Request) {
	o := h.origins()
	if !o.Split() {
		return
	}
	addVary(w, "Origin")
	if h.askedByAppPage(r) {
		w.Header().Set("Access-Control-Allow-Origin", "https://"+o.App)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
}
