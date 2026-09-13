package api

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"path"
	"time"

	"hyperdrop/server/internal/store"
)

// galleryItem is one file as the gallery page reads it. The keys are short
// because the whole list is inlined into the page: a 2,000-photo gallery is
// the size of its own item list, and "slug"/"thumbnail" spelled out for every
// row costs more than the pictures' names do.
//
// Everything past Down is optional. A gallery with none of it renders as
// square tiles in name order, which is what a share created from a terminal
// gets and is still a usable page.
type galleryItem struct {
	Slug string `json:"s"`
	Name string `json:"n"`
	// Path is the relpath, sent only when it differs from Name, so a flat
	// share does not carry every filename twice. The search box matches it,
	// so a folder name finds what is inside it.
	Path    string `json:"p,omitempty"`
	Kind    string `json:"k"`
	Size    int64  `json:"z"`
	View    string `json:"v"`
	Down    string `json:"d"`
	Thumb   string `json:"t,omitempty"`
	W       int    `json:"w,omitempty"`
	H       int    `json:"h,omitempty"`
	MS      int    `json:"ms,omitempty"`
	Taken   string `json:"ta,omitempty"`
	At      string `json:"ca,omitempty"`
	Pending bool   `json:"pd,omitempty"`
}

// payloadURL is where the gallery points at bytes. Absolute on the file
// origin whenever there is one: the page itself runs on the app origin, so a
// root-relative /view would take the origin router's 308 once per picture,
// which is 200 extra round trips on a page whose whole job is showing 200
// pictures. A server with no domain has no split and no host to name.
func (h *handler) payloadURL(p string) string {
	o := h.origins()
	if !o.Split() {
		return p
	}
	return "https://" + o.File + p
}

// galleryItems joins the share's files with the two sidecars. Both sidecar
// reads are best effort: a share whose metadata or thumbnails are missing
// renders without them rather than not at all.
func (h *handler) galleryItems(sh store.Share) []galleryItem {
	meta, err := h.st.Gallery(sh.ID)
	if err != nil {
		meta = map[string]store.GalleryItem{}
	}
	thumbs, err := h.st.ThumbSlugs(sh.ID)
	if err != nil {
		thumbs = map[string]bool{}
	}
	out := make([]galleryItem, 0, len(sh.Files))
	grant := h.grantFor(sh)
	for _, f := range sh.Files {
		name := path.Base(f.Path)
		it := galleryItem{
			Slug: f.Slug, Name: name, Kind: mediaKind(f.Mime, f.Path),
			Size: f.Size, Pending: f.Pending,
			// viewURL, not a hand-built /view: an HTML file in a gallery's
			// file list opens by PATH like it does in the listing, so its
			// relative references resolve. Every other kind gets /view.
			View: h.payloadURL(viewURL(sh, f, grant)),
			Down: h.payloadURL("/download/" + sh.ID + "/" + f.Slug),
		}
		if f.Path != name {
			it.Path = f.Path
		}
		if thumbs[f.Slug] {
			it.Thumb = h.payloadURL("/thumb/" + sh.ID + "/" + f.Slug)
		}
		if m, ok := meta[f.Slug]; ok {
			it.W, it.H, it.MS = m.Width, m.Height, m.DurationMS
			if m.TakenAt != nil {
				it.Taken = m.TakenAt.UTC().Format(time.RFC3339)
			}
		}
		if f.CommittedAt != nil {
			it.At = f.CommittedAt.UTC().Format(time.RFC3339)
		}
		out = append(out, it)
	}
	return out
}

// galleryData is what the gallery template renders.
type galleryData struct {
	ID        string
	Title     string
	Count     int
	TotalSize string
	// Items is the JSON array above. It reaches the page through a
	// template.JS, which is safe because json.Marshal escapes <, > and & to
	// their \u form: a file called </script> cannot close the block it is
	// written into.
	Items template.JS
	// Search shows the filter box. Below this many items the eye is faster
	// than typing, exactly as on the listing page.
	Search     bool
	AnyPending bool
	ZipURL     string
	FilesURL   string
	OG         template.HTML
}

// galleryFilterAbove is where the search box appears.
const galleryFilterAbove = 12

// galleryPage renders a media share's pictures. The caller has already put
// the share through loadPublicShare, so expiry, a suspended owner, a receive
// link and the password gate are all settled before anything here runs.
func (h *handler) galleryPage(w http.ResponseWriter, r *http.Request, sh store.Share) {
	items := h.galleryItems(sh)
	data, err := json.Marshal(items)
	if err != nil {
		data = []byte("[]")
	}
	count, total := sh.Totals()
	title := sh.Name
	if title == "" {
		title = fmt.Sprintf("%d files", count)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	noIndex(w)
	galleryTmpl.Execute(w, galleryData{
		ID: sh.ID, Title: title, Count: count, TotalSize: humanSize(total),
		Items: template.JS(data), Search: len(items) >= galleryFilterAbove,
		AnyPending: sh.AnyPending(),
		ZipURL:     h.payloadURL("/zip/" + sh.ID),
		FilesURL:   "/share/" + sh.ID + "?files=1",
		OG:         h.shareCard(r, sh).tags(),
	})
}

// galleryBackURL is the address of this share's gallery, for the file list's
// way back, or "" for a share that has none. The plain /share/{id} renders
// the gallery whenever the share is a media share, so that is the whole rule.
func galleryBackURL(sh store.Share) string {
	if !sh.Media {
		return ""
	}
	return "/share/" + sh.ID
}
