package api

import (
	"fmt"
	"html/template"
	"hyperdrop/server/internal/bytefmt"
	"hyperdrop/server/internal/store"
	"net/http"
	"sort"
	"strings"
)

// The drop listing page: branded, fully self-contained (inline CSS + SVG,
// no JavaScript except the pending-upload poller on the waiting page). It
// shows ONE folder at a time with breadcrumbs, so a visitor never downloads
// the whole file list and the server never builds a whole-drop tree per
// request (folderview.go).
var listingTmpl = page("listing", "listing.html")

// listingFile is one file row. Name is display-only (basename within the
// current folder); View/Down are prebuilt slug hrefs so URLs never carry names.
type listingFile struct {
	Name string
	View string
	Down string
	Size string
}

func sortByLowerName[T any](items []T, name func(T) string) {
	keys := make([]string, len(items))
	for i, it := range items {
		keys[i] = strings.ToLower(name(it))
	}
	sort.Sort(&byKey[T]{items: items, keys: keys})
}

// byKey sorts items alongside their precomputed keys.
type byKey[T any] struct {
	items []T
	keys  []string
}

func (b *byKey[T]) Len() int           { return len(b.items) }
func (b *byKey[T]) Less(i, j int) bool { return b.keys[i] < b.keys[j] }
func (b *byKey[T]) Swap(i, j int) {
	b.items[i], b.items[j] = b.items[j], b.items[i]
	b.keys[i], b.keys[j] = b.keys[j], b.keys[i]
}

type listingData struct {
	ID        string
	Title     string
	Folder    bool
	Count     int
	TotalSize string
	// Page is the one folder this response shows: its breadcrumbs, its
	// subfolder rows and the files directly in it.
	Page folderPage
	// Site is the /site URL of this drop's entry point, when it has one that
	// resolves. Non-empty only on ?files=1, since otherwise the page would
	// have redirected there.
	Site string
	// FolderZip is the archive of the folder being shown, empty at the root
	// (Download all already is that archive) and empty for a folder holding
	// no files.
	FolderZip string
	// Gallery is /drop/{id} when this drop is a media drop, whose plain
	// address renders the gallery. Non-empty only on ?files=1, for the same
	// reason as Site, and never alongside it: media with entry is refused.
	// Rendered as the footer's "View as a gallery" link, the mirror of the
	// gallery page's own "View as a file list", so the two ways across read
	// as the same control.
	Gallery string
	// Offline marks a live drop whose owner's client is not connected right
	// now: the listing itself still renders (its metadata never lived on
	// disk in the first place), but every link on it would 503 until the
	// owner reconnects, so the page says so instead of leaving that to be
	// discovered one dead link at a time.
	Offline bool
	OG      template.HTML
}

func (h *handler) dropPage(w http.ResponseWriter, r *http.Request) {
	sh, ok := h.loadPublicDrop(w, r)
	if !ok {
		return
	}
	// Every unfurler is answered here, before the single-file redirect:
	// unfurlers that don't follow redirects would otherwise see nothing at
	// all.
	if isUnfurler(r.UserAgent()) {
		if len(sh.Files) == 1 {
			h.renderCard(w, h.fileCard(r, sh, sh.Files[0]))
		} else {
			h.renderCard(w, h.dropCard(r, sh))
		}
		return
	}
	id := sh.ID
	// A drop still uploading is the waiting page, whatever it will open as:
	// the visitor watches the whole drop's progress and is reloaded into
	// the gallery, the site, the file or the listing the moment the last
	// file lands. Ahead of every other branch, and of ?files=1, so no page
	// ever renders a half-uploaded drop.
	if sh.AnyPending() {
		h.renderWaiting(w, sh, nil, true)
		return
	}
	// A media drop IS a gallery: the link opens the pictures rather than the
	// file list they are built from. ?files=1 is the listing's own address and
	// the way back, the same escape hatch a site entry uses.
	//
	// Ahead of the single-file redirect, so a gallery of one photo still opens
	// as a gallery: the owner chose the kind deliberately, and handing over
	// the raw image instead would answer a different question.
	if sh.Media && r.URL.Query().Get("files") != "1" {
		h.galleryPage(w, r, sh)
		return
	}
	// A drop with an entry point IS a site: the link opens the page rather
	// than the file list it is built from. ?files=1 is the listing's own
	// address and the only way back, since the site page is the user's own
	// HTML and injecting a way back into it would corrupt their document.
	//
	// Ahead of the single-file redirect so a one-page drop with an entry
	// still lands on its /site URL, where a relative reference could resolve,
	// rather than on the /view slug URL, where none can.
	if site := siteEntryURL(sh, ""); site != "" && r.URL.Query().Get("files") != "1" {
		http.Redirect(w, r, site, http.StatusFound)
		return
	}
	// A drop of one file hands out that file, which is what a link to a
	// single document should do. Listing opts out: the owner asked for the
	// page, and for a file no browser renders it is the only View link there
	// is. After the gallery and site branches, which answer the same question
	// and already won.
	if len(sh.Files) == 1 && !sh.Listing {
		http.Redirect(w, r, "/view/"+id+"/"+sh.Files[0].Slug, http.StatusFound)
		return
	}

	title := sh.Name
	if title == "" {
		title = fmt.Sprintf("%d files", len(sh.Files))
	}
	// The folder shown: the root, or the dir query parameter, which must be
	// a clean relpath naming a folder of the drop. Anything else is the
	// same 404 an unknown slug gets.
	dir := r.URL.Query().Get("dir")
	if dir != "" && !store.ValidRelPath(dir) {
		h.notFoundPage(w, r)
		return
	}
	var total int64
	// Iterate the manifest without copying it. Only direct children need
	// file links; deeper entries contribute their count and bytes alone.
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	entries := func(yield func(folderEntry) bool) {
		for _, f := range sh.Files {
			total += f.Size
			e := folderEntry{Path: f.Path, Size: f.Size}
			if rest, ok := strings.CutPrefix(f.Path, prefix); ok && !strings.Contains(rest, "/") {
				e.View = viewURL(sh, f, "")
				e.Down = "/download/" + id + "/" + f.Slug
			}
			if !yield(e) {
				return
			}
		}
	}
	page, ok := folderView(entries, sh.Folders, dir)
	if !ok {
		h.notFoundPage(w, r)
		return
	}
	filesFlag := r.URL.Query().Get("files") == "1"
	// A folder holds files somewhere beneath it, which is what makes it
	// downloadable: an empty folder record is listed but has nothing to
	// archive.
	beneath := len(page.Files)
	for i := range page.Dirs {
		page.Dirs[i].Href = folderHref(id, page.Dirs[i].Path, filesFlag)
		if page.Dirs[i].Count > 0 {
			page.Dirs[i].Zip = zipHref(id, page.Dirs[i].Path)
		}
		beneath += page.Dirs[i].Count
	}
	page.Crumbs = crumbsFor(id, title, dir, filesFlag)
	folderZip := ""
	if dir != "" && beneath > 0 {
		folderZip = zipHref(id, dir)
	}
	data := listingData{ID: id, Title: title, Folder: sh.Folder, Count: len(sh.Files),
		TotalSize: humanSize(total), Page: page, FolderZip: folderZip,
		Site:    siteEntryURL(sh, ""),
		Gallery: galleryBackURL(sh),
		Offline: sh.LiveDrop && !h.liveDropReg.Online(sh.ID),
		OG:      h.dropCard(r, sh).tags()}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	noIndex(w)
	listingTmpl.Execute(w, data)
}

// humanSize renders a size in binary units (1024): the listing page and the
// preview cards. byteText (health.go) is the decimal twin; both drop
// formatBytes so the loop is maintained once.
// humanSize renders a file's size on the public listing page. Binary, unlike
// everything the DROPR reads: this is the page a recipient opens, and the
// figure beside a filename is the one a file manager shows them.
func humanSize(n int64) string { return bytefmt.Binary(n) }
