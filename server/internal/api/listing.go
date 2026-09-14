package api

import (
	"fmt"
	"html/template"
	"hyperdrop/server/internal/bytefmt"
	"net/http"
	"sort"
	"strings"
)

// The share listing page: branded, folder-aware, fully self-contained
// (inline CSS + SVG, no JavaScript except the pending-upload poller, which
// appears only while a manifest file is still uploading). Folders are
// native <details> disclosures — collapsible with zero script.
var listingTmpl = page("listing", "listing.html")

// listingFile is one file row. Name is display-only (basename after tree
// building); View/Down are prebuilt slug hrefs so URLs never carry names.
type listingFile struct {
	Name string
	View string
	Down string
	Size string
}

// treeNode is one folder level of a share's file tree.
type treeNode struct {
	Name  string
	Count int // files anywhere beneath this node
	Dirs  []*treeNode
	Files []listingFile
	// Open renders this directory expanded. Set per node (not read off the
	// page data) because the recursive "node" template rebinds $ to the node
	// it was handed.
	Open bool
	// byName indexes Dirs while the tree is being built. A linear scan per
	// path segment made buildTree O(files × sibling dirs) — a node_modules-
	// shaped share (50k files over 5k sibling directories) is ~10^8 string
	// compares per uncached /share request on a 1-vCPU box. Dropped after the
	// build so it never reaches the template.
	byName map[string]*treeNode
}

// setTreeOpen marks every directory in the tree expanded (or not).
func setTreeOpen(n *treeNode, open bool) {
	if n == nil {
		return
	}
	n.Open = open
	for _, d := range n.Dirs {
		setTreeOpen(d, open)
	}
}

// buildTree turns slash-separated relative paths (in Name) into a nested
// tree: folders first, then files, both sorted case-insensitively; file
// Names are reduced to basenames. folders are the share's explicit folder
// records, seeded as nodes that raise no count: an empty one renders as a
// folder with nothing in it.
func buildTree(files []listingFile, folders []string) *treeNode {
	root := &treeNode{}
	for _, f := range files {
		segs := strings.Split(f.Name, "/")
		node := root
		for _, dir := range segs[:len(segs)-1] {
			node.Count++
			node = node.child(dir)
		}
		node.Count++
		f.Name = segs[len(segs)-1]
		node.Files = append(node.Files, f)
	}
	for _, d := range folders {
		node := root
		for _, dir := range strings.Split(d, "/") {
			node = node.child(dir)
		}
	}
	root.sortRec()
	return root
}

func (n *treeNode) child(name string) *treeNode {
	if d, ok := n.byName[name]; ok {
		return d
	}
	d := &treeNode{Name: name}
	if n.byName == nil {
		n.byName = map[string]*treeNode{}
	}
	n.byName[name] = d
	n.Dirs = append(n.Dirs, d)
	return d
}

// sortRec orders each level case-insensitively and releases the build index.
// The sort keys are computed once per node rather than inside the comparator,
// which used to lowercase both operands on every one of the O(n log n)
// comparisons.
func (n *treeNode) sortRec() {
	n.byName = nil
	sortByLowerName(n.Dirs, func(d *treeNode) string { return d.Name })
	sortByLowerName(n.Files, func(f listingFile) string { return f.Name })
	for _, d := range n.Dirs {
		d.sortRec()
	}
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
	Tree      *treeNode
	// Expand: open every directory on load. Cheap and friendly for a normal
	// share; past listingCollapseAbove files it makes the browser lay out
	// thousands of rows at once, so big shares open collapsed instead.
	Expand bool
	// Filter: show the name filter box (only worth its script past a size
	// where scanning by eye stops working).
	Filter bool
	// Site is the /site URL of this share's entry point, when it has one that
	// resolves. Non-empty only on ?files=1, since otherwise the page would
	// have redirected there.
	Site string
	// Gallery is /share/{id} when this share is a media share, whose plain
	// address renders the gallery. Non-empty only on ?files=1, for the same
	// reason as Site, and never alongside it: media with entry is refused.
	// Rendered as the footer's "View as a gallery" link, the mirror of the
	// gallery page's own "View as a file list", so the two ways across read
	// as the same control.
	Gallery string
	// Offline marks a stream share whose owner's client is not connected right
	// now: the listing itself still renders (its metadata never lived on
	// disk in the first place), but every link on it would 503 until the
	// owner reconnects, so the page says so instead of leaving that to be
	// discovered one dead link at a time.
	Offline bool
	OG      template.HTML
}

func (h *handler) sharePage(w http.ResponseWriter, r *http.Request) {
	sh, ok := h.loadPublicShare(w, r)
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
			h.renderCard(w, h.shareCard(r, sh))
		}
		return
	}
	id := sh.ID
	// A share still uploading is the waiting page, whatever it will open as:
	// the visitor watches the whole share's progress and is reloaded into
	// the gallery, the site, the file or the listing the moment the last
	// file lands. Ahead of every other branch, and of ?files=1, so no page
	// ever renders a half-uploaded share.
	if sh.AnyPending() {
		h.renderWaiting(w, sh, nil, true)
		return
	}
	// A media share IS a gallery: the link opens the pictures rather than the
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
	// A share with an entry point IS a site: the link opens the page rather
	// than the file list it is built from. ?files=1 is the listing's own
	// address and the only way back, since the site page is the user's own
	// HTML and injecting a way back into it would corrupt their document.
	//
	// Ahead of the single-file redirect so a one-page share with an entry
	// still lands on its /site URL, where a relative reference could resolve,
	// rather than on the /view slug URL, where none can.
	// A protected share's site addresses carry a grant, minted here because
	// loadPublicShare has already proven this visitor's access.
	grant := h.grantFor(sh)
	if site := siteEntryURL(sh, grant); site != "" && r.URL.Query().Get("files") != "1" {
		http.Redirect(w, r, site, http.StatusFound)
		return
	}
	// A share of one file hands out that file, which is what a link to a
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
	var total int64
	files := make([]listingFile, 0, len(sh.Files))
	for _, f := range sh.Files {
		total += f.Size
		files = append(files, listingFile{
			Name: f.Path,
			View: viewURL(sh, f, grant),
			Down: "/download/" + id + "/" + f.Slug,
			Size: humanSize(f.Size),
		})
	}
	tree := buildTree(files, sh.Folders)
	setTreeOpen(tree, len(sh.Files) <= listingCollapseAbove)
	data := listingData{ID: id, Title: title, Folder: sh.Folder, Count: len(sh.Files),
		TotalSize: humanSize(total), Tree: tree,
		Expand:  len(sh.Files) <= listingCollapseAbove,
		Filter:  len(sh.Files) >= listingFilterAbove,
		Site:    siteEntryURL(sh, grant),
		Gallery: galleryBackURL(sh),
		Offline: sh.Stream && !h.streamReg.Online(sh.ID),
		OG:      h.shareCard(r, sh).tags()}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	noIndex(w)
	listingTmpl.Execute(w, data)
}

// Listing behaviour thresholds. Below collapse, everything opens as before;
// at/above filter, the page gains a name filter (a thousand rows can't be
// scanned by eye).
const (
	listingCollapseAbove = 200
	listingFilterAbove   = 50
)

// humanSize renders a size in binary units (1024): the listing page and the
// preview cards. byteText (health.go) is the decimal twin; both share
// formatBytes so the loop is maintained once.
// humanSize renders a file's size on the public listing page. Binary, unlike
// everything the SHARER reads: this is the page a recipient opens, and the
// figure beside a filename is the one a file manager shows them.
func humanSize(n int64) string { return bytefmt.Binary(n) }
