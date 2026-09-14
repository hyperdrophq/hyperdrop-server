package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSingleFileShareRedirectsToView(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "one", map[string]string{"report%20final.pdf": "%PDF"})
	rec := doReq(t, h, "GET", "/share/"+id, "", "")
	if rec.Code != 302 {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/view/"+id+"/"+slugs["report%20final.pdf"] {
		t.Errorf("Location = %q, want slug URL", loc)
	}
}

func TestListingFilenameLinksToView(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "click", map[string]string{
		"IMG_1.jpg":      "a",
		"notes/day1.txt": "b",
	})
	body := doReq(t, h, "GET", "/share/"+id, "", "").Body.String()
	for file, base := range map[string]string{"IMG_1.jpg": "IMG_1.jpg", "notes/day1.txt": "day1.txt"} {
		want := `<a class="name" href="/view/` + id + `/` + slugs[file] + `">` + base + `</a>`
		if !strings.Contains(body, want) {
			t.Errorf("listing missing clickable name %q", want)
		}
	}
}

func TestListingPageMultiFile(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "vacation", map[string]string{
		"IMG_1.jpg":      "a",
		"notes/day1.txt": "b",
	})
	rec := doReq(t, h, "GET", "/share/"+id, "", "")
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"IMG_1.jpg", // root file basename
		"day1.txt",  // nested file shown by basename
		">notes<",   // folder summary shows the folder name
		`href="/view/` + id + `/` + slugs["IMG_1.jpg"] + `"`,
		`href="/download/` + id + `/` + slugs["IMG_1.jpg"] + `"`,
		`href="/view/` + id + `/` + slugs["notes/day1.txt"] + `"`,
		`href="/zip/` + id + `"`,
		"<title>vacation",
		"<details",    // collapsible tree
		"Shared with", // footer
		"<svg",        // inline brand mark
	} {
		if !strings.Contains(body, want) {
			t.Errorf("listing missing %q", want)
		}
	}
	if strings.Contains(body, "notes/day1.txt") {
		t.Errorf("full slash path leaked into the page")
	}
	if strings.Contains(body, "/view/"+id+"/IMG_1.jpg") {
		t.Errorf("listing leaks filename-based href")
	}
	if strings.Contains(body, "<script") {
		t.Errorf("page must not contain JavaScript")
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q", ct)
	}
}

func TestListingEscapesFilenames(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "esc")
	// Note: no %2F here (unlike an earlier version of this test) — Go's
	// ServeMux unescapes the whole {path...} wildcard tail in one shot, so a
	// %2F would decode to a literal "/" and legitimately split the upload
	// into a nested folder (buildTree correctly treats any "/" in the
	// decoded relpath as a directory separator), which is a different thing
	// than what this test means to exercise: HTML-escaping of a filename.
	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/%3Cb%3Eevil%3Ci%3E.txt", testToken, "x")
	if rec.Code != 201 {
		t.Fatalf("upload status = %d body %s", rec.Code, rec.Body)
	}
	doReq(t, h, "PUT", "/api/shares/"+id+"/files/second.txt", testToken, "y") // 2 files → listing, not redirect
	page := doReq(t, h, "GET", "/share/"+id, "", "")
	body := page.Body.String()
	if strings.Contains(body, "<b>evil<i>") {
		t.Errorf("filename not HTML-escaped")
	}
	if !strings.Contains(body, "&lt;b&gt;evil&lt;i&gt;.txt") {
		t.Errorf("escaped filename not shown; body: %s", body)
	}
}

// Folder names render in the tree's <summary> — hostile ones must be escaped
// exactly like filenames.
func TestListingEscapesFolderNames(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "escdir")
	// %3Cimg%3E = "<img>" as the folder segment of a nested upload.
	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/%3Cimg%3E/a.txt", testToken, "x")
	if rec.Code != 201 {
		t.Fatalf("upload status = %d body %s", rec.Code, rec.Body)
	}
	doReq(t, h, "PUT", "/api/shares/"+id+"/files/second.txt", testToken, "y") // 2 files → listing
	body := doReq(t, h, "GET", "/share/"+id, "", "").Body.String()
	if strings.Contains(body, "<img>") {
		t.Errorf("folder name not HTML-escaped")
	}
	if !strings.Contains(body, "&lt;img&gt;") {
		t.Errorf("escaped folder name not shown; body: %s", body)
	}
}

// TestListingShowsPendingRows: manifest share with 2 files, 1 committed →
// GET /share/{id} (multi-file → no redirect) contains: the committed file's
// /view link; the pending file's name WITHOUT an href (no /view/<pending-slug>
// anchor); data-slug="<pending-slug>"; the poller script. A share with all
// files committed contains no data-slug and no poller script.
// The share page waits while ANY file is still uploading, whatever the share
// would open as once complete: the waiting page carries the live progress
// bar and reloads into the listing the moment the last file lands. The
// listing's own address (?files=1) waits the same way, so no pending row is
// ever rendered anywhere.
func TestSharePageWaitsWhileAnyFileIsPending(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken,
		`{"name":"docs","files":[{"path":"a.txt","size":5},{"path":"b.txt","size":5}]}`)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var cr shareResp
	unmarshal(t, rec, &cr)
	up := doReq(t, h, "PUT", "/api/shares/"+cr.ID+"/files/a.txt", testToken, "hello")
	if up.Code != 201 {
		t.Fatalf("upload a.txt = %d %s", up.Code, up.Body)
	}

	for _, path := range []string{"/share/" + cr.ID, "/share/" + cr.ID + "?files=1"} {
		got := doReq(t, h, "GET", path, "", "")
		if got.Code != 200 {
			t.Fatalf("GET %s (one pending) = %d %s", path, got.Code, got.Body)
		}
		body := got.Body.String()
		if !strings.Contains(body, "the share will open right here") ||
			!strings.Contains(body, `fetch("/share/" + shareID + "/status"`) ||
			!strings.Contains(body, `const shareID = "`+cr.ID+`"`) {
			t.Fatalf("GET %s did not serve the whole-share waiting page: %s", path, body)
		}
		if strings.Contains(body, "data-slug") || strings.Contains(body, "b.txt") {
			t.Fatalf("GET %s rendered listing rows while a file is pending: %s", path, body)
		}
	}

	up2 := doReq(t, h, "PUT", "/api/shares/"+cr.ID+"/files/b.txt", testToken, "world")
	if up2.Code != 201 {
		t.Fatalf("upload b.txt = %d %s", up2.Code, up2.Body)
	}
	body := doReq(t, h, "GET", "/share/"+cr.ID, "", "").Body.String()
	if !strings.Contains(body, "a.txt") || !strings.Contains(body, "b.txt") {
		t.Fatalf("completed share did not list its files: %s", body)
	}
	if strings.Contains(body, "/status") {
		t.Fatalf("completed listing still polls: %s", body)
	}
}

// A share of one pending file waits on its share page too, ahead of the
// single-file redirect: the visitor sees the same progress page every other
// kind shows, and the reload lands on the file.
func TestListingSingleFilePendingWaits(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken,
		`{"name":"solo","files":[{"path":"only.txt","size":5}]}`)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var cr shareResp
	unmarshal(t, rec, &cr)
	if len(cr.Files) != 1 || cr.Files[0].Slug == "" {
		t.Fatalf("expected 1 pending file with a slug: %+v", cr.Files)
	}

	got := doReq(t, h, "GET", "/share/"+cr.ID, "", "")
	if got.Code != 200 || !strings.Contains(got.Body.String(), "the share will open right here") {
		t.Fatalf("pending single-file share = %d, want the waiting page: %s", got.Code, got.Body)
	}
	doReq(t, h, "PUT", "/api/shares/"+cr.ID+"/files/only.txt", testToken, "hello")
	got = doReq(t, h, "GET", "/share/"+cr.ID, "", "")
	if got.Code != 302 {
		t.Fatalf("completed status = %d, want 302", got.Code)
	}
	if loc := got.Header().Get("Location"); loc != "/view/"+cr.ID+"/"+cr.Files[0].Slug {
		t.Errorf("Location = %q, want /view/%s/%s", loc, cr.ID, cr.Files[0].Slug)
	}
}

func TestListingUnknown404(t *testing.T) {
	h := newTestAPI(t)
	if rec := doReq(t, h, "GET", "/share/zzzzzzzzzz", "", ""); rec.Code != 404 {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestBuildTreeNestsAndSorts(t *testing.T) {
	tree := buildTree([]listingFile{
		{Name: "z.txt", View: "v1", Down: "d1", Size: "1 B"},
		{Name: "b/inner/deep.txt", View: "v2", Down: "d2", Size: "1 B"},
		{Name: "b/a.txt", View: "v3", Down: "d3", Size: "1 B"},
		{Name: "A.txt", View: "v4", Down: "d4", Size: "1 B"},
	}, nil)
	if len(tree.Dirs) != 1 || tree.Dirs[0].Name != "b" {
		t.Fatalf("root dirs = %+v, want [b]", tree.Dirs)
	}
	if got := []string{tree.Files[0].Name, tree.Files[1].Name}; got[0] != "A.txt" || got[1] != "z.txt" {
		t.Errorf("root files = %v, want case-insensitive sorted [A.txt z.txt]", got)
	}
	b := tree.Dirs[0]
	if b.Count != 2 {
		t.Errorf("b.Count = %d, want 2 (files anywhere beneath)", b.Count)
	}
	if len(b.Dirs) != 1 || b.Dirs[0].Name != "inner" || len(b.Files) != 1 || b.Files[0].Name != "a.txt" {
		t.Errorf("b = %+v, want dir inner + file a.txt", b)
	}
	if b.Dirs[0].Files[0].Name != "deep.txt" {
		t.Errorf("deep file = %+v", b.Dirs[0].Files[0])
	}
}

// The header mark reflects what was shared: a folder icon for folder shares
// (created with "folder":true), a file icon for loose-file shares.
func TestListingHeaderIconMatchesShareKind(t *testing.T) {
	h := newTestAPI(t)

	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"tst","folder":true}`)
	if rec.Code != 201 {
		t.Fatalf("create status = %d body %s", rec.Code, rec.Body)
	}
	var resp struct {
		ID     string `json:"id"`
		Folder bool   `json:"folder"`
	}
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if !resp.Folder {
		t.Errorf("create response folder = false, want true")
	}
	uploadGetSlug(t, h, resp.ID, "a.txt", "a")
	uploadGetSlug(t, h, resp.ID, "b.txt", "b")
	body := doReq(t, h, "GET", "/share/"+resp.ID, "", "").Body.String()
	if !strings.Contains(body, "gdir40") || strings.Contains(body, "gdoc40") {
		t.Errorf("folder share listing should use the folder mark, got neither/both")
	}

	id, _ := shareWithFiles(t, h, "loose", map[string]string{"a.txt": "a", "b.txt": "b"})
	body = doReq(t, h, "GET", "/share/"+id, "", "").Body.String()
	if !strings.Contains(body, "gdoc40") || strings.Contains(body, "gdir40") {
		t.Errorf("loose-file share listing should use the file mark, got neither/both")
	}
}

// The whole point of the listing flag: a one-file share told to open its
// listing must be SERVED the listing, not bounced to the file. Without this
// gate the client's /share/<id> link is a redirect back to where it started.
func TestSingleFileShareWithListingServesTheListing(t *testing.T) {
	h := newTestAPI(t)
	id, _ := shareWithFiles(t, h, "one", map[string]string{"report.pdf": "%PDF"})
	if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken, `{"listing":true}`); rec.Code != 200 {
		t.Fatalf("PATCH listing: %d %s", rec.Code, rec.Body.String())
	}

	rec := doReq(t, h, "GET", "/share/"+id, "", "")
	if rec.Code != 200 {
		t.Fatalf("status = %d, want the listing page", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "report.pdf") {
		t.Errorf("the listing must name the file: %s", rec.Body.String())
	}
}

// And with the flag off it still redirects, so nothing about the default
// changed.
func TestSingleFileShareWithoutListingStillRedirects(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "one", map[string]string{"report.pdf": "%PDF"})
	if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken, `{"listing":false}`); rec.Code != 200 {
		t.Fatalf("PATCH listing: %d %s", rec.Code, rec.Body.String())
	}

	rec := doReq(t, h, "GET", "/share/"+id, "", "")
	if rec.Code != 302 {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/view/"+id+"/"+slugs["report.pdf"] {
		t.Errorf("Location = %q", loc)
	}
}

// A share of one UNVIEWABLE file is the case that gains a page it never had.
func TestSingleUnviewableFileWithListingServesTheListing(t *testing.T) {
	h := newTestAPI(t)
	id, _ := shareWithFiles(t, h, "pkg", map[string]string{"app.pkg": "bin"})
	if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken, `{"listing":true}`); rec.Code != 200 {
		t.Fatalf("PATCH listing: %d %s", rec.Code, rec.Body.String())
	}

	rec := doReq(t, h, "GET", "/share/"+id, "", "")
	if rec.Code != 200 {
		t.Fatalf("status = %d, want the listing page", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "app.pkg") {
		t.Errorf("the listing must name the file: %s", body)
	}
}

// One question, one answer: the four are refused in pairs on the RESULTING
// state, so a share can never claim to be a gallery and a file listing at
// once, whichever half a request supplies.
func TestListingIsRefusedAlongsideTheOtherAnswers(t *testing.T) {
	h := newTestAPI(t)
	id, _ := shareWithFiles(t, h, "site", map[string]string{"index.html": "<b>hi", "a.txt": "x"})

	if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken,
		`{"entry":"index.html","listing":true}`); rec.Code != 400 {
		t.Errorf("entry+listing in one request: %d %s", rec.Code, rec.Body.String())
	}
	// Half supplied, half already stored: the refusal reads the resulting
	// state, not the request.
	if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken,
		`{"entry":"index.html"}`); rec.Code != 200 {
		t.Fatalf("setting an entry: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken,
		`{"listing":true}`); rec.Code != 400 {
		t.Errorf("listing onto a stored entry: %d %s", rec.Code, rec.Body.String())
	}
	// Answering the question afresh is fine: one request can move a site
	// straight to a listing by stating both halves.
	if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken,
		`{"entry":"","listing":true}`); rec.Code != 200 {
		t.Errorf("entry cleared and listing set together: %d %s", rec.Code, rec.Body.String())
	}
}

// Creation refuses the same pairs, before anything exists to fix.
func TestCreateRefusesListingWithAnotherAnswer(t *testing.T) {
	h := newTestAPI(t)
	for _, body := range []string{
		`{"name":"x","listing":true,"media":true}`,
		`{"name":"x","listing":true,"entry":"index.html"}`,
		`{"name":"x","listing":true,"receive":true}`,
	} {
		if rec := doReq(t, h, "POST", "/api/shares", testToken, body); rec.Code != 400 {
			t.Errorf("%s -> %d %s", body, rec.Code, rec.Body.String())
		}
	}
}
