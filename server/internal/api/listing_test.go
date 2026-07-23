package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSingleFileShareRedirectsToView(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "one", map[string]string{"report%20final.pdf": "%PDF"})
	rec := doReq(t, h, "GET", "/s/"+id, "", "")
	if rec.Code != 302 {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/v/"+id+"/"+slugs["report%20final.pdf"] {
		t.Errorf("Location = %q, want slug URL", loc)
	}
}

func TestListingFilenameLinksToView(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "click", map[string]string{
		"IMG_1.jpg":      "a",
		"notes/day1.txt": "b",
	})
	body := doReq(t, h, "GET", "/s/"+id, "", "").Body.String()
	for file, base := range map[string]string{"IMG_1.jpg": "IMG_1.jpg", "notes/day1.txt": "day1.txt"} {
		want := `<a class="name" href="/v/` + id + `/` + slugs[file] + `">` + base + `</a>`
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
	rec := doReq(t, h, "GET", "/s/"+id, "", "")
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"IMG_1.jpg", // root file basename
		"day1.txt",  // nested file shown by basename
		">notes<",   // folder summary shows the folder name
		`href="/v/` + id + `/` + slugs["IMG_1.jpg"] + `"`,
		`href="/d/` + id + `/` + slugs["IMG_1.jpg"] + `"`,
		`href="/v/` + id + `/` + slugs["notes/day1.txt"] + `"`,
		`href="/z/` + id + `"`,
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
	if strings.Contains(body, "/v/"+id+"/IMG_1.jpg") {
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
	page := doReq(t, h, "GET", "/s/"+id, "", "")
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
	body := doReq(t, h, "GET", "/s/"+id, "", "").Body.String()
	if strings.Contains(body, "<img>") {
		t.Errorf("folder name not HTML-escaped")
	}
	if !strings.Contains(body, "&lt;img&gt;") {
		t.Errorf("escaped folder name not shown; body: %s", body)
	}
}

func TestListingUnknown404(t *testing.T) {
	h := newTestAPI(t)
	if rec := doReq(t, h, "GET", "/s/zzzzzzzzzz", "", ""); rec.Code != 404 {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestBuildTreeNestsAndSorts(t *testing.T) {
	tree := buildTree([]listingFile{
		{Name: "z.txt", View: "v1", Down: "d1", Size: "1 B"},
		{Name: "b/inner/deep.txt", View: "v2", Down: "d2", Size: "1 B"},
		{Name: "b/a.txt", View: "v3", Down: "d3", Size: "1 B"},
		{Name: "A.txt", View: "v4", Down: "d4", Size: "1 B"},
	})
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
	body := doReq(t, h, "GET", "/s/"+resp.ID, "", "").Body.String()
	if !strings.Contains(body, "gdir40") || strings.Contains(body, "gdoc40") {
		t.Errorf("folder share listing should use the folder mark, got neither/both")
	}

	id, _ := shareWithFiles(t, h, "loose", map[string]string{"a.txt": "a", "b.txt": "b"})
	body = doReq(t, h, "GET", "/s/"+id, "", "").Body.String()
	if !strings.Contains(body, "gdoc40") || strings.Contains(body, "gdir40") {
		t.Errorf("loose-file share listing should use the file mark, got neither/both")
	}
}
