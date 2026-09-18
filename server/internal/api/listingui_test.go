package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestSingleFileDropStillRedirects(t *testing.T) {
	h, _, _ := newMultiUserAPI(t)
	id, _ := dropWithFiles(t, h, "one", map[string]string{"a.txt": "alpha"})
	rec := doReq(t, h, "GET", "/drop/"+id, "", "")
	if rec.Code != http.StatusFound {
		t.Fatalf("single-file /drop → %d, want 302", rec.Code)
	}
}

// An explicit folder with nothing in it is a row marked empty, its own page
// says so, and a drop of folders alone shows folder rows rather than
// "No files yet".
func TestListingRendersAnEmptyFolder(t *testing.T) {
	h := newTestAPI(t)
	id := createDrop(t, h, "site")
	// Two files, so the link lists rather than opening the one file.
	uploadGetSlug(t, h, id, "a.txt", "a")
	uploadGetSlug(t, h, id, "b.txt", "b")
	if code, body := mkdirReq(t, h, id, testToken, "drafts"); code != 200 {
		t.Fatalf("create = %d %s", code, body)
	}
	page := doReq(t, h, "GET", "/drop/"+id, "", "").Body.String()
	if !strings.Contains(page, ">drafts<") || !strings.Contains(page, `<span class="count">empty</span>`) {
		t.Errorf("empty folder missing or miscounted: %s", page)
	}
	rec := doReq(t, h, "GET", "/drop/"+id+"?dir=drafts", "", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Nothing in this folder.") {
		t.Errorf("empty folder page = %d %s", rec.Code, rec.Body)
	}
	only := createDrop(t, h, "plan")
	if code, body := mkdirReq(t, h, only, testToken, "drafts"); code != 200 {
		t.Fatalf("create = %d %s", code, body)
	}
	page = doReq(t, h, "GET", "/drop/"+only, "", "").Body.String()
	if strings.Contains(page, "No files yet") || !strings.Contains(page, ">drafts<") {
		t.Errorf("a folders-only drop should show its folder rows: %s", page)
	}
}

// A visitor takes one folder home without opening it (the row's own Download)
// and from inside it (the second button). The whole-drop button stays: the
// folder one is an addition to it, not a replacement.
func TestListingOffersEachFolderAsItsOwnZip(t *testing.T) {
	h := newTestAPI(t)
	id, _ := dropWithFiles(t, h, "multi", map[string]string{
		"evidence/a.txt": "alpha",
		"evidence/b.txt": "bravo",
		"notes.txt":      "note",
	})
	root := doReq(t, h, "GET", "/drop/"+id, "", "").Body.String()
	if !strings.Contains(root, `href="/zip/`+id+`">Download all`) {
		t.Errorf("root page lost Download all: %s", root)
	}
	if !strings.Contains(root, `href="/zip/`+id+`?dir=evidence">Download`) {
		t.Errorf("folder row has no Download: %s", root)
	}
	if strings.Contains(root, "Download this folder") {
		t.Errorf("the root IS the whole drop; it needs no folder button: %s", root)
	}
	inside := doReq(t, h, "GET", "/drop/"+id+"?dir=evidence", "", "").Body.String()
	if !strings.Contains(inside, `href="/zip/`+id+`?dir=evidence">Download this folder`) {
		t.Errorf("folder page has no folder button: %s", inside)
	}
}

// An empty folder record has nothing to archive, and the route refuses it, so
// the row offers no link into that refusal.
func TestListingOffersNoZipForAnEmptyFolder(t *testing.T) {
	h := newTestAPI(t)
	id := createDrop(t, h, "site")
	uploadGetSlug(t, h, id, "a.txt", "a")
	uploadGetSlug(t, h, id, "b.txt", "b")
	if code, body := mkdirReq(t, h, id, testToken, "drafts"); code != 200 {
		t.Fatalf("create = %d %s", code, body)
	}
	root := doReq(t, h, "GET", "/drop/"+id, "", "").Body.String()
	if strings.Contains(root, "dir=drafts\">Download") {
		t.Errorf("empty folder row offers a download: %s", root)
	}
	inside := doReq(t, h, "GET", "/drop/"+id+"?dir=drafts", "", "").Body.String()
	if strings.Contains(inside, "Download this folder") {
		t.Errorf("empty folder page offers a download: %s", inside)
	}
}
