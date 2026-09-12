package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// A normal share opens expanded and needs no filter; a big one opens collapsed
// (the browser would otherwise lay out thousands of rows at once) and gains the
// name filter, because a thousand rows can't be scanned by eye.
func TestListingCollapseAndFilterThresholds(t *testing.T) {
	build := func(t *testing.T, n int) string {
		t.Helper()
		h, _, _ := newMultiUserAPI(t)
		files := map[string]string{}
		for i := 0; i < n; i++ {
			files[fmt.Sprintf("dir%02d/f%05d.txt", i%8, i)] = "x"
		}
		id, _ := shareWithFiles(t, h, "bundle", files)
		return doReq(t, h, "GET", "/share/"+id, "", "").Body.String()
	}

	small := build(t, 10)
	if !strings.Contains(small, `<details class="dir" open>`) {
		t.Error("a small share should open expanded")
	}
	if strings.Contains(small, `id="q"`) {
		t.Error("a 10-file share should not get a filter box")
	}

	mid := build(t, listingFilterAbove)
	if !strings.Contains(mid, `id="q"`) {
		t.Errorf("a %d-file share should get the filter box", listingFilterAbove)
	}
	if !strings.Contains(mid, `<details class="dir" open>`) {
		t.Errorf("a %d-file share is still small enough to open expanded", listingFilterAbove)
	}

	big := build(t, listingCollapseAbove+1)
	if strings.Contains(big, `<details class="dir" open>`) {
		t.Errorf("a %d-file share must open collapsed", listingCollapseAbove+1)
	}
	if !strings.Contains(big, `id="q"`) {
		t.Error("a big share needs the filter box")
	}
	// The filter must know each directory's true total so it can report
	// "N matching" without losing the real count.
	if !strings.Contains(big, `data-total=`) {
		t.Error("directory counts must carry data-total for the filter")
	}
}

// Single-file shares redirect straight to the file and never render a listing,
// so none of the above applies to them.
func TestSingleFileShareStillRedirects(t *testing.T) {
	h, _, _ := newMultiUserAPI(t)
	id, _ := shareWithFiles(t, h, "one", map[string]string{"a.txt": "alpha"})
	rec := doReq(t, h, "GET", "/share/"+id, "", "")
	if rec.Code != http.StatusFound {
		t.Fatalf("single-file /share → %d, want 302", rec.Code)
	}
}

// Searching a FOLDER name must find the folder and everything inside it.
// Before this, matching was file-names-only, so typing the name of a folder
// that plainly exists in the listing returned "0 of N match".
func TestListingFilterMatchesFolderNames(t *testing.T) {
	h, _, _ := newMultiUserAPI(t)
	files := map[string]string{}
	for i := 0; i < listingFilterAbove+5; i++ {
		files[fmt.Sprintf("Archive/2024/beta/script-%04d.json", i)] = "x"
	}
	id, _ := shareWithFiles(t, h, "bundle", files)
	page := doReq(t, h, "GET", "/share/"+id, "", "").Body.String()

	if !strings.Contains(page, `id="q"`) {
		t.Fatal("no filter box on a share this size")
	}
	// The script must consider directory names, and treat everything under a
	// matching directory as a match.
	for _, want := range []string{
		"dirNames", // folder names are collected
		"selfHit",  // a folder can match on its own name
		"inHitDir", // …and that match propagates to its descendants
	} {
		if !strings.Contains(page, want) {
			t.Errorf("filter script missing %q — folder matching is not wired up", want)
		}
	}
	// The placeholder should say what it actually searches.
	if !strings.Contains(page, "folder name") {
		t.Error("the filter placeholder still claims it only searches file names")
	}
}

// An explicit folder with nothing in it is still on the page, marked empty,
// and a share of folders alone shows the tree rather than "No files yet".
func TestListingRendersAnEmptyFolder(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "site")
	// Two files, so the link lists rather than opening the one file.
	uploadGetSlug(t, h, id, "a.txt", "a")
	uploadGetSlug(t, h, id, "b.txt", "b")
	if code, body := mkdirReq(t, h, id, testToken, "drafts"); code != 200 {
		t.Fatalf("create = %d %s", code, body)
	}
	page := doReq(t, h, "GET", "/share/"+id, "", "").Body.String()
	if !strings.Contains(page, "<span>drafts</span>") || !strings.Contains(page, `data-total="0">empty</span>`) {
		t.Errorf("empty folder missing or miscounted: %s", page)
	}
	only := createShare(t, h, "plan")
	if code, body := mkdirReq(t, h, only, testToken, "drafts"); code != 200 {
		t.Fatalf("create = %d %s", code, body)
	}
	page = doReq(t, h, "GET", "/share/"+only, "", "").Body.String()
	if strings.Contains(page, "No files yet") || !strings.Contains(page, "<span>drafts</span>") {
		t.Errorf("a folders-only share should show its tree: %s", page)
	}
}
