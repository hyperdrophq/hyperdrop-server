package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestSingleFileShareStillRedirects(t *testing.T) {
	h, _, _ := newMultiUserAPI(t)
	id, _ := shareWithFiles(t, h, "one", map[string]string{"a.txt": "alpha"})
	rec := doReq(t, h, "GET", "/share/"+id, "", "")
	if rec.Code != http.StatusFound {
		t.Fatalf("single-file /share → %d, want 302", rec.Code)
	}
}

// An explicit folder with nothing in it is a row marked empty, its own page
// says so, and a share of folders alone shows folder rows rather than
// "No files yet".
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
	if !strings.Contains(page, ">drafts<") || !strings.Contains(page, `<span class="count">empty</span>`) {
		t.Errorf("empty folder missing or miscounted: %s", page)
	}
	rec := doReq(t, h, "GET", "/share/"+id+"?dir=drafts", "", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Nothing in this folder.") {
		t.Errorf("empty folder page = %d %s", rec.Code, rec.Body)
	}
	only := createShare(t, h, "plan")
	if code, body := mkdirReq(t, h, only, testToken, "drafts"); code != 200 {
		t.Fatalf("create = %d %s", code, body)
	}
	page = doReq(t, h, "GET", "/share/"+only, "", "").Body.String()
	if strings.Contains(page, "No files yet") || !strings.Contains(page, ">drafts<") {
		t.Errorf("a folders-only share should show its folder rows: %s", page)
	}
}
