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
		return doReq(t, h, "GET", "/s/"+id, "", "").Body.String()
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
	rec := doReq(t, h, "GET", "/s/"+id, "", "")
	if rec.Code != http.StatusFound {
		t.Fatalf("single-file /s → %d, want 302", rec.Code)
	}
}
