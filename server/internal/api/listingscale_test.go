package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// What a browser actually receives for a big share. The listing renders EVERY
// entry into one HTML document with no pagination — so the page weight, and the
// server-side render time, grow with the file count. This measures both so the
// ceiling is a number.
func TestListingPageWeightScales(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	// Capped at the manifest limit — past that a share can only be built by
	// uploading, which this measurement doesn't need.
	for _, n := range []int{100, 1000, 5000, maxManifestFiles} {
		t.Run(fmt.Sprint(n, "-files"), func(t *testing.T) {
			h, _, _ := newMultiUserAPI(t)
			type spec struct {
				Path string `json:"path"`
				Size int64  `json:"size"`
			}
			specs := make([]spec, n)
			for i := range specs {
				specs[i] = spec{Path: fmt.Sprintf("dir%03d/sub%02d/file%06d.bin", i%100, i%20, i), Size: int64(i * 1024)}
			}
			raw, err := json.Marshal(map[string]any{"name": "big", "folder": true, "files": specs})
			if err != nil {
				t.Fatal(err)
			}
			body := string(raw)
			rec := doReq(t, h, "POST", "/api/shares", testToken, body)
			if rec.Code != http.StatusCreated {
				t.Fatalf("create → %d: %.200s", rec.Code, rec.Body)
			}
			var out struct{ ID string }
			unmarshal(t, rec, &out)

			start := time.Now()
			page := doReq(t, h, "GET", "/share/"+out.ID, "", "")
			render := time.Since(start)
			if page.Code != http.StatusOK {
				t.Fatalf("listing → %d", page.Code)
			}
			html := page.Body.String()
			rows := strings.Count(html, `class="row"`)
			t.Logf("%6d files: HTML %7.2f MiB | render %8s | rows %d | <details> %d",
				n, float64(len(html))/(1<<20), render.Round(time.Millisecond), rows,
				strings.Count(html, "<details"))
			if rows != n {
				t.Errorf("rendered %d rows for %d files — pagination or truncation?", rows, n)
			}
		})
	}
}
