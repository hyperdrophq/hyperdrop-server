package mcpshare

import (
	"slices"
	"strings"
	"testing"
)

func TestDescribeSeparatesViewFromDownload(t *testing.T) {
	html := []string{"browser_required", "quick_look_html_limited"}
	for _, tc := range []struct {
		name, entry, sole string
		listing, media    bool
		count             int
		opens, kind       string
		advisories        []string
	}{
		{"direct HTML", "", "Tour.HTML", false, false, 1, "file", "file", html},
		{"listing of HTML", "", "Tour.html", true, false, 1, "listing", "file", nil},
		{"entry with assets", "site/index.html", "", false, false, 10, "page", "zip", html},
		{"one-item gallery", "", "movie.mp4", false, true, 1, "gallery", "file", []string{"browser_required"}},
		{"stored archive", "", "EXPORT.ZIP", false, false, 1, "file", "zip", []string{"view_downloads_zip"}},
		{"empty listing", "", "", false, false, 0, "listing", "zip", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Describe(tc.entry, tc.listing, tc.media, tc.count, tc.sole)
			if strings.Contains(p.ViewNote, "Quick Look") != slices.Contains(tc.advisories, "browser_required") ||
				strings.Contains(p.ViewNote, "Safari") != slices.Contains(tc.advisories, "quick_look_html_limited") {
				t.Errorf("unexpected view note %q", p.ViewNote)
			}
			if p.Opens != tc.opens || p.Entry != tc.entry || p.DownloadKind != tc.kind || p.PlaybackVerified || !slices.Equal(p.Advisories, tc.advisories) {
				t.Errorf("got %+v", p)
			}
		})
	}
}
