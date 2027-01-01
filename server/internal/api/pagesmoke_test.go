package api

import (
	"regexp"
	"strings"
	"testing"
)

// The pages are embedded, so a missing or unparsable file is a build-time
// mistake. This proves each one is present, parses, and still carries the
// shared brand tokens and wordmark rather than a marker nobody expanded.
func TestEveryPageEmbedsAndKeepsItsBrand(t *testing.T) {
	for _, tc := range []struct {
		name string
		tmpl interface{ Name() string }
	}{
		{"gallery", galleryTmpl}, {"listing", listingTmpl},
		{"not-found", notFoundTmpl}, {"join", joinTmpl}, {"pw", passwordFormTmpl},
		{"locked", lockedOutTmpl}, {"card", cardTmpl},
		{"receive", inboxTmpl}, {"waiting", waitingTmpl},
		{"unavailable", unavailableTmpl}, {"player", playerTmpl}, {"ticket-refused", ticketRefusedTmpl},
		{"address-pending", addressPendingTmpl},
	} {
		if tc.tmpl == nil || tc.tmpl.Name() != tc.name {
			t.Errorf("%s: template missing or misnamed", tc.name)
		}
	}
	// The pages whose light palette is the shared one ask for it rather than
	// carrying a copy, and none of them re-defines the wordmark. notfound.html
	// is deliberately absent: its palette genuinely differs (--paper #f7f7fa).
	for _, f := range []string{"listing.html", "waiting.html", "inbox.html", "gallery.html", "unavailable.html", "ticketrefused.html", "addresspending.html", "linksoff.html", "busy.html", "player.html"} {
		b, err := pageFS.ReadFile("pages/" + f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if !strings.Contains(string(b), `{{template "brandTokens"}}`) {
			t.Errorf("%s does not ask for the shared tokens", f)
		}
		if !strings.Contains(string(b), `{{template "brandTokensDark"}}`) {
			t.Errorf("%s does not ask for the shared dark accent", f)
		}
		if regexp.MustCompile(`--(on-)?accent(-hover)?\s*:`).Match(b) {
			t.Errorf("%s re-declares a shared token instead of using the partial", f)
		}
		if strings.Contains(string(b), `{{define "mark"}}`) {
			t.Errorf("%s re-defines the wordmark instead of sharing it", f)
		}
	}
}

// Rendered output, not just file content: the marker has to become CSS and the
// wordmark has to become the product mark, or the pages ship a literal comment
// and a missing logo.
func TestASharedPageRendersItsBrand(t *testing.T) {
	var sb strings.Builder
	if err := waitingTmpl.Execute(&sb, waitingData{ID: "abc", Title: "x"}); err != nil {
		t.Fatal(err)
	}
	out := sb.String()
	for _, want := range []string{
		"--accent: #1D1D1F", "--on-accent: #FFFFFF", "--paper: #FFFFFF",
		"--accent: #F2F2F2", "--on-accent: #111111",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered page is missing %q", want)
		}
	}
	// The product mark: icon.svg's white tile and near-black glyph. A page
	// that cannot reach the shared define renders neither.
	if !strings.Contains(out, `fill="#1d1d1f" d="M416.82 187.3`) {
		t.Error("the wordmark did not render")
	}
}

// The visitor pages are black and white: the accent is ink, and nothing a
// visitor sees is drawn in the blues the pages once carried (the accent, its
// hover, the folder mark's tint). Walks every page and the shared partials,
// so a new page cannot bring a blue back.
func TestNoVisitorPageIsBlue(t *testing.T) {
	blue := regexp.MustCompile(`(?i)#(0071e3|0077ed|2f86f6|007aff|0a84ff|0066cc)\b`)
	if m := blue.FindString(brandPartials); m != "" {
		t.Errorf("the shared partials carry %s", m)
	}
	files, err := pageFS.ReadDir("pages")
	if err != nil || len(files) == 0 {
		t.Fatalf("pages: %v (%d files)", err, len(files))
	}
	for _, f := range files {
		src, err := pageFS.ReadFile("pages/" + f.Name())
		if err != nil {
			t.Fatal(err)
		}
		if m := blue.FindString(string(src)); m != "" {
			t.Errorf("%s carries %s", f.Name(), m)
		}
	}
}
