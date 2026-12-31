package main

import (
	"io/fs"
	"strings"
	"testing"

	"hyperdrop/servermanagement/page"
)

// The window and the page carry one name, so the title bar never changes
// when the page loads.
func TestTheWindowAndThePageShareTheirTitle(t *testing.T) {
	html, err := fs.ReadFile(page.Assets, "index.html")
	if err != nil {
		t.Fatal(err)
	}
	if windowTitle != "HyperDrop Server Management" || !strings.Contains(string(html), "<title>"+windowTitle+"</title>") {
		t.Fatalf("window %q, page lacks the same title", windowTitle)
	}
}
