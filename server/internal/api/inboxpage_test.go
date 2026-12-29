package api

import (
	"strings"
	"testing"
)

// inboxZone is the drop area of an open inbox's page: the markup from
// id="zone" to the element's closing tag.
func inboxZone(t *testing.T, body string) string {
	t.Helper()
	start := strings.Index(body, `<div id="zone"`)
	if start < 0 {
		t.Fatalf("no drop area on the page:\n%s", body)
	}
	end := strings.Index(body[start:], "</div>")
	if end < 0 {
		t.Fatalf("the drop area never closes:\n%s", body[start:])
	}
	return body[start : start+end]
}

// The drop area holds the words, an upload glyph and a real button that opens
// the file picker, so a sender who cannot drag still sees what to press.
func TestTheInboxPageOffersAChooseFilesButton(t *testing.T) {
	h := newTestAPI(t)
	id := createInbox(t, h, `{"name":"photos","receive":true}`)
	rec := doReq(t, h, "GET", "/receive/"+id, "", "")
	if rec.Code != 200 {
		t.Fatalf("page = %d %s", rec.Code, rec.Body)
	}
	zone := inboxZone(t, rec.Body.String())
	for _, want := range []string{`<svg`, `Drop files here`, `<button id="choose" type="button">Choose Files</button>`} {
		if !strings.Contains(zone, want) {
			t.Errorf("the drop area lacks %q:\n%s", want, zone)
		}
	}
	if strings.Contains(zone, "click to choose") {
		t.Errorf("the drop area still asks for a click on itself:\n%s", zone)
	}
}

// The whole page takes a drop, and lights its edge while files are dragged
// over it; on a touch screen the words go and the button stays.
func TestTheInboxPageTakesADropAnywhere(t *testing.T) {
	h := newTestAPI(t)
	id := createInbox(t, h, `{"name":"photos","receive":true}`)
	body := doReq(t, h, "GET", "/receive/"+id, "", "").Body.String()
	for _, want := range []string{
		`document.addEventListener("dragenter"`,
		`document.addEventListener("dragover"`,
		`document.addEventListener("dragleave"`,
		`document.addEventListener("drop"`,
		`choose.addEventListener("click"`,
		`@media (hover: none)`,
		`html.dragging`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the inbox page lacks %q", want)
		}
	}
	// Dragged text or a link is left to the browser: only a drag carrying
	// files is consumed.
	if !strings.Contains(body, "document.addEventListener(\"drop\", function (e) {\n  if (!carriesFiles(e)) return;") {
		t.Error("the page's drop handler consumes drags that carry no files")
	}
	if strings.Contains(body, `zone.addEventListener("drop"`) {
		t.Error("the drop area still takes the drop on its own")
	}
}
