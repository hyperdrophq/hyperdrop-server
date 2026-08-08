package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCreateNoteShare(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"my note","kind":"note"}`)
	if rec.Code != 201 {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body)
	}
	var resp struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	}
	unmarshal(t, rec, &resp)
	if resp.Kind != "note" {
		t.Fatalf("kind = %q, want note", resp.Kind)
	}

	if rec := doReq(t, h, "POST", "/api/shares", testToken, `{"kind":"bogus"}`); rec.Code != 400 {
		t.Fatalf("bogus kind: status = %d, want 400", rec.Code)
	}
}

func TestNotePage(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"my note","kind":"note"}`)
	var created struct {
		ID string `json:"id"`
	}
	unmarshal(t, rec, &created)
	id := created.ID

	// No envelope yet → 404 (not the listing, not a broken page).
	if w := doReq(t, h, "GET", "/share/"+id, "", ""); w.Code != 404 {
		t.Fatalf("empty note: status = %d, want 404", w.Code)
	}

	envelope := `{"v":1,"alg":"AES-256-GCM","nonce":"AAA=","ct":"BBB="}`
	rec = doReq(t, h, "PUT", "/api/shares/"+id+"/files/note.hdnote", testToken, envelope)
	if rec.Code != 201 {
		t.Fatalf("envelope upload: %d %s", rec.Code, rec.Body)
	}
	var up struct {
		Slug string `json:"slug"`
	}
	unmarshal(t, rec, &up)

	w := doReq(t, h, "GET", "/share/"+id, "", "")
	if w.Code != 200 {
		t.Fatalf("note page: status = %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "Encrypted note") || !strings.Contains(body, "/share/"+id+"/note") {
		t.Fatalf("note page missing decrypt UI or envelope URL:\n%s", body)
	}
	if !strings.Contains(body, "my note") {
		t.Fatal("note page missing title")
	}

	// The zip route refuses note shares.
	if w := doReq(t, h, "GET", "/zip/"+id, "", ""); w.Code != 404 {
		t.Fatalf("zip of note: status = %d, want 404", w.Code)
	}
	// The raw envelope stays fetchable (the page's JS needs it).
	if w := doReq(t, h, "GET", "/view/"+id+"/"+up.Slug, "", ""); w.Code != 200 || w.Body.String() != envelope {
		t.Fatalf("envelope fetch: %d %q", w.Code, w.Body)
	}
}

func TestNotePagePasswordGate(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"kind":"note","password":"pw"}`)
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	doReq(t, h, "PUT", "/api/shares/"+created.ID+"/files/note.hdnote", testToken, `{"v":1}`)

	w := doReq(t, h, "GET", "/share/"+created.ID, "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "password-protected") {
		t.Fatalf("note page must be password-gated first: %d %s", w.Code, w.Body)
	}
}
