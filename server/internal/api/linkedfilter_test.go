package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type linkedView struct {
	ID    string `json:"id"`
	Files []struct {
		Path string `json:"path"`
		Slug string `json:"slug"`
	} `json:"files"`
	Linked map[string]struct {
		Fixed  bool `json:"fixed"`
		Hidden int  `json:"hidden"`
	} `json:"linked"`
}

// Removing one file of a shared folder hides it from the drop and kills its
// link, touches nothing on disk, and can be undone by showing it again.
func TestHidingALinkedFileThroughPatch(t *testing.T) {
	h, _, vol := linkedTestAPI(t)
	rec := doReq(t, h, "POST", "/api/drops", testToken, `{"source":"photo/2024","name":"trip"}`)
	var made linkedView
	unmarshal(t, rec, &made)
	slugA := ""
	for _, f := range made.Files {
		if f.Path == "a.jpg" {
			slugA = f.Slug
		}
	}
	if slugA == "" {
		t.Fatalf("no a.jpg in %+v", made)
	}
	if rec := doReq(t, h, "GET", "/download/"+made.ID+"/"+slugA, "", ""); rec.Code != 200 {
		t.Fatalf("download before: %d", rec.Code)
	}

	rec = doReq(t, h, "PATCH", "/api/drops/"+made.ID, testToken,
		`{"linked":{"photo/2024":{"hide":["a.jpg"]}}}`)
	if rec.Code != 200 {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body)
	}
	var after linkedView
	unmarshal(t, rec, &after)
	if len(after.Files) != 1 || after.Files[0].Path != "b.jpg" {
		t.Fatalf("files = %+v, want b.jpg alone", after.Files)
	}
	if after.Linked["photo/2024"].Hidden != 1 {
		t.Fatalf("linked = %+v", after.Linked)
	}
	if rec := doReq(t, h, "GET", "/download/"+made.ID+"/"+slugA, "", ""); rec.Code != 404 {
		t.Fatalf("download of a hidden file: %d, want 404", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(vol, "photo/2024/a.jpg")); err != nil {
		t.Fatal("the file on disk was touched")
	}

	rec = doReq(t, h, "PATCH", "/api/drops/"+made.ID, testToken,
		`{"linked":{"photo/2024":{"show":["a.jpg"]}}}`)
	// A fresh struct: linked is omitempty, and decoding into `after` would
	// keep its stale map when the key is absent.
	var shown linkedView
	unmarshal(t, rec, &shown)
	if rec.Code != 200 || len(shown.Files) != 2 || len(shown.Linked) != 0 {
		t.Fatalf("show: %d %+v", rec.Code, shown)
	}
	if rec := doReq(t, h, "GET", "/download/"+made.ID+"/"+slugA, "", ""); rec.Code != 200 {
		t.Fatalf("download after show: %d, want the same link back", rec.Code)
	}
}

// A folder fixed at pick time does not grow with the folder, and the record
// says it is fixed.
func TestFixingALinkedFolderThroughPatch(t *testing.T) {
	h, _, vol := linkedTestAPI(t)
	rec := doReq(t, h, "POST", "/api/drops", testToken, `{"source":"photo/2024","name":"trip"}`)
	var made linkedView
	unmarshal(t, rec, &made)
	rec = doReq(t, h, "PATCH", "/api/drops/"+made.ID, testToken,
		`{"linked":{"photo/2024":{"fixed":true}}}`)
	if rec.Code != 200 {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body)
	}
	os.WriteFile(filepath.Join(vol, "photo/2024/c.jpg"), []byte("c"), 0o644)
	var got linkedView
	unmarshal(t, doReq(t, h, "GET", "/api/drops/"+made.ID, testToken, ""), &got)
	if len(got.Files) != 2 || !got.Linked["photo/2024"].Fixed {
		t.Fatalf("got %+v, want two files and fixed", got)
	}
	rec = doReq(t, h, "PATCH", "/api/drops/"+made.ID, testToken,
		`{"linked":{"photo/2024":{"fixed":false}}}`)
	var live linkedView
	unmarshal(t, rec, &live)
	if rec.Code != 200 || len(live.Files) != 3 || len(live.Linked) != 0 {
		t.Fatalf("live again: %d %+v", rec.Code, live)
	}
}

func TestLinkedEditRefusals(t *testing.T) {
	h, _, _ := linkedTestAPI(t)
	rec := doReq(t, h, "POST", "/api/drops", testToken, `{"source":"photo/2024","name":"trip"}`)
	var made linkedView
	unmarshal(t, rec, &made)
	rec = doReq(t, h, "PATCH", "/api/drops/"+made.ID, testToken,
		`{"linked":{"photo/2099":{"hide":["x"]}}}`)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "not-a-source") {
		t.Fatalf("unknown source: %d %s", rec.Code, rec.Body)
	}
	rec = doReq(t, h, "POST", "/api/drops", testToken, `{"catch":true,"name":"in"}`)
	var catch struct{ ID string }
	unmarshal(t, rec, &catch)
	rec = doReq(t, h, "PATCH", "/api/drops/"+catch.ID, testToken,
		`{"linked":{"photo/2024":{"hide":["x"]}}}`)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "source-exclusive") {
		t.Fatalf("catch: %d %s", rec.Code, rec.Body)
	}
	_ = json.Marshal
}
