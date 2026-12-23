package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReplaceAllCollapsesShareToNewFile(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "batch")
	uploadGetSlug(t, h, id, "a.txt", "aaa")
	uploadGetSlug(t, h, id, "b.txt", "bbb")

	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/fresh.png?replaceAll=1", testToken, "img-bytes")
	if rec.Code != 201 {
		t.Fatalf("replaceAll upload = %d %s", rec.Code, rec.Body)
	}

	get := doReq(t, h, "GET", "/api/shares/"+id, testToken, "")
	var sh struct {
		Files []struct {
			Path string `json:"path"`
			Slug string `json:"slug"`
		} `json:"files"`
	}
	unmarshal(t, get, &sh)
	if len(sh.Files) != 1 || sh.Files[0].Path != "fresh.png" {
		t.Fatalf("files = %+v, want just fresh.png", sh.Files)
	}
	// The collapsed share serves the new bytes publicly.
	dl := doReq(t, h, "GET", "/download/"+id+"/"+sh.Files[0].Slug, "", "")
	if dl.Code != 200 || dl.Body.String() != "img-bytes" {
		t.Fatalf("download = %d %q", dl.Code, dl.Body)
	}
}

func TestReplaceAllSingleFileKeepsLink(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "one")
	oldSlug := uploadGetSlug(t, h, id, "old.txt", "old bytes")

	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/new.txt?replaceAll=1", testToken, "new bytes")
	if rec.Code != 201 {
		t.Fatalf("replaceAll upload = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Slug string `json:"slug"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Slug != oldSlug {
		t.Fatalf("slug = %s, want inherited %s", out.Slug, oldSlug)
	}
	// The link that was already sent serves the NEW content.
	dl := doReq(t, h, "GET", "/download/"+id+"/"+oldSlug, "", "")
	if dl.Code != 200 || dl.Body.String() != "new bytes" {
		t.Fatalf("old link after replace = %d %q", dl.Code, dl.Body)
	}
	if cd := dl.Header().Get("Content-Disposition"); !strings.Contains(cd, "new.txt") {
		t.Fatalf("Content-Disposition = %q, want the new name", cd)
	}
}

func TestReplaceAllResumableUpload(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "one")
	oldSlug := uploadGetSlug(t, h, id, "old.txt", "old")

	// Two ranged chunks; replaceAll must apply on the committing PUT.
	put := "/api/shares/" + id + "/files/big.bin?replaceAll=1"
	c1 := doReqResume(t, h, put, "AAAA", "0", "8")
	if c1.Code != 202 {
		t.Fatalf("chunk1 = %d %s", c1.Code, c1.Body)
	}
	c2 := doReqResume(t, h, put, "BBBB", "4", "8")
	if c2.Code != 201 {
		t.Fatalf("chunk2 = %d %s", c2.Code, c2.Body)
	}
	var out struct {
		Slug string `json:"slug"`
	}
	json.Unmarshal(c2.Body.Bytes(), &out)
	if out.Slug != oldSlug {
		t.Fatalf("slug = %s, want inherited %s", out.Slug, oldSlug)
	}
	dl := doReq(t, h, "GET", "/download/"+id+"/"+oldSlug, "", "")
	if dl.Body.String() != "AAAABBBB" {
		t.Fatalf("content = %q", dl.Body)
	}
}

func TestReplaceAllRejectsCombinedWithReplaces(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "x")
	uploadGetSlug(t, h, id, "a.txt", "a")

	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/b.txt?replaceAll=1&replaces=a.txt", testToken, "b")
	if rec.Code != 400 {
		t.Fatalf("replaceAll+replaces = %d, want 400", rec.Code)
	}
}

// A whole-share replace by someone the share is shared with, holding Edit,
// replaces the file and leaves the share's name, which only its owner
// changes, as it was; the owner's own replace renames a share named after
// its sole file.
func TestReplaceAllByAGranteeKeepsTheSharesName(t *testing.T) {
	p := newPeopleFix(t)
	id := p.newShare(t, "alice", "report.pdf")
	if rec := doReq(t, p.f.h, "PUT", "/api/shares/"+id+"/files/report.pdf", p.tok["alice"], "v1"); rec.Code != 201 {
		t.Fatalf("alice's upload = %d %s", rec.Code, rec.Body)
	}
	p.share = id
	p.add(t, "alice", `{"people":[{"kind":"user","name":"bob","add":true,"edit":true}]}`)
	if rec := doReq(t, p.f.h, "PUT", "/api/shares/"+id+"/files/draft.pdf?replaceAll=1", p.tok["bob"], "v2"); rec.Code != 201 {
		t.Fatalf("bob's replace = %d %s", rec.Code, rec.Body)
	}
	name := func() string {
		d, err := p.f.db.Share(id)
		if err != nil {
			t.Fatal(err)
		}
		if len(d.Files) != 1 {
			t.Fatalf("files = %+v, want one", d.Files)
		}
		return d.Name + " holds " + d.Files[0].Path
	}
	if got := name(); got != "report.pdf holds draft.pdf" {
		t.Fatalf("after bob's replace the share is %q", got)
	}
	if rec := doReq(t, p.f.h, "PUT", "/api/shares/"+id+"/files/report.pdf?replaceAll=1", p.tok["alice"], "v3"); rec.Code != 201 {
		t.Fatalf("alice's replace = %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, p.f.h, "PUT", "/api/shares/"+id+"/files/final.pdf?replaceAll=1", p.tok["alice"], "v4"); rec.Code != 201 {
		t.Fatalf("alice's second replace = %d %s", rec.Code, rec.Body)
	}
	if got := name(); got != "final.pdf holds final.pdf" {
		t.Fatalf("after alice's replace the share is %q", got)
	}
}

// A replace-all whose file lands on a path the share already holds is an
// overwrite: that file keeps its own slug, so its sent link serves the new
// bytes, and no removed file's slug is handed to it, so a link sent for a
// removed file stops serving rather than opening the replacement.
func TestReplaceAllOverAFileTheShareHoldsKeepsItsOwnLink(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "pair")
	otherSlug := uploadGetSlug(t, h, id, "notes.md", "# notes")
	ownSlug := uploadGetSlug(t, h, id, "photo.bin", "old photo")

	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/photo.bin?replaceAll=1", testToken, "the new photo bytes")
	if rec.Code != 201 {
		t.Fatalf("replaceAll upload = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Slug string `json:"slug"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Slug != ownSlug {
		t.Fatalf("slug = %s, want the file's own %s (notes.md's was %s)", out.Slug, ownSlug, otherSlug)
	}
	if dl := doReq(t, h, "GET", "/download/"+id+"/"+ownSlug, "", ""); dl.Code != 200 || dl.Body.String() != "the new photo bytes" {
		t.Fatalf("own link after replace = %d %q", dl.Code, dl.Body)
	}
	if dl := doReq(t, h, "GET", "/download/"+id+"/"+otherSlug, "", ""); dl.Code != 404 {
		t.Fatalf("removed file's link after replace = %d %q, want 404", dl.Code, dl.Body)
	}
}
