package api

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDropStatus creates a drop with a manifest of 2 files (sizes 5 and
// 10), uploads only the first, and checks the poll endpoint reports partial
// progress with per-file detail, then uploads the second and checks it
// flips to complete.
func TestDropStatus(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/drops", testToken,
		`{"name":"s","files":[{"path":"a.txt","size":5},{"path":"b.txt","size":10}]}`)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var cr struct {
		ID    string `json:"id"`
		Files []struct {
			Path string `json:"path"`
			Slug string `json:"slug"`
		} `json:"files"`
	}
	unmarshal(t, rec, &cr)
	if len(cr.Files) != 2 {
		t.Fatalf("expected 2 files in manifest, got %d: %+v", len(cr.Files), cr.Files)
	}
	slugB := cr.Files[1].Slug
	if slugB == "" {
		t.Fatalf("pending file b.txt has no pre-minted slug: %+v", cr.Files)
	}

	// Upload the first file (5 bytes) only.
	up := doReq(t, h, "PUT", "/api/drops/"+cr.ID+"/files/a.txt", testToken, "aaaaa")
	if up.Code != 201 {
		t.Fatalf("upload a.txt = %d %s", up.Code, up.Body)
	}

	// Public poll, with no Authorization header.
	st := doReq(t, h, "GET", "/drop/"+cr.ID+"/status", "", "")
	if st.Code != 200 {
		t.Fatalf("status = %d %s", st.Code, st.Body)
	}
	if cc := st.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	var out struct {
		Complete      bool  `json:"complete"`
		UploadedBytes int64 `json:"uploadedBytes"`
		TotalBytes    int64 `json:"totalBytes"`
		Files         []struct {
			Slug     string `json:"slug"`
			Path     string `json:"path"`
			Size     int64  `json:"size"`
			Bytes    int64  `json:"bytes"`
			Complete bool   `json:"complete"`
		} `json:"files"`
	}
	unmarshal(t, st, &out)
	if out.Complete {
		t.Fatalf("expected incomplete, got complete: %+v", out)
	}
	if out.UploadedBytes != 5 || out.TotalBytes != 15 {
		t.Fatalf("uploadedBytes=%d totalBytes=%d, want 5/15", out.UploadedBytes, out.TotalBytes)
	}
	if len(out.Files) != 2 {
		t.Fatalf("expected 2 files, got %d: %+v", len(out.Files), out.Files)
	}
	if out.Files[0].Bytes != 5 || out.Files[0].Size != 5 || !out.Files[0].Complete {
		t.Fatalf("files[0] (committed a.txt) = %+v, want bytes=5 size=5 complete=true", out.Files[0])
	}
	if out.Files[1].Bytes != 0 || out.Files[1].Complete {
		t.Fatalf("files[1] (pending b.txt, no .part) = %+v, want bytes=0 complete=false", out.Files[1])
	}
	if out.Files[1].Slug != slugB {
		t.Fatalf("files[1].slug = %q, want create-response slug %q", out.Files[1].Slug, slugB)
	}

	// Upload the second file: status should flip to complete.
	up2 := doReq(t, h, "PUT", "/api/drops/"+cr.ID+"/files/b.txt", testToken, "0123456789")
	if up2.Code != 201 {
		t.Fatalf("upload b.txt = %d %s", up2.Code, up2.Body)
	}
	st2 := doReq(t, h, "GET", "/drop/"+cr.ID+"/status", "", "")
	var out2 struct {
		Complete      bool  `json:"complete"`
		UploadedBytes int64 `json:"uploadedBytes"`
	}
	unmarshal(t, st2, &out2)
	if !out2.Complete || out2.UploadedBytes != 15 {
		t.Fatalf("after both uploads: complete=%v uploadedBytes=%d, want true/15", out2.Complete, out2.UploadedBytes)
	}
}

// TestDropStatusMidUpload starts a resumable (offset-mode) upload partway
// and checks the poll endpoint reports the on-disk .part bytes.
func TestDropStatusMidUpload(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/drops", testToken,
		`{"name":"s","files":[{"path":"a.txt","size":10}]}`)
	var cr struct{ ID string }
	unmarshal(t, rec, &cr)

	req := doReqResume(t, h, "/api/drops/"+cr.ID+"/files/a.txt", "aaaa", "0", "10")
	if req.Code != 202 {
		t.Fatalf("partial upload = %d %s", req.Code, req.Body)
	}

	st := doReq(t, h, "GET", "/drop/"+cr.ID+"/status", "", "")
	if st.Code != 200 {
		t.Fatalf("status = %d %s", st.Code, st.Body)
	}
	var out struct {
		Complete bool `json:"complete"`
		Files    []struct {
			Bytes    int64 `json:"bytes"`
			Complete bool  `json:"complete"`
		} `json:"files"`
	}
	unmarshal(t, st, &out)
	if out.Complete {
		t.Fatal("expected incomplete mid-upload")
	}
	if len(out.Files) != 1 || out.Files[0].Bytes != 4 || out.Files[0].Complete {
		t.Fatalf("files = %+v, want one entry bytes=4 complete=false", out.Files)
	}
}

// TestDropStatusPassword checks the 401 is JSON (never the HTML password
// form) without a valid access cookie, and that the endpoint serves normally
// once the cookie is set via POST /unlock/{id} (gate_test.go's flow).
func TestDropStatusPassword(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/drops", testToken, `{"name":"secret","password":"hunter2"}`)
	var cr struct{ ID string }
	unmarshal(t, rec, &cr)

	// No cookie → 401 JSON, not the HTML form.
	bare := doReq(t, h, "GET", "/drop/"+cr.ID+"/status", "", "")
	if bare.Code != 401 {
		t.Fatalf("status without cookie = %d, want 401", bare.Code)
	}
	if ct := bare.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if strings.Contains(strings.ToLower(bare.Body.String()), "<form") {
		t.Fatalf("401 body looks like the HTML password form: %s", bare.Body)
	}

	// Obtain the access cookie the same way gate_test.go does.
	body := url.Values{"password": {"hunter2"}, "next": {"/drop/" + cr.ID}}.Encode()
	sub := doReqForm(t, h, "POST", "/unlock/"+cr.ID, body)
	if sub.Code != 303 {
		t.Fatalf("password submit = %d, want 303", sub.Code)
	}
	cookie := sub.Header().Get("Set-Cookie")
	if cookie == "" {
		t.Fatal("no access cookie set")
	}

	authed := doReqWithHeader(t, h, "GET", "/drop/"+cr.ID+"/status", "Cookie", strings.SplitN(cookie, ";", 2)[0])
	if authed.Code != 200 {
		t.Fatalf("status with cookie = %d %s", authed.Code, authed.Body)
	}
}

// TestDropStatusGone checks an unknown drop id 404s with a JSON body.
func TestDropStatusGone(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "GET", "/drop/doesnotexist/status", "", "")
	if rec.Code != 404 {
		t.Fatalf("status for unknown id = %d, want 404", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
}

// TestDropStatusUnavailableSource checks a linked drop whose source folder
// is gone answers a plain JSON unavailable body on the poll route, 200 with
// {"unavailable":true}, not the HTML unavailable page: the waiting page's
// fetch() calls res.json() on every answer, and an HTML body would throw
// there instead of ever reaching the page that would show the visitor what
// happened.
func TestDropStatusUnavailableSource(t *testing.T) {
	h, b, vol := linkedTestAPI(t)
	id := linkedDrop(t, b, "photo/2024")
	os.RemoveAll(filepath.Join(vol, "photo"))

	rec := doReq(t, h, "GET", "/drop/"+id+"/status", "", "")
	if rec.Code != 200 {
		t.Fatalf("status = %d %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if body := strings.TrimSpace(rec.Body.String()); body != `{"unavailable":true}` {
		t.Fatalf("body = %s, want {\"unavailable\":true}", body)
	}
}
