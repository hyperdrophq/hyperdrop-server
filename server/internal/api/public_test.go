package api

import (
	"net/http"
	"strings"
	"testing"
)

// shareWithFiles creates a share, uploads the files, and returns the share
// id plus each file's public slug (public URLs carry ONLY slugs).
func shareWithFiles(t *testing.T, h http.Handler, name string, files map[string]string) (string, map[string]string) {
	t.Helper()
	id := createShare(t, h, name)
	slugs := map[string]string{}
	for path, content := range files {
		slugs[path] = uploadGetSlug(t, h, id, path, content)
	}
	return id, slugs
}

func TestViewKnownExtension(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "pics", map[string]string{"a.png": "\x89PNG fake"})
	rec := doReq(t, h, "GET", "/v/"+id+"/"+slugs["a.png"], "", "")
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/png" {
		t.Errorf("Content-Type = %q, want image/png", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `inline; filename=a.png` {
		t.Errorf("Content-Disposition = %q", cd)
	}
}

func TestViewUnknownExtensionSniffsText(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "logs", map[string]string{"file.xyz123": "plain text content here"})
	rec := doReq(t, h, "GET", "/v/"+id+"/"+slugs["file.xyz123"], "", "")
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q, want text/plain*", ct)
	}
}

func TestViewUnknownBinaryIsOctetStream(t *testing.T) {
	h := newTestAPI(t)
	bin := string([]byte{0x00, 0x01, 0x02, 0xff, 0xfe, 0x00, 0x10})
	id, slugs := shareWithFiles(t, h, "bin", map[string]string{"blob.qqq": bin})
	rec := doReq(t, h, "GET", "/v/"+id+"/"+slugs["blob.qqq"], "", "")
	if ct := rec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Errorf("Content-Type = %q, want application/octet-stream", ct)
	}
}

func TestDownloadIsAttachment(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "dl", map[string]string{"a.png": "x"})
	rec := doReq(t, h, "GET", "/d/"+id+"/"+slugs["a.png"], "", "")
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename=a.png` {
		t.Errorf("Content-Disposition = %q", cd)
	}
}

func TestNonASCIIFilenameEncoded(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "ru")
	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/%D0%BE%D1%82%D1%87%D1%91%D1%82.txt", testToken, "данные")
	if rec.Code != 201 {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body)
	}
	sh := doReq(t, h, "GET", "/s/"+id, "", "")
	slug := strings.TrimPrefix(sh.Header().Get("Location"), "/v/"+id+"/")
	rec = doReq(t, h, "GET", "/d/"+id+"/"+slug, "", "")
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	cd := rec.Header().Get("Content-Disposition")
	if !strings.Contains(cd, "filename*=utf-8''") {
		t.Errorf("Content-Disposition = %q, want RFC2231 filename*", cd)
	}
}

func TestRangeRequest(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, "range", map[string]string{"data.bin": "0123456789"})
	req := doReqWithHeader(t, h, "GET", "/v/"+id+"/"+slugs["data.bin"], "Range", "bytes=0-1")
	if req.Code != 206 {
		t.Fatalf("status = %d, want 206", req.Code)
	}
	if body := req.Body.String(); body != "01" {
		t.Errorf("body = %q, want 01", body)
	}
}

func TestPublicRoutes404(t *testing.T) {
	h := newTestAPI(t)
	id, _ := shareWithFiles(t, h, "x", map[string]string{"a.txt": "x"})
	for _, p := range []string{
		"/v/zzzzzzzzzz/00000000-0000-4000-8000-000000000000",
		"/v/" + id + "/00000000-0000-4000-8000-000000000000", // unknown slug
		"/v/" + id + "/a.txt",                                // filenames are NOT routable
		"/d/zzzzzzzzzz/whatever",
	} {
		if rec := doReq(t, h, "GET", p, "", ""); rec.Code != 404 {
			t.Errorf("GET %s = %d, want 404", p, rec.Code)
		}
	}
}
