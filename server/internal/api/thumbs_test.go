package api

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"net/http"
	"strings"
	"testing"
)

// aJPEG returns a real, decodable JPEG of the given size. The thumbnail route
// refuses anything image/jpeg.DecodeConfig will not read, so tests cannot
// stand in a string.
func aJPEG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.RGBA{R: 200, G: 40, B: 90, A: 255})
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, nil); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// mediaShareWithFile creates a media share holding one committed file and
// returns the share id and the file's slug.
func mediaShareWithFile(t *testing.T, h http.Handler, name, body string) (string, string) {
	t.Helper()
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"Trip","media":true}`)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var created struct {
		ID string `json:"id"`
	}
	json.Unmarshal(rec.Body.Bytes(), &created)
	rec = doReq(t, h, "PUT", "/api/shares/"+created.ID+"/files/"+name, testToken, body)
	if rec.Code != 201 && rec.Code != 200 {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body)
	}
	var up struct {
		Slug string `json:"slug"`
	}
	json.Unmarshal(rec.Body.Bytes(), &up)
	if up.Slug == "" {
		rec = doReq(t, h, "GET", "/api/shares/"+created.ID, testToken, "")
		var sh struct {
			Files []struct {
				Slug string `json:"slug"`
			} `json:"files"`
		}
		json.Unmarshal(rec.Body.Bytes(), &sh)
		up.Slug = sh.Files[0].Slug
	}
	return created.ID, up.Slug
}

func TestThumbRoundTripsOverHTTP(t *testing.T) {
	h := newTestAPI(t)
	id, slug := mediaShareWithFile(t, h, "a.jpg", "pretend-photo")
	want := aJPEG(t, 64, 48)
	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/thumbs/"+slug, testToken, string(want))
	if rec.Code != 204 {
		t.Fatalf("put = %d %s", rec.Code, rec.Body)
	}
	rec = doReq(t, h, "GET", "/thumb/"+id+"/"+slug, "", "")
	if rec.Code != 200 {
		t.Fatalf("get = %d %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/jpeg" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if !bytes.Equal(rec.Body.Bytes(), want) {
		t.Fatal("body differs from what was stored")
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("thumbnail served without nosniff")
	}
}

func TestThumbRefusesWhatIsNotAJPEG(t *testing.T) {
	h := newTestAPI(t)
	id, slug := mediaShareWithFile(t, h, "a.jpg", "pretend-photo")
	for _, body := range []string{
		"<html><script>alert(1)</script>",
		"\x89PNG\r\n\x1a\n and then some",
		"",
	} {
		rec := doReq(t, h, "PUT", "/api/shares/"+id+"/thumbs/"+slug, testToken, body)
		if rec.Code != 400 {
			t.Errorf("put %q = %d, want 400", body[:min(len(body), 12)], rec.Code)
		}
	}
}

func TestThumbRefusesAnOversizeBody(t *testing.T) {
	h := newTestAPI(t)
	id, slug := mediaShareWithFile(t, h, "a.jpg", "pretend-photo")
	big := string(aJPEG(t, 64, 48)) + strings.Repeat("x", thumbMaxBytes)
	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/thumbs/"+slug, testToken, big)
	if rec.Code != 413 {
		t.Fatalf("put = %d, want 413", rec.Code)
	}
}

func TestThumbRefusesASlugTheShareDoesNotHold(t *testing.T) {
	h := newTestAPI(t)
	id, _ := mediaShareWithFile(t, h, "a.jpg", "pretend-photo")
	other := "0192b3c4-5678-4abc-8def-0123456789ab"
	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/thumbs/"+other, testToken, string(aJPEG(t, 8, 8)))
	if rec.Code != 404 {
		t.Fatalf("put = %d, want 404", rec.Code)
	}
	if rec := doReq(t, h, "GET", "/thumb/"+id+"/"+other, "", ""); rec.Code != 404 {
		t.Fatalf("get = %d, want 404", rec.Code)
	}
}

func TestThumbNeedsTheOwner(t *testing.T) {
	h, _ := newTestAPIStore(t)
	id, slug := mediaShareWithFile(t, h, "a.jpg", "pretend-photo")
	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/thumbs/"+slug, "", string(aJPEG(t, 8, 8)))
	if rec.Code != 401 {
		t.Fatalf("anonymous put = %d, want 401", rec.Code)
	}
}

// A protected share's thumbnails are behind its password, exactly as its
// files are: the grid is a view of the content.
func TestThumbOnAProtectedShareNeedsTheCookie(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken,
		`{"name":"Trip","media":true,"password":"letmein"}`)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var created struct {
		ID string `json:"id"`
	}
	json.Unmarshal(rec.Body.Bytes(), &created)
	rec = doReq(t, h, "PUT", "/api/shares/"+created.ID+"/files/a.jpg", testToken, "photo")
	var up struct {
		Slug string `json:"slug"`
	}
	json.Unmarshal(rec.Body.Bytes(), &up)
	doReq(t, h, "PUT", "/api/shares/"+created.ID+"/thumbs/"+up.Slug, testToken, string(aJPEG(t, 8, 8)))

	// No cookie: the password form, never the bytes.
	rec = doReq(t, h, "GET", "/thumb/"+created.ID+"/"+up.Slug, "", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "password-protected") {
		t.Fatalf("uncookied thumb = %d, body starts %q", rec.Code, rec.Body.String()[:min(rec.Body.Len(), 60)])
	}
	// With the password, the picture.
	rec = doReq(t, h, "GET", "/thumb/"+created.ID+"/"+up.Slug+"?pw=letmein", "", "")
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/jpeg" {
		t.Fatalf("unlocked thumb = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "private") {
		t.Fatalf("protected thumb Cache-Control = %q, want private", cc)
	}
}

func TestGalleryMetadataRoute(t *testing.T) {
	h := newTestAPI(t)
	id, slug := mediaShareWithFile(t, h, "a.jpg", "pretend-photo")
	body := `{"items":[` +
		`{"slug":"` + slug + `","w":4032,"h":3024,"durationMs":0,"takenAt":"2026-08-01T10:00:00Z"},` +
		`{"slug":"0192b3c4-5678-4abc-8def-0123456789ab","w":1,"h":1}]}`
	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/gallery", testToken, body)
	if rec.Code != 200 {
		t.Fatalf("put = %d %s", rec.Code, rec.Body)
	}
	// The item naming a slug this share does not hold is dropped, and the
	// response says how many were kept.
	var res struct {
		Items   int `json:"items"`
		Dropped int `json:"dropped"`
	}
	json.Unmarshal(rec.Body.Bytes(), &res)
	if res.Items != 1 || res.Dropped != 1 {
		t.Fatalf("response = %+v, want 1 kept and 1 dropped: %s", res, rec.Body)
	}
}

func TestGalleryMetadataNeedsTheOwner(t *testing.T) {
	h := newTestAPI(t)
	id, _ := mediaShareWithFile(t, h, "a.jpg", "pretend-photo")
	if rec := doReq(t, h, "PUT", "/api/shares/"+id+"/gallery", "", `{"items":[]}`); rec.Code != 401 {
		t.Fatalf("anonymous = %d, want 401", rec.Code)
	}
}

func TestGalleryMetadataRefusesAnOversizeBody(t *testing.T) {
	h := newTestAPI(t)
	id, _ := mediaShareWithFile(t, h, "a.jpg", "pretend-photo")
	body := `{"items":[` + strings.Repeat(`{"slug":"0192b3c4-5678-4abc-8def-0123456789ab"},`, 200000)
	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/gallery", testToken, body+`{}]}`)
	if rec.Code != 413 {
		t.Fatalf("put = %d, want 413", rec.Code)
	}
}
