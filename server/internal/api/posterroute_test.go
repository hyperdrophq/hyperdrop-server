package api

import (
	"net/http"
	"strings"
	"testing"
)

func putPoster(t *testing.T, h http.Handler, id, body string) int {
	t.Helper()
	return doReq(t, h, "PUT", "/api/shares/"+id+"/poster", testToken, body).Code
}

// posterJPEG is a decodable JPEG carrying marker in a comment segment, so a
// test can tell which poster a response holds.
func posterJPEG(t *testing.T, marker string) string {
	t.Helper()
	pic := aJPEG(t, 8, 6)
	com := append([]byte{0xFF, 0xFE, 0, byte(2 + len(marker))}, marker...)
	return string(pic[:2]) + string(com) + string(pic[2:])
}

// The poster is served to strangers as image/jpeg on every host, the app
// origin included, so only bytes that decode as a JPEG are stored.
func TestAPosterMustBeAJPEG(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "clip")
	for _, body := range []string{"\xff\xd8 not really", "<svg onload=alert(1)>", "GIF89a"} {
		rec := doReq(t, h, "PUT", "/api/shares/"+id+"/poster", testToken, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT %q = %d, want 400", body, rec.Code)
		}
	}
	if rec := doReq(t, h, "GET", "/api/shares/"+id+"/poster", testToken, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("a refused poster was stored: GET = %d", rec.Code)
	}
	if rec := doReq(t, h, "PUT", "/api/shares/"+id+"/poster", testToken, ""); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("empty PUT = %d, want 413", rec.Code)
	}
}

func TestPosterUploadAndServe(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "clip")
	uploadGetSlug(t, h, id, "clip.mp4", "not really video")

	if code := putPoster(t, h, id, posterJPEG(t, "jpeg")); code != http.StatusNoContent {
		t.Fatalf("PUT poster = %d", code)
	}
	rec := doReq(t, h, "GET", "/card/"+id+"/poster.jpg", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET poster = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/jpeg" {
		t.Errorf("Content-Type = %q", ct)
	}
	if rec.Header().Get("X-Robots-Tag") == "" {
		t.Error("a poster must not be indexable")
	}
	if body := rec.Body.String(); !strings.Contains(body, "jpeg") {
		t.Errorf("body = %q", body)
	}
}

// THE security case. og:image is fetched by anonymous bots with no cookies, so
// the route cannot be gated by the password; it must refuse outright. Chat
// providers cache what they fetch, so one leak outlives deleting the share.
func TestAProtectedSharesPosterIs404(t *testing.T) {
	h := newTestAPI(t)
	id := createShareWithPassword(t, h, "secret", "hunter2")
	if code := putPoster(t, h, id, posterJPEG(t, "frame")); code != http.StatusNoContent {
		t.Fatalf("PUT poster = %d", code)
	}
	rec := doReq(t, h, "GET", "/card/"+id+"/poster.jpg", "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("protected poster served with %d, a frame leaked", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "frame") {
		t.Fatal("protected poster bytes reached the response")
	}
}

// The card for a locked share points at the STATIC tile, whose URL carries no
// share id, so nothing about the share is disclosed by the URL either.
func TestAProtectedVideoCardUsesTheStaticTile(t *testing.T) {
	h := newTestAPI(t)
	id := createShareWithPassword(t, h, "secret", "hunter2")
	uploadGetSlug(t, h, id, "clip.mp4", "video bytes")
	rec := doReqWithHeader(t, h, "GET", "/share/"+id, "User-Agent", "Twitterbot/1.0")
	body := rec.Body.String()
	if !strings.Contains(body, "/card-video.png") {
		t.Errorf("protected video card image, want the static tile:\n%s", body)
	}
	if strings.Contains(body, "/card/"+id+"/poster.jpg") {
		t.Error("protected card pointed at a real frame")
	}
}

func TestAnOpenVideoCardPointsAtThePoster(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "clip")
	uploadGetSlug(t, h, id, "clip.mp4", "video bytes")
	putPoster(t, h, id, posterJPEG(t, "frame"))
	rec := doReqWithHeader(t, h, "GET", "/share/"+id, "User-Agent", "Twitterbot/1.0")
	if !strings.Contains(rec.Body.String(), "/card/"+id+"/poster.jpg") {
		t.Errorf("open video card did not use its poster:\n%s", rec.Body.String())
	}
}

// Without a poster an open video still says it is a video.
func TestAnOpenVideoWithoutPosterUsesTheTile(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "clip")
	uploadGetSlug(t, h, id, "clip.mp4", "video bytes")
	rec := doReqWithHeader(t, h, "GET", "/share/"+id, "User-Agent", "Twitterbot/1.0")
	if !strings.Contains(rec.Body.String(), "/card-video.png") {
		t.Errorf("open video without a poster did not use the tile")
	}
}

func TestPosterRouteRefusesUnknownAndUnauthorised(t *testing.T) {
	h := newTestAPI(t)
	if rec := doReq(t, h, "GET", "/card/nosuchshare/poster.jpg", "", ""); rec.Code != http.StatusNotFound {
		t.Errorf("unknown share = %d", rec.Code)
	}
	id := createShare(t, h, "clip")
	if rec := doReq(t, h, "PUT", "/api/shares/"+id+"/poster", "", "x"); rec.Code == http.StatusNoContent {
		t.Error("PUT poster accepted without a token")
	}
}

func TestTheStaticVideoTileIsServed(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "GET", "/card-video.png", "", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("og-video.png = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec.Body.Len() < 1000 {
		t.Errorf("tile suspiciously small: %d bytes", rec.Body.Len())
	}
}
