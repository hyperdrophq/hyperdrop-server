package api

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"testing"
)

func TestLinkRoute(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "orig")
	content := "dedup me"
	sum := sha256.Sum256([]byte(content))
	hexSum := hex.EncodeToString(sum[:])
	linkBody := fmt.Sprintf(`{"path":"b.txt","sha256":%q,"size":%d}`, hexSum, len(content))

	// Miss before any upload.
	rec := doReq(t, h, "POST", "/api/shares/"+id+"/link", testToken, linkBody)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("pre-upload link status = %d, want 404", rec.Code)
	}

	// Upload once, then link succeeds into a second share.
	uploadGetSlug(t, h, id, "a.txt", content)
	id2 := createShare(t, h, "copy")
	rec = doReq(t, h, "POST", "/api/shares/"+id2+"/link", testToken, linkBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("link status = %d body %s", rec.Code, rec.Body)
	}
	var out struct {
		Path   string `json:"path"`
		Size   int64  `json:"size"`
		Slug   string `json:"slug"`
		SHA256 string `json:"sha256"`
	}
	unmarshal(t, rec, &out)
	if out.Slug == "" || !uuidRe.MatchString(out.Slug) || out.SHA256 != hexSum || out.Size != int64(len(content)) {
		t.Fatalf("link response = %+v", out)
	}

	// The linked file serves publicly with the original content.
	get := doReq(t, h, "GET", "/view/"+id2+"/"+out.Slug, "", "")
	if get.Code != 200 || get.Body.String() != content {
		t.Fatalf("serve = %d %q", get.Code, get.Body)
	}
}

func TestLinkRouteErrors(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "s")

	// Bad JSON.
	rec := doReq(t, h, "POST", "/api/shares/"+id+"/link", testToken, "{nope")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad json status = %d, want 400", rec.Code)
	}
	// Bad hash.
	rec = doReq(t, h, "POST", "/api/shares/"+id+"/link", testToken, `{"path":"a","sha256":"xyz","size":1}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad hash status = %d, want 400", rec.Code)
	}
	// Missing share.
	sum := sha256.Sum256([]byte("x"))
	body := fmt.Sprintf(`{"path":"a","sha256":%q,"size":1}`, hex.EncodeToString(sum[:]))
	rec = doReq(t, h, "POST", "/api/shares/NOPE/link", testToken, body)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing share status = %d, want 404", rec.Code)
	}
	// No auth.
	rec = doReq(t, h, "POST", "/api/shares/"+id+"/link", "", body)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", rec.Code)
	}
}
