package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// uploadEcho PUTs body as rel into share id and returns the decoded echo.
func uploadEcho(t *testing.T, h http.Handler, id, rel, body string) map[string]any {
	t.Helper()
	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/"+rel, testToken, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload %s: status %d: %s", rel, rec.Code, rec.Body)
	}
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	return out
}

func TestUploadEchoViewable(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "v")
	if out := uploadEcho(t, h, id, "a.txt", "text"); out["viewable"] != true {
		t.Errorf("a.txt viewable = %v, want true", out["viewable"])
	}
	if out := uploadEcho(t, h, id, "app.pkg", "\x00\x01\xff"); out["viewable"] != false {
		t.Errorf("app.pkg viewable = %v, want false", out["viewable"])
	}
}

func TestListSharesViewable(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "v")
	uploadEcho(t, h, id, "a.txt", "text")
	rec := doReq(t, h, "GET", "/api/shares", testToken, "")
	var out struct {
		Shares []struct {
			Files []struct {
				Path     string `json:"path"`
				Viewable *bool  `json:"viewable"`
			} `json:"files"`
		} `json:"shares"`
	}
	unmarshal(t, rec, &out)
	f := out.Shares[0].Files[0]
	if f.Viewable == nil || !*f.Viewable {
		t.Fatalf("list viewable = %v, want present and true", f.Viewable)
	}
}

func TestLinkEchoAndUploadStatusViewable(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "v")
	body := "dedup text"
	echo := uploadEcho(t, h, id, "a.txt", body)
	sha, _ := echo["sha256"].(string)

	// Dedup link echo carries viewable.
	link, _ := json.Marshal(map[string]any{"path": "b.txt", "sha256": sha, "size": len(body)})
	rec := doReq(t, h, "POST", "/api/shares/"+id+"/link", testToken, string(link))
	if rec.Code != http.StatusCreated {
		t.Fatalf("link: status %d: %s", rec.Code, rec.Body)
	}
	var out map[string]any
	unmarshal(t, rec, &out)
	if out["viewable"] != true {
		t.Errorf("link echo viewable = %v, want true", out["viewable"])
	}

	// Complete upload-status carries viewable.
	rec = doReq(t, h, "GET", "/api/shares/"+id+"/uploads/a.txt", testToken, "")
	var st map[string]any
	unmarshal(t, rec, &st)
	if st["complete"] != true || st["viewable"] != true {
		t.Errorf("upload status = %v, want complete+viewable", st)
	}
}

func TestViewRouteAttachmentForNonViewable(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "v")
	txt := uploadEcho(t, h, id, "a.txt", "text")
	bin := uploadEcho(t, h, id, "app.pkg", "\x00\x01\xff")

	get := func(slug string) string {
		rec := doReq(t, h, "GET", "/view/"+id+"/"+slug, "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /view: %d", rec.Code)
		}
		return rec.Header().Get("Content-Disposition")
	}
	if d := get(txt["slug"].(string)); !strings.HasPrefix(d, "inline") {
		t.Errorf("viewable disposition = %q, want inline", d)
	}
	if d := get(bin["slug"].(string)); !strings.HasPrefix(d, "attachment") {
		t.Errorf("non-viewable disposition = %q, want attachment", d)
	}
}
