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

// unviewable names a file by an extension no mime table maps, so its type is
// sniffed from bytes that read as application/octet-stream on every host.
// A real extension would not do: the type comes from the host's table first,
// and Debian's maps .pkg to an +xml type.
const unviewable = "app.unviewable"

func TestUploadEchoViewable(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "v")
	if out := uploadEcho(t, h, id, "a.txt", "text"); out["viewable"] != true {
		t.Errorf("a.txt viewable = %v, want true", out["viewable"])
	}
	if out := uploadEcho(t, h, id, unviewable, "\x00\x01\xff"); out["viewable"] != false {
		t.Errorf("%s viewable = %v, want false", unviewable, out["viewable"])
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

func TestUploadStatusCarriesViewable(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "v")
	uploadEcho(t, h, id, "a.txt", "text")
	rec := doReq(t, h, "GET", "/api/shares/"+id+"/uploads/a.txt?session=test-session", testToken, "")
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
	bin := uploadEcho(t, h, id, unviewable, "\x00\x01\xff")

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
