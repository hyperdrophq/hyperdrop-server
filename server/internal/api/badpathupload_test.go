package api

import (
	"net/http"
	"strings"
	"testing"
)

// An upload onto a path the files already there make impossible (a file
// where a folder is needed, a folder where the file would be) is refused
// without naming where the server keeps its files. Its part and the path's
// pending row stay, for a retry once what blocks the path is gone or for
// the stalled sweep: the refusal comes after the commit gave up the path's
// lock, when another upload may stage there, and the row may be one a
// manifest declared.
func TestAnUploadOntoAnImpossiblePathIsRefusedNamingNoServerPath(t *testing.T) {
	h, um, b := newMultiUserAPI(t)
	alice := seedUser(t, um, "alice")
	id := createShareAs(t, h, alice, `{"name":"s"}`)
	uploadFile(t, h, alice, id, "a.jpg", "photo")
	uploadFile(t, h, alice, id, "dir/b.txt", "b")
	for _, path := range []string{"a.jpg/sub.txt", "dir"} {
		rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/"+path, alice, "x")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT %s = %d %s, want 400", path, rec.Code, rec.Body)
		}
		if body := rec.Body.String(); strings.Contains(body, "parts/") || strings.Contains(body, "files/") || strings.Contains(body, ".part") {
			t.Errorf("PUT %s names the server's own paths: %s", path, body)
		}
	}
	d, err := b.DB.Share(id)
	if err != nil {
		t.Fatal(err)
	}
	committed := 0
	for _, f := range d.Files {
		if !f.Pending {
			committed++
		}
	}
	if committed != 2 {
		t.Errorf("%d files committed, want the two that were there", committed)
	}
}
