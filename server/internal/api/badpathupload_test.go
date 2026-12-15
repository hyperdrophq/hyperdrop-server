package api

import (
	"net/http"
	"strings"
	"testing"
)

// An upload onto a path the files already there make impossible (a file
// where a folder is needed, a folder where the file would be) is refused
// without naming where the server keeps its files, and leaves no pending
// row and no part behind: a row would hold up everything that waits for the
// share to be quiet. The row is the upload's own, which it removes by the
// slug it declared, and the part carries its session, so both go inside the
// commit, while the path's lock is held.
func TestAnUploadOntoAnImpossiblePathLeavesNothingBehind(t *testing.T) {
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
	for _, f := range d.Files {
		if f.Pending {
			t.Errorf("%s is left pending", f.Path)
		}
	}
	if len(d.Files) != 2 {
		t.Errorf("%d files, want the two that were there", len(d.Files))
	}
	for _, path := range []string{"a.jpg/sub.txt", "dir"} {
		if n, err := b.FS.PartSize(id, path); err != nil || n != 0 {
			t.Errorf("%s left %d bytes staged (%v)", path, n, err)
		}
	}
}
