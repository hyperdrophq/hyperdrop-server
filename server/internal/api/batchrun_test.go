package api

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// batchOut is a batch route's answer.
type batchOut struct {
	Committed int    `json:"committed"`
	Error     string `json:"error"`
	Code      string `json:"code"`
	Files     []struct {
		Path string `json:"path"`
		Slug string `json:"slug"`
		Size int64  `json:"size"`
	} `json:"files"`
}

// A batch mixing new paths, a pending one and one replacing a committed
// file commits every entry in the stream's order: the replacing entry
// commits on its own between the runs around it, keeping its slug, and the
// pending row keeps the slug its manifest minted.
func TestABatchCommitsNewPendingAndReplacingEntriesInStreamOrder(t *testing.T) {
	h, b := newTestAPIBackend(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken,
		`{"name":"mixed","files":[{"path":"pending.txt","size":7}]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create → %d %s", rec.Code, rec.Body)
	}
	var created struct {
		ID    string
		Files []struct{ Path, Slug string }
	}
	unmarshal(t, rec, &created)
	id := created.ID
	if rec := postBatch(t, h, id, testToken, tarOf(t, map[string]string{"old.txt": "old"}, nil), ""); rec.Code != http.StatusOK {
		t.Fatalf("first batch → %d %s", rec.Code, rec.Body)
	}
	oldRow, err := b.DB.File(id, "old.txt")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"a/new1.txt": "new one", "old.txt": "replaced", "pending.txt": "pending", "b/new2.txt": "new two"}
	order := []string{"a/new1.txt", "old.txt", "pending.txt", "b/new2.txt"}
	rec = postBatch(t, h, id, testToken, tarOf(t, files, order), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("batch → %d %s", rec.Code, rec.Body)
	}
	var out batchOut
	unmarshal(t, rec, &out)
	if out.Committed != 4 {
		t.Fatalf("committed %d: %s", out.Committed, rec.Body)
	}
	for i, f := range out.Files {
		if f.Path != order[i] {
			t.Fatalf("file %d = %s, want %s: the answer follows the stream", i, f.Path, order[i])
		}
	}
	if out.Files[1].Slug != oldRow.Slug {
		t.Fatalf("the replaced file's slug %s became %s", oldRow.Slug, out.Files[1].Slug)
	}
	if out.Files[2].Slug != created.Files[0].Slug {
		t.Fatalf("the pending row's slug %s became %s", created.Files[0].Slug, out.Files[2].Slug)
	}
	for i, f := range out.Files {
		dl := doReq(t, h, "GET", "/download/"+id+"/"+f.Slug, "", "")
		if dl.Code != http.StatusOK || dl.Body.String() != files[order[i]] {
			t.Fatalf("%s → %d %q", f.Path, dl.Code, dl.Body)
		}
	}
}

// An entry a run cannot commit ends the batch there: the entries before it
// stay committed, its refusal is the answer, and neither it nor any entry
// after it leaves a row or a staged part.
func TestAnEntryRefusedMidRunKeepsTheEntriesBeforeIt(t *testing.T) {
	h, b := newTestAPIBackend(t)
	id := createShare(t, h, "in the way")
	order := []string{"one.txt", "x", "x/y.txt", "after.txt"}
	files := map[string]string{"one.txt": "1", "x": "a file", "x/y.txt": "under a file", "after.txt": "after"}
	rec := postBatch(t, h, id, testToken, tarOf(t, files, order), "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("batch → %d %s, want 400", rec.Code, rec.Body)
	}
	var out batchOut
	unmarshal(t, rec, &out)
	if out.Committed != 2 || out.Files[0].Path != "one.txt" || out.Files[1].Path != "x" || !strings.HasPrefix(out.Error, "x/y.txt: ") {
		t.Fatalf("answer: %s", rec.Body)
	}
	d, err := b.DB.Share(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Files) != 2 {
		t.Fatalf("rows: %+v", d.Files)
	}
	for _, rel := range []string{"x/y.txt", "after.txt"} {
		if n, err := b.FS.PartSize(id, rel); err != nil || n != 0 {
			t.Fatalf("%s left %d bytes staged (%v)", rel, n, err)
		}
	}
	dl := doReq(t, h, "GET", "/download/"+id+"/"+out.Files[1].Slug, "", "")
	if dl.Body.String() != "a file" {
		t.Fatalf("x = %q", dl.Body)
	}
}

// A path twice in one batch is the later entry replacing the earlier, as
// two uploads one after the other: both are reported, and the later bytes
// are what the path serves.
func TestAPathTwiceInABatchServesTheLaterBytes(t *testing.T) {
	h, _ := newTestAPIBackend(t)
	id := createShare(t, h, "twice")
	var buf bytes.Buffer
	writeTarEntries(t, &buf, [][2]string{{"same.txt", "first"}, {"other.txt", "o"}, {"same.txt", "second"}})
	rec := postBatch(t, h, id, testToken, buf.Bytes(), "")
	var out batchOut
	unmarshal(t, rec, &out)
	if rec.Code != http.StatusOK || out.Committed != 3 {
		t.Fatalf("batch → %d %s", rec.Code, rec.Body)
	}
	if out.Files[0].Slug != out.Files[2].Slug {
		t.Fatalf("the second upload of one path minted a new slug: %s", rec.Body)
	}
	dl := doReq(t, h, "GET", "/download/"+id+"/"+out.Files[2].Slug, "", "")
	if dl.Body.String() != "second" {
		t.Fatalf("same.txt = %q", dl.Body)
	}
}

// End to end: a share filled by batches of new, nested paths serves, as its
// zip, exactly the bytes sent, and its data directory holds nothing staged.
func TestABatchFilledShareZipsExactlyTheSource(t *testing.T) {
	dir := t.TempDir()
	b := testBackendAt(t, dir)
	h := New(b, "2.0.0", testDomain(t), nil)
	const n, per = 1200, 500
	src := map[string]string{}
	var all []string
	for i := range n {
		rel := fmt.Sprintf("set%02d/sub%d/file_%04d.txt", i/100, i%3, i)
		src[rel] = strings.Repeat(fmt.Sprintf("%d,", i), i%50+1)
		all = append(all, rel)
	}
	manifest := make([]map[string]any, n)
	for i, rel := range all {
		manifest[i] = map[string]any{"path": rel, "size": len(src[rel])}
	}
	// The first half is declared by the manifest and arrives pending; the
	// rest are new paths.
	body, _ := json.Marshal(map[string]any{"name": "source", "files": manifest[:n/2]})
	rec := doReq(t, h, "POST", "/api/shares", testToken, string(body))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create → %d %s", rec.Code, rec.Body)
	}
	var created struct{ ID string }
	unmarshal(t, rec, &created)
	for first := 0; first < n; first += per {
		order := all[first:min(n, first+per)]
		rec := postBatch(t, h, created.ID, testToken, tarOf(t, src, order), "")
		var out batchOut
		unmarshal(t, rec, &out)
		if rec.Code != http.StatusOK || out.Committed != len(order) {
			t.Fatalf("batch at %d → %d %s", first, rec.Code, out.Error)
		}
	}
	z := doReq(t, h, "GET", "/zip/"+created.ID, "", "")
	zr, err := zip.NewReader(bytes.NewReader(z.Body.Bytes()), int64(z.Body.Len()))
	if err != nil {
		t.Fatalf("zip → %d: %v", z.Code, err)
	}
	got := map[string]string{}
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		got[zf.Name] = string(data)
	}
	if len(got) != n {
		t.Fatalf("the zip holds %d files, want %d", len(got), n)
	}
	for name, data := range got {
		rel := name[strings.Index(name, "set"):]
		if data != src[rel] {
			t.Fatalf("%s differs from its source", name)
		}
	}
	parts := filepath.Join(dir, "shares", created.ID, "parts")
	if entries, err := os.ReadDir(parts); err == nil && len(entries) > 0 {
		t.Fatalf("parts/ holds %d entries after the batches", len(entries))
	}
}

// writeTarEntries writes entries, name then body, as one tar stream, a name
// more than once included.
func writeTarEntries(t *testing.T, w io.Writer, entries [][2]string) {
	t.Helper()
	tw := tar.NewWriter(w)
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e[0], Mode: 0o644, Size: int64(len(e[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
}
