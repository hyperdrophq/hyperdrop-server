package api

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hyperdrop/server/internal/metadb"
	"io"
	"net/http"
	"net/http/httptest"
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

// committedUnder reports whether rel's row in share id (as the share spells
// it) is committed, its
// hash, and the hash of the bytes its file holds ("" for no file).
func committedUnder(t *testing.T, b Backend, id, rel string) (committed bool, rowSHA, fileSHA string) {
	t.Helper()
	spelled, err := b.DB.Spelling(id, rel, "")
	if err != nil {
		t.Fatal(err)
	}
	if f, err := b.DB.File(id, spelled); err == nil && !f.Pending {
		committed, rowSHA = true, f.SHA256
	}
	if fh, _, err := b.FS.Open(id, rel); err == nil {
		data, _ := io.ReadAll(fh)
		fh.Close()
		sum := sha256.Sum256(data)
		fileSHA = hex.EncodeToString(sum[:])
	}
	return
}

// A path another upload commits after the batch put it in a run, before the
// run takes its locks, commits on its own, as an entry replacing a committed
// file does: the entries before it are committed by then and the ones after
// it not yet placed, so its new bytes never stand under the other upload's
// row beside a run's worth of entries. Spelled another way on a volume that
// folds case, it is the same file and goes the same way.
func TestAPathCommittedBeforeTheRunLocksCommitsOnItsOwn(t *testing.T) {
	for _, tc := range []struct{ batch, other string }{{"x.txt", "x.txt"}, {"X.txt", "x.txt"}} {
		h, b := newTestAPIBackend(t)
		if tc.batch != tc.other && !b.FS.FoldsCase() {
			continue // the volume holds the two spellings apart
		}
		id := createShare(t, h, "raced")
		// The other upload is one that stages elsewhere (a publish, a
		// move): its bytes land at the path and its row commits, and the
		// batch's part stays where the batch wrote it.
		beforeRunCommit = func() {
			beforeRunCommit = nil
			p, err := b.FS.FilePath(id, tc.other)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("the other upload"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := b.DB.CommitFile(metadb.CommitInput{ShareID: id, Path: tc.other, Size: 16,
				SHA256: sum256("the other upload"), Mime: "text/plain"}); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() { beforeRunCommit = nil; b.FS.DirSyncFault = nil })
		checked := false
		b.FS.DirSyncFault = func(string) error {
			committed, row, file := committedUnder(t, b, id, tc.other)
			if committed && file != "" && row != file {
				checked = true
				if a, _, _ := committedUnder(t, b, id, "a.txt"); !a {
					t.Errorf("%s stands under the other upload's row while a.txt, before it, is not committed", tc.batch)
				}
				if _, _, after := committedUnder(t, b, id, "b.txt"); after != "" {
					t.Errorf("%s stands under the other upload's row while b.txt, after it, is placed", tc.batch)
				}
			}
			return nil
		}
		order := []string{"a.txt", tc.batch, "b.txt"}
		files := map[string]string{"a.txt": "a", tc.batch: "the batch's", "b.txt": "b"}
		rec := postBatch(t, h, id, testToken, tarOf(t, files, order), "")
		var out batchOut
		unmarshal(t, rec, &out)
		if rec.Code != http.StatusOK || out.Committed != 3 {
			t.Fatalf("%s: batch → %d %s", tc.batch, rec.Code, rec.Body)
		}
		if b.FS.DirSyncs() && !checked {
			t.Fatalf("%s: the batch's bytes never stood under the other upload's row", tc.batch)
		}
		if committed, row, file := committedUnder(t, b, id, tc.other); !committed || row != file || row != sum256("the batch's") {
			t.Fatalf("%s: row %s, file %s", tc.batch, row, file)
		}
	}
}

// A run's cleanup happens under its locks: an upload that stages the same
// path, or declares its row again, once the run is done keeps its part and
// its row.
func TestARunCleansUpOnlyWhatItStillOwns(t *testing.T) {
	h, b := newTestAPIBackend(t)
	id := createShare(t, h, "cleanup")
	var slug string
	afterRunCommit = func() {
		afterRunCommit = nil
		if _, err := b.FS.Write(id, "z.txt", strings.NewReader("another upload's resume state")); err != nil {
			t.Fatal(err)
		}
		f, err := b.DB.DeclareFile(id, "z.txt", 29)
		if err != nil {
			t.Fatal(err)
		}
		slug = f.Slug
	}
	t.Cleanup(func() { afterRunCommit = nil })
	order := []string{"x", "x/y.txt", "z.txt"}
	files := map[string]string{"x": "a file", "x/y.txt": "under a file", "z.txt": "z"}
	rec := postBatch(t, h, id, testToken, tarOf(t, files, order), "")
	var out batchOut
	unmarshal(t, rec, &out)
	if rec.Code != http.StatusBadRequest || out.Committed != 1 {
		t.Fatalf("batch → %d %s", rec.Code, rec.Body)
	}
	if n, err := b.FS.PartSize(id, "z.txt"); err != nil || n != 29 {
		t.Fatalf("the other upload's part: %d bytes, %v", n, err)
	}
	if f, err := b.DB.File(id, "z.txt"); err != nil || !f.Pending || f.Slug != slug {
		t.Fatalf("the other upload's row: %+v, %v (slug %s)", f, err, slug)
	}
}

// A batch whose directory sync fails commits nothing of its run and leaves
// each entry's file under its pending row, for the retry to overwrite or the
// stalled sweep to remove; it never withdraws a row and leaves the file.
func TestABatchWhoseDirectorySyncFailsLeavesPendingRowsOverItsFiles(t *testing.T) {
	h, b := newTestAPIBackend(t)
	if !b.FS.DirSyncs() {
		t.Skip("this system syncs no directory")
	}
	id := createShare(t, h, "unsynced")
	b.FS.DirSyncFault = func(string) error { return errors.New("directory sync failed") }
	t.Cleanup(func() { b.FS.DirSyncFault = nil })
	rec := postBatch(t, h, id, testToken, tarOf(t, map[string]string{"a.txt": "a", "d/b.txt": "b"}, []string{"a.txt", "d/b.txt"}), "")
	var out batchOut
	unmarshal(t, rec, &out)
	if rec.Code == http.StatusOK || out.Committed != 0 {
		t.Fatalf("batch → %d %s", rec.Code, rec.Body)
	}
	for _, rel := range []string{"a.txt", "d/b.txt"} {
		f, err := b.DB.File(id, rel)
		if err != nil || !f.Pending {
			t.Fatalf("%s: %+v, %v; want a pending row over its file", rel, f, err)
		}
		if _, err := b.FS.Stat(id, rel); err != nil {
			t.Fatalf("%s: no file under its pending row: %v", rel, err)
		}
	}
}

func sum256(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// An entry committing on its own commits the part it wrote and no other:
// another upload that stages the same path, with as many bytes, between
// the entry's write and its commit is refused as the entry's, and its part
// is left as it wrote it.
func TestAnEntryCommittingAloneCommitsOnlyItsOwnPart(t *testing.T) {
	h, b := newTestAPIBackend(t)
	id := createShare(t, h, "alone")
	old := uploadEcho(t, h, id, "x.txt", "the old file")
	afterEntryWrite = func() {
		afterEntryWrite = nil
		if _, err := b.FS.Write(id, "x.txt", strings.NewReader("other upload!!")); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { afterEntryWrite = nil })
	rec := postBatch(t, h, id, testToken, tarOf(t, map[string]string{"x.txt": "the batch's!!!"}, nil), "")
	var out batchOut
	unmarshal(t, rec, &out)
	if rec.Code != http.StatusConflict || out.Committed != 0 {
		t.Fatalf("batch → %d %s", rec.Code, rec.Body)
	}
	if committed, row, file := committedUnder(t, b, id, "x.txt"); !committed || row != old["sha256"] || file != row {
		t.Fatalf("x.txt: row %s, file %s, want the old file", row, file)
	}
	if n, err := b.FS.PartSize(id, "x.txt"); err != nil || n != 14 {
		t.Fatalf("the other upload's part: %d bytes, %v", n, err)
	}
}

// A run's cleanup withdraws only the rows the run declared: a row a
// manifest declared for a path the run could not place stays, slug and
// all, for the retry or the stalled sweep.
func TestARunLeavesARowItDidNotDeclare(t *testing.T) {
	h, b := newTestAPIBackend(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"declared","files":[{"path":"x/y.txt","size":12}]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create → %d %s", rec.Code, rec.Body)
	}
	var created struct {
		ID    string
		Files []struct{ Path, Slug string }
	}
	unmarshal(t, rec, &created)
	rec = postBatch(t, h, created.ID, testToken, tarOf(t, map[string]string{"x": "a file", "x/y.txt": "under a file"}, []string{"x", "x/y.txt"}), "")
	var out batchOut
	unmarshal(t, rec, &out)
	if rec.Code != http.StatusBadRequest || out.Committed != 1 {
		t.Fatalf("batch → %d %s", rec.Code, rec.Body)
	}
	if f, err := b.DB.File(created.ID, "x/y.txt"); err != nil || !f.Pending || f.Slug != created.Files[0].Slug {
		t.Fatalf("the manifest's row: %+v, %v", f, err)
	}
}

// A ranged upload to a path the filesystem refuses (a stored file stands
// where its folder would be) keeps a row a creation manifest declared, slug
// and all, for the retry or the stalled sweep: the client declared it. Its
// own part, which carries its session, goes.
func TestARangedUploadToARefusedPathKeepsAManifestsRow(t *testing.T) {
	h, b := newTestAPIBackend(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"blocked","files":[{"path":"x/y.txt","size":5}]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create → %d %s", rec.Code, rec.Body)
	}
	var created struct {
		ID    string
		Files []struct{ Path, Slug string }
	}
	unmarshal(t, rec, &created)
	uploadEcho(t, h, created.ID, "x", "a file")
	if rec := doReq(t, h, "PUT", "/api/shares/"+created.ID+"/files/x/y.txt", testToken, "under"); rec.Code != http.StatusBadRequest {
		t.Fatalf("x/y.txt → %d %s", rec.Code, rec.Body)
	}
	if f, err := b.DB.File(created.ID, "x/y.txt"); err != nil || !f.Pending || f.Slug != created.Files[0].Slug {
		t.Fatalf("the manifest's row: %+v, %v", f, err)
	}
	if n, err := b.FS.PartSize(created.ID, "x/y.txt"); err != nil || n != 0 {
		t.Fatalf("the upload's part: %d bytes, %v", n, err)
	}
}

// A refused path's cleanup happens inside the commit, under the path's
// lock: by the time the lock is free, the upload's row and part are gone,
// and an upload that stages and declares the path then keeps both.
func TestARefusedPathsCleanupIsDoneBeforeTheLockIsFree(t *testing.T) {
	h, b := newTestAPIBackend(t)
	id := createShare(t, h, "gap")
	uploadEcho(t, h, id, "x", "a file")
	var slug string
	afterCommit = func() {
		afterCommit = nil
		if f, err := b.DB.File(id, "x/y.txt"); err == nil {
			t.Errorf("the refused upload's row %+v is still there once the lock is free", f)
		}
		if _, err := b.FS.Write(id, "x/y.txt", strings.NewReader("other")); err != nil {
			t.Fatal(err)
		}
		f, err := b.DB.DeclareFile(id, "x/y.txt", 5)
		if err != nil {
			t.Fatal(err)
		}
		slug = f.Slug
	}
	t.Cleanup(func() { afterCommit = nil })
	if rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/x/y.txt", testToken, "under"); rec.Code != http.StatusBadRequest {
		t.Fatalf("x/y.txt → %d %s", rec.Code, rec.Body)
	}
	if n, err := b.FS.PartSize(id, "x/y.txt"); err != nil || n != 5 {
		t.Fatalf("the other upload's part: %d bytes, %v", n, err)
	}
	if f, err := b.DB.File(id, "x/y.txt"); err != nil || !f.Pending || f.Slug != slug {
		t.Fatalf("the other upload's row: %+v, %v (slug %s)", f, err, slug)
	}
}

// brokenBody yields some bytes, then an error, as a sender whose
// connection breaks does.
type brokenBody struct{ sent bool }

func (b *brokenBody) Read(p []byte) (int, error) {
	if b.sent {
		return 0, errors.New("connection reset")
	}
	b.sent = true
	return copy(p, "half"), nil
}

// An inbox upload whose write fails removes nothing at its path: the write
// removed its own part, and a part another upload staged there since is
// that upload's.
func TestAFailedInboxWriteLeavesAnotherUploadsPart(t *testing.T) {
	h, b := newTestAPIBackend(t)
	id := createInbox(t, h, `{"name":"in","receive":true}`)
	afterInboxWrite = func() {
		afterInboxWrite = nil
		if _, err := b.FS.Write(id, "a.txt", strings.NewReader("other")); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { afterInboxWrite = nil })
	req := httptest.NewRequest("PUT", "/receive/"+id+"/files/a.txt", &brokenBody{})
	req.ContentLength = 20
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code < 400 {
		t.Fatalf("a broken upload → %d %s", rec.Code, rec.Body)
	}
	if n, err := b.FS.PartSize(id, "a.txt"); err != nil || n != 5 {
		t.Fatalf("the other upload's part: %d bytes, %v", n, err)
	}
}

// lostFile, which a commit tells under the path's lock of a file it could
// not put back, removes the committed row that names the missing file, and
// leaves a row whose file is there.
func TestALostFileTakesTheRowThatNamesIt(t *testing.T) {
	h, b := newTestAPIBackend(t)
	id := createShare(t, h, "lost")
	uploadEcho(t, h, id, "x", "kept")
	uploadEcho(t, h, id, "y", "gone")
	p, err := b.FS.FilePath(id, "y")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"x", "y"} {
		b.FS.LostFile(id, rel)
	}
	if _, err := b.DB.File(id, "x"); err != nil {
		t.Fatalf("x, whose file is there: %v", err)
	}
	if _, err := b.DB.File(id, "y"); !errors.Is(err, metadb.ErrNotFound) {
		t.Fatalf("y, whose file is gone: %v", err)
	}
}
