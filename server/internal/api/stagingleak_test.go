package api

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// partsLeft lists what a share's parts/ directory still holds.
func partsLeft(t *testing.T, b Backend, id string) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(b.FS.DataDir(), "shares", id, "parts"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// A name no filesystem can store is refused before its body is staged, on
// the anonymous route and on every authenticated upload form, so nothing
// lands outside the link's caps, the owner's quota and the sweeps.
func TestOverLongNameIsRefusedBeforeAnyByteIsStaged(t *testing.T) {
	b := testBackend(t)
	h := New(b, "test", testDomain(t), nil)
	long := strings.Repeat("a", 300)

	inbox := createInbox(t, h, `{"name":"inbox","receive":true,"maxBytes":10}`)
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("PUT", "/receive/"+inbox+"/files/"+long[i:], strings.NewReader("12345678"))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 400 {
			t.Fatalf("inbox upload %d = %d %s", i, rec.Code, rec.Body)
		}
	}
	if left := partsLeft(t, b, inbox); len(left) != 0 {
		t.Fatalf("inbox staging left behind: %v", left)
	}

	share := createShare(t, h, "s")
	if rec := doReq(t, h, "PUT", "/api/shares/"+share+"/files/dir/"+long, testToken, "body"); rec.Code != 400 {
		t.Fatalf("sequential upload = %d %s", rec.Code, rec.Body)
	}
	if rec := putRange(t, h, testToken, share, long, "test-session", 0, 4, 4, []byte("body")); rec.Code != 400 {
		t.Fatalf("ranged upload = %d %s", rec.Code, rec.Body)
	}
	if rec := postBatch(t, h, share, testToken, tarOf(t, map[string]string{long: "body"}, nil), ""); rec.Code != 400 {
		t.Fatalf("batch = %d %s", rec.Code, rec.Body)
	}
	if left := partsLeft(t, b, share); len(left) != 0 {
		t.Fatalf("share staging left behind: %v", left)
	}
}

// A batch entry whose path the stored tree refuses (a file where its folder
// would go) takes its staged part with it: a one-shot body is no resume
// state, and a part without a row is invisible to quota and the sweep.
func TestBatchEntryThePathRefusesLeavesNoPart(t *testing.T) {
	b := testBackend(t)
	h := New(b, "test", testDomain(t), nil)
	share := createShare(t, h, "s")
	uploadFile(t, h, testToken, share, "a", "file")
	rec := postBatch(t, h, share, testToken, tarOf(t, map[string]string{"a/b": "under a file"}, nil), "")
	if rec.Code != 400 {
		t.Fatalf("batch = %d %s", rec.Code, rec.Body)
	}
	if left := partsLeft(t, b, share); len(left) != 0 {
		t.Fatalf("staging left behind: %v", left)
	}
}

// failAfter yields n bytes, then fails the way a dropped connection does.
type failAfter struct{ n int }

func (f *failAfter) Read(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, errors.New("connection reset")
	}
	k := min(len(p), f.n)
	for i := range p[:k] {
		p[i] = 'x'
	}
	f.n -= k
	return k, nil
}

// A sequential upload that fails midway withdraws the row it declared and
// keeps its part as resume state; the stale-part sweep is what reclaims that
// part once nobody resumes it, since no pending row leads the stalled sweep
// to it and it is charged to no quota.
func TestAFailedSequentialChunksPartIsReclaimedWithoutItsRow(t *testing.T) {
	b := testBackend(t)
	h := New(b, "test", testDomain(t), nil)
	id := createShare(t, h, "s")
	uploadFile(t, h, testToken, id, "keep.txt", "k")
	req := httptest.NewRequest("PUT", "/api/shares/"+id+"/files/big.bin", &failAfter{n: 50})
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Upload-Offset", "0")
	req.Header.Set("Upload-Total", "100")
	req.Header.Set("Upload-Session", "sess-1234")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code < 400 {
		t.Fatalf("failed chunk = %d %s", rec.Code, rec.Body)
	}
	if n, _ := b.FS.PartSize(id, "big.bin"); n != 50 {
		t.Fatalf("staged %d bytes, want the 50 that landed", n)
	}
	if _, err := b.DB.File(id, "big.bin"); err == nil {
		t.Fatal("the failed upload's row was not withdrawn")
	}
	b.FS.AbandonedWindow = time.Nanosecond
	time.Sleep(time.Millisecond)
	if n := b.FS.SweepStaleParts(); n != 1 {
		t.Fatalf("stale-part sweep removed %d parts, want the rowless one", n)
	}
	if left := partsLeft(t, b, id); len(left) != 0 {
		t.Fatalf("staging left behind: %v", left)
	}
}

// A missing FILE is named as one: a ?replaces= naming nothing the share
// holds says which file, never "share not found" about a share that is
// there.
func TestAMissingFileIsNotReportedAsAMissingShare(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "s")
	rec := doReq(t, h, "PUT", "/api/shares/"+id+"/files/new.txt?replaces=missing.txt", testToken, "x")
	if rec.Code != 400 || strings.Contains(rec.Body.String(), "share not found") || !strings.Contains(rec.Body.String(), "missing.txt") {
		t.Fatalf("replaces of a missing file = %d %s", rec.Code, rec.Body)
	}
}

// Directory entries commit nothing and carry no bytes, but they are entries:
// an endless run of them ends at batchMaxEntries instead of holding the
// connection for as long as the sender likes.
func TestABatchOfEndlessDirectoryEntriesEnds(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "s")
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := 0; i <= batchMaxEntries; i++ {
		if err := tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("d%d/", i), Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	if rec := postBatch(t, h, id, testToken, buf.Bytes(), ""); rec.Code != 413 {
		t.Fatalf("batch of directory entries = %d %s", rec.Code, rec.Body)
	}
}
