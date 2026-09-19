package api

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hyperdrop/server/internal/dropfs"
	"hyperdrop/server/internal/metadb"
)

// doReqResume issues a PUT with Upload-Offset/Upload-Total headers.
func doReqResume(t *testing.T, h http.Handler, path, body, offset, total string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("PUT", path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Upload-Session", "test-session")
	if offset != "" {
		req.Header.Set("Upload-Offset", offset)
	}
	if total != "" {
		req.Header.Set("Upload-Total", total)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestResumableUploadPartialThenCommit(t *testing.T) {
	h := newTestAPI(t)
	id := createDrop(t, h, "big")
	put := "/api/drops/" + id + "/files/big.bin"

	// First chunk short of total → 202 with the new offset.
	rec := doReqResume(t, h, put, "hello ", "0", "11")
	if rec.Code != 202 {
		t.Fatalf("partial status = %d, want 202; body %s", rec.Code, rec.Body)
	}
	var partial struct {
		Offset int64 `json:"offset"`
	}
	json.Unmarshal(rec.Body.Bytes(), &partial)
	if partial.Offset != 6 {
		t.Fatalf("offset = %d, want 6", partial.Offset)
	}

	// Status while pending.
	rec = doReq(t, h, "GET", "/api/drops/"+id+"/uploads/big.bin?session=test-session", testToken, "")
	if rec.Code != 200 {
		t.Fatalf("status status = %d; body %s", rec.Code, rec.Body)
	}
	var st struct {
		Offset   int64  `json:"offset"`
		Complete bool   `json:"complete"`
		Slug     string `json:"slug"`
	}
	json.Unmarshal(rec.Body.Bytes(), &st)
	if st.Offset != 6 || st.Complete {
		t.Fatalf("pending status = %+v, want offset 6 complete false", st)
	}

	// Remainder → 201 with the usual upload response.
	rec = doReqResume(t, h, put, "world", "6", "11")
	if rec.Code != 201 {
		t.Fatalf("final status = %d, want 201; body %s", rec.Code, rec.Body)
	}
	var done struct {
		Path string `json:"path"`
		Size int64  `json:"size"`
		Slug string `json:"slug"`
	}
	json.Unmarshal(rec.Body.Bytes(), &done)
	if done.Path != "big.bin" || done.Size != 11 || done.Slug == "" {
		t.Fatalf("final body = %+v", done)
	}

	// Status after commit reports complete with size + slug.
	rec = doReq(t, h, "GET", "/api/drops/"+id+"/uploads/big.bin?session=test-session", testToken, "")
	json.Unmarshal(rec.Body.Bytes(), &st)
	if !st.Complete || st.Offset != 11 || st.Slug != done.Slug {
		t.Fatalf("complete status = %+v, want offset 11 complete true slug %s", st, done.Slug)
	}
}

func TestZeroByteUploadUsesTheSameRequiredProtocol(t *testing.T) {
	h := newTestAPI(t)
	id := createDrop(t, h, "empty")
	rec := doReqResume(t, h, "/api/drops/"+id+"/files/empty.txt", "", "0", "0")
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body %s", rec.Code, rec.Body)
	}
}

func TestResumableUploadOffsetMismatch409(t *testing.T) {
	h := newTestAPI(t)
	id := createDrop(t, h, "x")
	put := "/api/drops/" + id + "/files/a.bin"
	if rec := doReqResume(t, h, put, "1234", "0", "10"); rec.Code != 202 {
		t.Fatalf("setup status = %d", rec.Code)
	}
	rec := doReqResume(t, h, put, "56", "2", "10")
	if rec.Code != 409 {
		t.Fatalf("status = %d, want 409; body %s", rec.Code, rec.Body)
	}
	var body struct {
		Offset int64 `json:"offset"`
	}
	json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Offset != 4 {
		t.Errorf("offset = %d, want 4", body.Offset)
	}
}

func TestResumableUploadHeaderValidation(t *testing.T) {
	h := newTestAPI(t)
	id := createDrop(t, h, "x")
	put := "/api/drops/" + id + "/files/a.bin"
	for _, tc := range []struct{ name, offset, total string }{
		{"offset only", "0", ""},
		{"total only", "", "10"},
		{"junk offset", "abc", "10"},
		{"negative offset", "-1", "10"},
		{"zero total", "0", "0"},
		{"offset beyond total", "11", "10"},
	} {
		if rec := doReqResume(t, h, put, "x", tc.offset, tc.total); rec.Code != 400 {
			t.Errorf("%s: status = %d, want 400 (body %s)", tc.name, rec.Code, rec.Body)
		}
	}
}

func TestUploadStatusUnknownDrop404(t *testing.T) {
	h := newTestAPI(t)
	if rec := doReq(t, h, "GET", "/api/drops/zzzzzzzzzz/uploads/a.bin?session=test-session", testToken, ""); rec.Code != 404 {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestUploadStatusNoPending(t *testing.T) {
	h := newTestAPI(t)
	id := createDrop(t, h, "x")
	rec := doReq(t, h, "GET", "/api/drops/"+id+"/uploads/never.bin?session=test-session", testToken, "")
	if rec.Code != 200 {
		t.Fatalf("status = %d; body %s", rec.Code, rec.Body)
	}
	var st struct {
		Offset   int64 `json:"offset"`
		Complete bool  `json:"complete"`
	}
	json.Unmarshal(rec.Body.Bytes(), &st)
	if st.Offset != 0 || st.Complete {
		t.Errorf("status = %+v, want offset 0 complete false", st)
	}
}

func TestUploadStatusRequiresAuth(t *testing.T) {
	h := newTestAPI(t)
	if rec := doReq(t, h, "GET", "/api/drops/x/uploads/a.bin", "", ""); rec.Code != 401 {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestUploadRequiresOffsetTotalAndSession(t *testing.T) {
	h := newTestAPI(t)
	id := createDrop(t, h, "x")
	put := "/api/drops/" + id + "/files/a.bin"
	for _, tc := range []struct {
		name    string
		headers map[string]string
	}{
		{"no headers", nil},
		{"no session", map[string]string{"Upload-Offset": "0", "Upload-Total": "5"}},
	} {
		req := httptest.NewRequest("PUT", put, strings.NewReader("fresh"))
		req.Header.Set("Authorization", "Bearer "+testToken)
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 400 {
			t.Errorf("%s: status = %d, want 400; body %s", tc.name, rec.Code, rec.Body)
		}
	}
}

// A row the database refuses takes its bytes with it: nothing is left in
// files/ for a path no entry names, and nothing is left staged either. The
// anonymous catch PUT is where this matters most, because it skips the
// advisory admission check (it has no user row to read) and the commit is
// the only gate the owner's quota has.
func TestACommitRefusedByTheRowTakesItsBytesWithIt(t *testing.T) {
	h, b := newTestAPIBackend(t)
	quota := int64(5)
	if _, err := b.DB.UpdateUser(metadb.DefaultAdminName, metadb.Settings{QuotaBytes: &quota}); err != nil {
		t.Fatal(err)
	}
	id := createDrop(t, h, "tight")
	rec := doReqResume(t, h, "/api/drops/"+id+"/files/big.bin", strings.Repeat("x", 10), "0", "10")
	if rec.Code != 507 || errCode(t, rec.Body.String()) != "quota" {
		t.Fatalf("over quota = %d %s, want 507 quota", rec.Code, rec.Body)
	}
	if _, err := b.FS.Stat(id, "big.bin"); !errors.Is(err, dropfs.ErrNotFound) {
		t.Fatalf("bytes for a refused commit = %v, want ErrNotFound", err)
	}

	catch := createCatch(t, h, `{"name":"inbox","catch":true}`)
	rec = doReq(t, h, "PUT", "/catch/"+catch+"/files/big.bin", "", strings.Repeat("x", 10))
	if rec.Code != 507 || errCode(t, rec.Body.String()) != "quota" {
		t.Fatalf("catch over quota = %d %s, want 507 quota", rec.Code, rec.Body)
	}
	if _, err := b.FS.Stat(catch, "big.bin"); !errors.Is(err, dropfs.ErrNotFound) {
		t.Fatalf("catch bytes for a refused commit = %v, want ErrNotFound", err)
	}
	d, err := b.DB.Drop(catch)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Files) != 0 {
		t.Fatalf("a refused catch upload left rows behind: %+v", d.Files)
	}
	if n, err := b.FS.PartSize(catch, "big.bin"); err != nil || n != 0 {
		t.Fatalf("staged part after a refused commit = %d (%v), want 0", n, err)
	}
}

// A resumed upload keeps what landed and commits the whole file: the part
// survives between the two requests, status reports it, and the committed
// hash covers both halves.
func TestAResumedUploadKeepsItsPart(t *testing.T) {
	h, b := newTestAPIBackend(t)
	id := createDrop(t, h, "resumed")
	put := "/api/drops/" + id + "/files/six.bin"
	if rec := doReqResume(t, h, put, "abc", "0", "6"); rec.Code != 202 {
		t.Fatalf("first chunk = %d %s, want 202", rec.Code, rec.Body)
	}
	if n, err := b.FS.PartSize(id, "six.bin"); err != nil || n != 3 {
		t.Fatalf("staged part = %d (%v), want 3", n, err)
	}
	rec := doReq(t, h, "GET", "/api/drops/"+id+"/uploads/six.bin?session=test-session", testToken, "")
	var st struct {
		Offset   int64 `json:"offset"`
		Complete bool  `json:"complete"`
	}
	unmarshal(t, rec, &st)
	if st.Offset != 3 || st.Complete {
		t.Fatalf("status between chunks = %+v, want offset 3 complete false", st)
	}
	rec = doReqResume(t, h, put, "def", "3", "6")
	if rec.Code != 201 {
		t.Fatalf("second chunk = %d %s, want 201", rec.Code, rec.Body)
	}
	var done struct {
		Size   int64  `json:"size"`
		SHA256 string `json:"sha256"`
	}
	unmarshal(t, rec, &done)
	want := fmt.Sprintf("%x", sha256.Sum256([]byte("abcdef")))
	if done.Size != 6 || done.SHA256 != want {
		t.Fatalf("committed = %+v, want size 6 sha %s", done, want)
	}
}
