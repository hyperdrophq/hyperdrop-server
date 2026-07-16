package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// doReqResume issues a PUT with Upload-Offset/Upload-Total headers.
func doReqResume(t *testing.T, h http.Handler, path, body, offset, total string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("PUT", path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testToken)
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
	id := createShare(t, h, "big")
	put := "/api/shares/" + id + "/files/big.bin"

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
	rec = doReq(t, h, "GET", "/api/shares/"+id+"/uploads/big.bin", testToken, "")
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
	rec = doReq(t, h, "GET", "/api/shares/"+id+"/uploads/big.bin", testToken, "")
	json.Unmarshal(rec.Body.Bytes(), &st)
	if !st.Complete || st.Offset != 11 || st.Slug != done.Slug {
		t.Fatalf("complete status = %+v, want offset 11 complete true slug %s", st, done.Slug)
	}
}

func TestResumableUploadOffsetMismatch409(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "x")
	put := "/api/shares/" + id + "/files/a.bin"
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
	id := createShare(t, h, "x")
	put := "/api/shares/" + id + "/files/a.bin"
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

func TestUploadStatusUnknownShare404(t *testing.T) {
	h := newTestAPI(t)
	if rec := doReq(t, h, "GET", "/api/shares/zzzzzzzzzz/uploads/a.bin", testToken, ""); rec.Code != 404 {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestUploadStatusNoPending(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "x")
	rec := doReq(t, h, "GET", "/api/shares/"+id+"/uploads/never.bin", testToken, "")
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
	if rec := doReq(t, h, "GET", "/api/shares/x/uploads/a.bin", "", ""); rec.Code != 401 {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

// Legacy header-less PUT keeps full-replace semantics even when a .part is
// pending: it overwrites from scratch.
func TestLegacyPutReplacesPending(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "x")
	put := "/api/shares/" + id + "/files/a.bin"
	if rec := doReqResume(t, h, put, "1234", "0", "10"); rec.Code != 202 {
		t.Fatalf("setup status = %d", rec.Code)
	}
	rec := doReq(t, h, "PUT", put, testToken, "fresh")
	if rec.Code != 201 {
		t.Fatalf("legacy PUT status = %d; body %s", rec.Code, rec.Body)
	}
	var resp struct {
		Size int64 `json:"size"`
	}
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Size != 5 {
		t.Errorf("size = %d, want 5 (full replace)", resp.Size)
	}
}
