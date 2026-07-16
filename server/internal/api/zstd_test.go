package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func zstdBytes(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	zw.Write([]byte(s))
	zw.Close()
	return buf.Bytes()
}

// putRaw sends a PUT with an arbitrary byte body and optional headers.
func putRaw(t *testing.T, h http.Handler, path string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("PUT", path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testToken)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestZstdUploadHeaderless(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "z")
	content := strings.Repeat("compressible text ", 200)

	rec := putRaw(t, h, "/api/shares/"+id+"/files/a.txt", zstdBytes(t, content),
		map[string]string{"Content-Encoding": "zstd"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body)
	}
	var out struct {
		Size int64  `json:"size"`
		Slug string `json:"slug"`
	}
	unmarshal(t, rec, &out)
	if out.Size != int64(len(content)) { // ORIGINAL bytes, not wire bytes
		t.Fatalf("stored size %d, want %d", out.Size, len(content))
	}
	get := doReq(t, h, "GET", "/v/"+id+"/"+out.Slug, "", "")
	if get.Body.String() != content {
		t.Fatal("roundtrip mismatch")
	}
}

func TestZstdUploadOffsetModeAndResume(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "z")
	content := strings.Repeat("resumable compressible ", 300)
	half := len(content) / 2
	total := strconv.Itoa(len(content))

	// Chunk 1: its own zstd stream, offsets in ORIGINAL bytes.
	r1 := putRaw(t, h, "/api/shares/"+id+"/files/big.txt", zstdBytes(t, content[:half]),
		map[string]string{"Content-Encoding": "zstd", "Upload-Offset": "0", "Upload-Total": total})
	if r1.Code != http.StatusAccepted {
		t.Fatalf("chunk1 status %d body %s", r1.Code, r1.Body)
	}
	var part struct {
		Offset int64 `json:"offset"`
	}
	unmarshal(t, r1, &part)
	if part.Offset != int64(half) {
		t.Fatalf("offset after chunk1 = %d, want %d (original bytes)", part.Offset, half)
	}
	// Chunk 2: fresh independent zstd stream from the offset.
	r2 := putRaw(t, h, "/api/shares/"+id+"/files/big.txt", zstdBytes(t, content[half:]),
		map[string]string{"Content-Encoding": "zstd", "Upload-Offset": strconv.Itoa(half), "Upload-Total": total})
	if r2.Code != http.StatusCreated {
		t.Fatalf("chunk2 status %d body %s", r2.Code, r2.Body)
	}
	var out struct {
		Size int64  `json:"size"`
		Slug string `json:"slug"`
	}
	unmarshal(t, r2, &out)
	if out.Size != int64(len(content)) {
		t.Fatalf("size = %d, want %d", out.Size, len(content))
	}
	get := doReq(t, h, "GET", "/v/"+id+"/"+out.Slug, "", "")
	if get.Body.String() != content {
		t.Fatal("roundtrip mismatch")
	}
}

func TestZstdGarbageRejected(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "z")
	rec := putRaw(t, h, "/api/shares/"+id+"/files/x.bin", []byte("this is not zstd at all"),
		map[string]string{"Content-Encoding": "zstd"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("garbage status = %d body %s, want 400", rec.Code, rec.Body)
	}
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &e); e.Error == "" {
		t.Fatal("expected a JSON error body")
	}
}

func TestUnknownEncodingRejected(t *testing.T) {
	h := newTestAPI(t)
	id := createShare(t, h, "z")
	rec := putRaw(t, h, "/api/shares/"+id+"/files/x.bin", []byte("data"),
		map[string]string{"Content-Encoding": "br"})
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415", rec.Code)
	}
}
