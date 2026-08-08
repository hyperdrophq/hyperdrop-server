package api

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestZipDownload(t *testing.T) {
	h := newTestAPI(t)
	id, _ := shareWithFiles(t, h, "bundle", map[string]string{
		"a.txt":        "alpha",
		"sub/b.txt":    "bravo",
		"sub/c%20d.md": "charlie delta",
	})
	rec := doReq(t, h, "GET", "/zip/"+id, "", "")
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/zip" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "bundle.zip") {
		t.Errorf("Content-Disposition = %q, want bundle.zip", cd)
	}

	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	want := map[string]string{"a.txt": "alpha", "sub/b.txt": "bravo", "sub/c d.md": "charlie delta"}
	if len(zr.File) != len(want) {
		t.Fatalf("zip has %d entries, want %d", len(zr.File), len(want))
	}
	for _, f := range zr.File {
		wantContent, ok := want[f.Name]
		if !ok {
			t.Errorf("unexpected entry %q", f.Name)
			continue
		}
		if f.Method != zip.Store {
			t.Errorf("entry %q method = %d, want Store", f.Name, f.Method)
		}
		rc, _ := f.Open()
		data, _ := io.ReadAll(rc)
		rc.Close()
		if string(data) != wantContent {
			t.Errorf("entry %q = %q, want %q", f.Name, data, wantContent)
		}
	}
}

func TestZipUnknownShare404(t *testing.T) {
	h := newTestAPI(t)
	if rec := doReq(t, h, "GET", "/zip/zzzzzzzzzz", "", ""); rec.Code != 404 {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestZipUnnamedShareUsesID(t *testing.T) {
	h := newTestAPI(t)
	id, _ := shareWithFiles(t, h, "", map[string]string{"a.txt": "x", "b.txt": "y"})
	rec := doReq(t, h, "GET", "/zip/"+id, "", "")
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, id+".zip") {
		t.Errorf("Content-Disposition = %q, want %s.zip", cd, id)
	}
}
