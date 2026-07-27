package mimetype

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestViewable(t *testing.T) {
	cases := []struct {
		mime string
		want bool
	}{
		{"image/png", true},
		{"video/mp4", true},
		{"audio/mpeg", true},
		{"text/plain; charset=utf-8", true},
		{"text/html; charset=utf-8", true},
		{"application/pdf", true},
		{"application/json", true},
		{"application/xml", true},
		{"application/rss+xml", true},
		{"application/geo+json", true},
		{"application/octet-stream", false},
		{"application/x-apple-diskimage", false},
		{"application/zip", false},
		{"application/vnd.microsoft.portable-executable", false},
		{"", false},
		{"garbage", false},
	}
	for _, tc := range cases {
		if got := Viewable(tc.mime); got != tc.want {
			t.Errorf("Viewable(%q) = %v, want %v", tc.mime, got, tc.want)
		}
	}
}

func TestDetectByExtension(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.pdf")
	os.WriteFile(p, []byte("%PDF-1.4"), 0o644)
	f, _ := os.Open(p)
	defer f.Close()
	if got := Detect(f, "f.pdf"); got != "application/pdf" {
		t.Fatalf("Detect = %q, want application/pdf", got)
	}
}

func TestDetectSniffsExtensionless(t *testing.T) {
	dir := t.TempDir()
	txt := filepath.Join(dir, "notes")
	os.WriteFile(txt, []byte("plain old text\n"), 0o644)
	f, _ := os.Open(txt)
	defer f.Close()
	if got := Detect(f, "notes"); got != "text/plain; charset=utf-8" {
		t.Fatalf("Detect(text) = %q", got)
	}
	// Read position must be restored for the caller (serving reuses the handle).
	buf := make([]byte, 5)
	n, _ := f.Read(buf)
	if string(buf[:n]) != "plain" {
		t.Fatalf("file position not rewound: read %q", buf[:n])
	}

	bin := filepath.Join(dir, "blob")
	os.WriteFile(bin, []byte{0x00, 0x01, 0x02, 0xff, 0xfe}, 0o644)
	fb, _ := os.Open(bin)
	defer fb.Close()
	if got := Detect(fb, "blob"); !strings.HasPrefix(got, "application/octet-stream") {
		t.Fatalf("Detect(binary) = %q", got)
	}
}

func TestDetectPath(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.txt")
	os.WriteFile(p, []byte("hi"), 0o644)
	if got := DetectPath(p, "a.txt"); got != "text/plain; charset=utf-8" {
		t.Fatalf("DetectPath = %q", got)
	}
	if got := DetectPath(filepath.Join(t.TempDir(), "missing"), "missing"); got != "" {
		t.Fatalf("DetectPath(missing) = %q, want empty", got)
	}
}

func TestCompressible(t *testing.T) {
	cases := []struct {
		mime string
		want bool
	}{
		{"text/plain; charset=utf-8", true},
		{"text/html; charset=utf-8", true},
		{"text/csv", true},
		{"text/markdown", true},
		{"application/json", true},
		{"application/xml", true},
		{"application/javascript", true},
		{"image/svg+xml", true},        // the one image type that is really text
		{"application/geo+json", true}, // +json suffix
		{"application/rss+xml", true},  // +xml suffix
		{"application/x-ndjson", true},
		// Already-compressed or opaque payloads: spending CPU on these buys
		// nothing and costs the exact Content-Length.
		{"image/png", false},
		{"image/jpeg", false},
		{"video/mp4", false},
		{"audio/mpeg", false},
		{"application/pdf", false}, // viewable, but internally deflated already
		{"application/zip", false},
		{"application/octet-stream", false},
		{"", false},
		{"garbage", false},
	}
	for _, tc := range cases {
		if got := Compressible(tc.mime); got != tc.want {
			t.Errorf("Compressible(%q) = %v, want %v", tc.mime, got, tc.want)
		}
	}
}
