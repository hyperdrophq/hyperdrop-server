package store

import (
	"strings"
	"testing"
)

func TestCommitRecordsMime(t *testing.T) {
	s, _ := New(t.TempDir())
	sh, _ := s.CreateShare(CreateOptions{Name: "m"})
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("hello"), -1, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile(sh.ID, "blob.bin", strings.NewReader("\x00\x01\x02\xff"), -1, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Get(sh.ID)
	mimes := map[string]string{}
	for _, f := range got.Files {
		mimes[f.Path] = f.Mime
	}
	if mimes["a.txt"] != "text/plain; charset=utf-8" {
		t.Errorf("a.txt mime = %q", mimes["a.txt"])
	}
	if !strings.HasPrefix(mimes["blob.bin"], "application/octet-stream") {
		t.Errorf("blob.bin mime = %q", mimes["blob.bin"])
	}
}

func TestLinkExistingRecordsMime(t *testing.T) {
	s, _ := New(t.TempDir())
	sh1, _ := s.CreateShare(CreateOptions{Name: "src"})
	s.AddFile(sh1.ID, "doc.txt", strings.NewReader("dedup me"), -1, CommitMeta{})
	src, _ := s.Get(sh1.ID)

	sh2, _ := s.CreateShare(CreateOptions{Name: "dst"})
	if _, err := s.LinkExisting(sh2.ID, "copy.txt", src.Files[0].SHA256, src.Files[0].Size, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	dst, _ := s.Get(sh2.ID)
	if dst.Files[0].Mime != "text/plain; charset=utf-8" {
		t.Fatalf("linked mime = %q", dst.Files[0].Mime)
	}
}

func TestResumableCommitRecordsMime(t *testing.T) {
	s, _ := New(t.TempDir())
	sh, _ := s.CreateShare(CreateOptions{Name: "r"})
	body := "resumable text content"
	if _, committed, err := s.AddFileAt(sh.ID, "r.txt", strings.NewReader(body), 0, int64(len(body)), CommitMeta{}); err != nil || !committed {
		t.Fatalf("AddFileAt: committed=%v err=%v", committed, err)
	}
	got, _ := s.Get(sh.ID)
	if got.Files[0].Mime != "text/plain; charset=utf-8" {
		t.Fatalf("mime = %q", got.Files[0].Mime)
	}
}
