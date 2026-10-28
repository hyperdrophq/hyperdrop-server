package api

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"hyperdrop/server/internal/domain"
)

// publishAPIParts is publishAPI with the handler behind it, for a test that
// sets one of its seams.
func publishAPIParts(t *testing.T) (http.Handler, *handler, Backend) {
	t.Helper()
	dom, err := domain.Load(filepath.Join(t.TempDir(), "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	if err := dom.Adopt("share.example.com"); err != nil {
		t.Fatal(err)
	}
	b := testBackend(t)
	hd := newHandler(b, "2.0.0", dom, nil, Deployment{})
	return hd.routes(), hd, b
}

// A commit reads its staged records and writes its journal before it takes
// the share's swap lock: while that prepare step runs (held here by the
// seam, with the journal already written), a visitor's read of the share
// answers at once.
func TestACommitPreparesOutsideTheSwapLock(t *testing.T) {
	h, hd, b := publishAPIParts(t)
	id := createShare(t, h, "site")
	slug := uploadGetSlug(t, h, id, "page.txt", "served throughout")
	pid := openPublish(t, h, testToken, id)
	stageFile(t, h, id, pid, "a.txt", "staged a")

	prepared, release := make(chan struct{}), make(chan struct{})
	hd.publishPrepared = func(string, string) {
		close(prepared)
		<-release
	}
	done := make(chan int, 1)
	go func() { done <- commitPublish(t, h, id, pid, `{"files":["a.txt"]}`).Code }()
	<-prepared
	if j, held, err := b.FS.ReadJournal(id, pid); err != nil || !held || j.Rows != nil {
		close(release)
		t.Fatalf("the journal during the prepare step: %+v held %v, %v", j, held, err)
	}
	read := make(chan int, 1)
	go func() { read <- req(t, h, "GET", "files.share.example.com", "/view/"+id+"/"+slug).Code }()
	select {
	case code := <-read:
		if code != 200 {
			close(release)
			t.Fatalf("the read during the prepare step = %d", code)
		}
	case <-time.After(2 * time.Second):
		close(release)
		<-read
		t.Fatal("a visitor's read waited for a commit's prepare step")
	}
	close(release)
	if code := <-done; code != 200 {
		t.Fatalf("the commit = %d", code)
	}
	if got, _ := publishedBytes(t, b, id, "a.txt"); got != "staged a" {
		t.Fatalf("a.txt = %q", got)
	}
}
