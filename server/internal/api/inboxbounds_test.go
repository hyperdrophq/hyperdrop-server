package api

import (
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"hyperdrop/server/internal/metadb"
)

// An inbox with no file cap of its own still takes at most
// metadb.InboxMaxFiles files, and zero-byte ones count: they pass every
// byte bound, so the count is the only thing stopping a stranger.
func TestInboxRefusesFilesPastTheServerBound(t *testing.T) {
	defer func(n int) { metadb.InboxMaxFiles = n }(metadb.InboxMaxFiles)
	metadb.InboxMaxFiles = 3
	b := testBackend(t)
	h := New(b, "test", testDomain(t), nil)
	id := createInbox(t, h, `{"name":"inbox","receive":true,"maxBytes":1}`)
	for i := 0; i < 4; i++ {
		req := httptest.NewRequest("PUT", fmt.Sprintf("/receive/%s/files/f%d", id, i), strings.NewReader(""))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		want := 201
		if i == 3 {
			want = 413
		}
		if rec.Code != want {
			t.Fatalf("upload %d = %d %s, want %d", i, rec.Code, rec.Body, want)
		}
	}
	if s, err := b.DB.Share(id); err != nil || len(s.Files) != 3 {
		t.Fatalf("inbox holds %d files, %v", len(s.Files), err)
	}
}

// Senders racing on one name each land under their own: the collision is
// decided against the live rows under the claims' lock, never against a
// snapshot read before another sender committed and released the name.
func TestConcurrentSameNameSendersNeverOverwriteEachOther(t *testing.T) {
	b := testBackend(t)
	h := New(b, "test", testDomain(t), nil)
	id := createInbox(t, h, `{"name":"inbox","receive":true}`)
	const senders = inboxUploadsPerShare
	var wg sync.WaitGroup
	for i := 0; i < senders; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := fmt.Sprintf("sender %02d", i)
			req := httptest.NewRequest("PUT", "/receive/"+id+"/files/report.txt", strings.NewReader(body))
			req.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", i+1)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != 201 {
				t.Errorf("sender %d = %d %s", i, rec.Code, rec.Body)
			}
		}(i)
	}
	wg.Wait()
	s, err := b.DB.Share(id)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range s.Files {
		fh, _, err := b.FS.Open(id, f.Path)
		if err != nil {
			t.Fatalf("%s: %v", f.Path, err)
		}
		data, _ := io.ReadAll(fh)
		fh.Close()
		seen[string(data)] = true
	}
	if len(s.Files) != senders || len(seen) != senders {
		t.Fatalf("%d rows holding %d distinct bodies, want %d of each", len(s.Files), len(seen), senders)
	}
}
