package api

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hyperdrop/server/internal/linked"
)

// Readers of one share under one key share one walk: concurrent readers
// of a cold entry wait for the walk in flight rather than starting their
// own, and later readers within the TTL reuse it. A new key walks again.
func TestLinkedWalksComposeOncePerKey(t *testing.T) {
	var c linkedWalks
	var walks atomic.Int32
	release := make(chan struct{})
	compose := func() (linked.Listing, bool) {
		walks.Add(1)
		<-release
		return linked.Listing{Entries: []linked.Entry{{Rel: "a.jpg"}}}, true
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w := c.get("abcdefghjk", "k1", compose); len(w.listing.Entries) != 1 || !w.readable {
				t.Errorf("walk = %+v", w)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	c.get("abcdefghjk", "k1", compose)
	if n := walks.Load(); n != 1 {
		t.Fatalf("20 concurrent readers and one more walked %d times, want 1", n)
	}
	c.get("abcdefghjk", "k2", compose)
	if n := walks.Load(); n != 2 {
		t.Fatalf("a new key walked %d times in all, want 2", n)
	}
}

// An entry past its TTL is walked again, and the cache stays bounded.
func TestLinkedWalksExpireAndStayBounded(t *testing.T) {
	c := linkedWalks{ttl: time.Millisecond}
	var walks atomic.Int32
	compose := func() (linked.Listing, bool) { walks.Add(1); return linked.Listing{}, true }
	c.get("abcdefghjk", "k", compose)
	time.Sleep(5 * time.Millisecond)
	c.get("abcdefghjk", "k", compose)
	if n := walks.Load(); n != 2 {
		t.Fatalf("walked %d times across an expiry, want 2", n)
	}
	for i := range linkedWalkMax * 2 {
		c.get(strings.Repeat("x", 9)+string(rune('a'+i%26))+strings.Repeat("y", i/26), "k", compose)
	}
	if n := len(c.byShare); n > linkedWalkMax {
		t.Fatalf("cache holds %d shares, want at most %d", n, linkedWalkMax)
	}
}

// The slugs a walk was handed are kept for its next reader only when they
// are lasting; a read-only server's one-response slugs never are.
func TestLinkedWalkKeepsOnlyLastingSlugs(t *testing.T) {
	w := &linkedWalk{done: make(chan struct{})}
	fills := 0
	fill := func(rels []string) (map[string]string, error) {
		fills++
		out := map[string]string{}
		for _, r := range rels {
			out[r] = "slug-" + r
		}
		return out, nil
	}
	if _, err := w.slugs([]string{"a"}, false, fill); err != nil {
		t.Fatal(err)
	}
	if _, err := w.slugs([]string{"a"}, true, fill); err != nil {
		t.Fatal(err)
	}
	got, err := w.slugs([]string{"a"}, true, fill)
	if err != nil || got["a"] != "slug-a" || fills != 2 {
		t.Fatalf("slugs = %v %v after %d fills, want slug-a after 2", got, err, fills)
	}
}

// From the outside: a public read within the TTL answers the walk an
// earlier public read took, while the owner's read walks the folder as it
// is; every edit to the share answers on the very next public read, the
// hide and the revoke included, because the edit moves the cache's key.
func TestPublicLinkedReadsReuseTheWalkAndEveryEditMovesIt(t *testing.T) {
	vol := seedLinkedVolume(t)
	roots, err := linked.NewRoots(nil, []string{vol})
	if err != nil {
		t.Fatal(err)
	}
	b := testBackendWithRoots(t, roots)
	hd := newHandler(b, "2.0.0", testDomain(t), nil, Deployment{})
	hd.walks.ttl = time.Hour
	h := hd.routes()
	bob := grantedUser(t, h, "bob", "photo/2024")
	var made revokedView
	unmarshal(t, doReq(t, h, "POST", "/api/shares", bob, `{"source":"photo/2024","name":"trip"}`), &made)
	slugA := slugOf(t, made, "a.jpg")
	if rec := doReq(t, h, "GET", "/share/"+made.ID, "", ""); !strings.Contains(rec.Body.String(), "b.jpg") {
		t.Fatalf("first public listing: %d", rec.Code)
	}

	if err := os.WriteFile(filepath.Join(vol, "photo", "2024", "c.jpg"), []byte("C"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rec := doReq(t, h, "GET", "/share/"+made.ID, "", ""); strings.Contains(rec.Body.String(), "c.jpg") {
		t.Fatal("a public read inside the TTL walked the folder again")
	}
	var owner revokedView
	unmarshal(t, doReq(t, h, "GET", "/api/shares/"+made.ID, bob, ""), &owner)
	slugOf(t, owner, "c.jpg") // the owner's read is fresh

	if rec := doReq(t, h, "PATCH", "/api/shares/"+made.ID, bob, `{"linked":{"photo/2024":{"hide":["a.jpg"]}}}`); rec.Code != 200 {
		t.Fatalf("hide: %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "GET", "/download/"+made.ID+"/"+slugA, "", ""); rec.Code != 404 {
		t.Fatalf("hidden entry right after the hide: %d, want 404", rec.Code)
	}
	if rec := doReq(t, h, "GET", "/share/"+made.ID, "", ""); !strings.Contains(rec.Body.String(), "c.jpg") {
		t.Fatal("the edit did not move the cache's key: the new file is still missing")
	}
	if rec := doReq(t, h, "PATCH", "/api/shares/"+made.ID, bob, `{"linked":{"photo/2024":{"show":["a.jpg"]}}}`); rec.Code != 200 {
		t.Fatalf("show: %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "GET", "/download/"+made.ID+"/"+slugA, "", ""); rec.Code != 200 {
		t.Fatalf("shown entry: %d, want 200", rec.Code)
	}
	if rec := doReq(t, h, "PATCH", "/api/users/bob", testToken, `{"sourceRoots":[],"confirmRevoke":true}`); rec.Code != 200 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	rec := doReq(t, h, "GET", "/download/"+made.ID+"/"+slugA, "", "")
	if rec.Body.String() == "AAAA" || !strings.Contains(rec.Body.String(), "not available on this server") {
		t.Fatalf("revoked entry right after the revoke: %d %q", rec.Code, rec.Body.String())
	}
}
