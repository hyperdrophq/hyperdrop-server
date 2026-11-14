package api

import (
	"testing"
)

// A listing page of stored shares reads their file keys inside the page's own
// transaction: the page costs the same number of read transactions for two
// shares as for six, and answers each file's key.
func TestAListingPageCostsNoPerShareKeyRead(t *testing.T) {
	h, db := newTestAPIWithUsers(t)
	cost := func() int64 {
		before := db.ReadTransactions()
		if rec := doReq(t, h, "GET", "/api/shares", testToken, ""); rec.Code != 200 {
			t.Fatalf("list: %d %s", rec.Code, rec.Body)
		}
		return db.ReadTransactions() - before
	}
	var keyed string
	add := func(n int) {
		for i := 0; i < n; i++ {
			id := createShare(t, h, "s")
			uploadFile(t, h, testToken, id, "a.txt", "A")
			if keyed == "" {
				keyed = id
				slug := getFileLinkShare(t, h, testToken, id).Files[0].Slug
				mintFileKey(t, h, testToken, id, slug)
			}
		}
	}
	add(2)
	few := cost()
	add(4)
	if many := cost(); many != few {
		t.Fatalf("a page of six shares opened %d read transactions, a page of two %d", many, few)
	}
	if got := getFileLinkShare(t, h, testToken, keyed); got.Files[0].FileKey == "" {
		t.Fatal("the keyed share's own answer lost its key")
	}
	rec := doReq(t, h, "GET", "/api/shares", testToken, "")
	var listing struct {
		Shares []fileLinkShare `json:"shares"`
	}
	unmarshal(t, rec, &listing)
	found := false
	for _, s := range listing.Shares {
		if s.ID == keyed {
			found = true
			if len(s.Files) != 1 || s.Files[0].FileKey == "" {
				t.Fatalf("the listing dropped the key: %+v", s.Files)
			}
		} else if len(s.Files) == 1 && s.Files[0].FileKey != "" {
			t.Fatalf("an unkeyed share carries a key: %+v", s.Files)
		}
	}
	if !found {
		t.Fatal("the keyed share is not listed")
	}
}
