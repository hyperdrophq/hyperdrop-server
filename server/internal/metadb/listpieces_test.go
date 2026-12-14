package metadb

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// A page of more shares than one piece holds is read in pieces, several at
// once, and answers what one transaction answers: the rows in the index's
// order, each with its files window, and each with its direct-link keys.
func TestAPageReadInPiecesAnswersTheRowsOfOneRead(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	n := 3*pieceRows + 7
	var keyed Share
	for i := range n {
		d := mustShare(t, db, CreateOptions{Name: fmt.Sprintf("share %03d", i), Owner: "alice", CreatedAt: at.Add(time.Duration(i) * time.Second)})
		commit(t, db, d.ID, "a.txt", 1)
		if i%5 == 0 {
			commit(t, db, d.ID, "b.txt", 2)
		}
		if i == pieceRows+3 {
			keyed = d
		}
	}
	minted, err := db.MintFileKeys(keyed.ID, []string{fileSlug(t, db, keyed.ID, "a.txt")}, at)
	if err != nil || len(minted) != 1 {
		t.Fatalf("minting a key: %v, %v", minted, err)
	}

	p, err := db.List(ListQuery{Owner: "alice", Limit: n})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Shares) != n || p.Total != n {
		t.Fatalf("the page holds %d of %d shares, total %d", len(p.Shares), n, p.Total)
	}
	for i, got := range p.Shares {
		if want := fmt.Sprintf("share %03d", n-1-i); got.Name != want {
			t.Fatalf("row %d is %q, want %q: the pieces are out of order", i, got.Name, want)
		}
		if got.FileKeys == nil {
			t.Fatalf("row %d came without its keys read", i)
		}
		one, err := db.ShareCapped(got.ID, DefaultMaxFilesPerShare)
		if err != nil {
			t.Fatal(err)
		}
		if got.ID == keyed.ID {
			if !reflect.DeepEqual(got.FileKeys, minted) {
				t.Fatalf("the keyed share's keys: %v, want %v", got.FileKeys, minted)
			}
		} else if len(got.FileKeys) != 0 {
			t.Fatalf("row %d holds keys it never minted: %v", i, got.FileKeys)
		}
		got.FileKeys = nil
		if !reflect.DeepEqual(got, one) {
			t.Fatalf("row %d differs from the share read alone:\npage  %+v\nalone %+v", i, got, one)
		}
	}
}

// When the page's file budget runs out before its last share, the windows
// are planned over the whole page, as one read plans them, however many
// pieces read the rows.
func TestAPageReadInPiecesKeepsThePageFileBudget(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	n := 2*pieceRows + 5
	for i := range n {
		d := mustShare(t, db, CreateOptions{Name: fmt.Sprintf("share %03d", i), Owner: "alice", CreatedAt: at.Add(time.Duration(i) * time.Second)})
		commit(t, db, d.ID, "a.txt", 1)
		commit(t, db, d.ID, "b.txt", 1)
	}
	budget := 2*pieceRows + 1
	p, err := db.List(ListQuery{Owner: "alice", Limit: n, MaxFiles: 2, MaxPageFiles: budget})
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	for i, d := range p.Shares {
		files += len(d.Files)
		want := max(min(2, budget-2*i), 0)
		if len(d.Files) != want || d.Truncated != (want < 2) {
			t.Fatalf("row %d shows %d files (truncated %v), want %d", i, len(d.Files), d.Truncated, want)
		}
	}
	if len(p.Shares) != n || files != budget {
		t.Fatalf("the page shows %d files over %d shares, want %d over %d", files, len(p.Shares), budget, n)
	}
}

// A search read in ranges of the name answers what the one pass answers:
// the same page, total, bytes and cursor, for a term many names hold, one
// few hold and one none holds, by offset and by cursor.
func TestASearchInRangesAnswersTheOnePassSearch(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	words := []string{"invoice", "Screenshot", "report", "Скриншот", "notes", "zebra"}
	const n = 400
	for i := range n {
		d := mustShare(t, db, CreateOptions{
			Name:  fmt.Sprintf("%s %03d", words[i%len(words)], (i*37)%n),
			Owner: "alice", CreatedAt: at.Add(time.Duration(i%50) * time.Second),
		})
		commit(t, db, d.ID, "a.txt", int64(1+i%7))
	}
	mustShare(t, db, CreateOptions{Name: "only once", Owner: "alice", CreatedAt: at})

	was := searchSplitShares
	t.Cleanup(func() { searchSplitShares = was })
	ask := func(q ListQuery, ranged bool) ListPage {
		t.Helper()
		searchSplitShares = 1 << 30
		if ranged {
			searchSplitShares = 1
			if splits, err := db.searchSplits("alice"); err != nil || len(splits) < 4 {
				t.Fatalf("the account is cut at %d names (%v), want several", len(splits), err)
			}
		}
		p, err := db.List(q)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, name := range []string{"invoice", "0", "screenshot 1", "скриншот", "only", "no such name", "e"} {
		for _, q := range []ListQuery{
			{Owner: "alice", Name: name, Limit: 30},
			{Owner: "alice", Name: name, Limit: 30, Offset: 45},
			{Owner: "alice", Name: name, Limit: 500},
		} {
			one, ranged := ask(q, false), ask(q, true)
			if !reflect.DeepEqual(one, ranged) {
				t.Fatalf("%q limit %d offset %d: in ranges %d rows, total %d, bytes %d, cursor %q; in one pass %d rows, total %d, bytes %d, cursor %q",
					name, q.Limit, q.Offset, len(ranged.Shares), ranged.Total, ranged.TotalBytes, ranged.NextCursor,
					len(one.Shares), one.Total, one.TotalBytes, one.NextCursor)
			}
		}
		// A walk by cursor reaches every match once, in the one pass's order.
		var walked, want []string
		for _, d := range ask(ListQuery{Owner: "alice", Name: name, Limit: 500}, false).Shares {
			want = append(want, d.ID)
		}
		q := ListQuery{Owner: "alice", Name: name, Limit: 17}
		for {
			p := ask(q, true)
			for _, d := range p.Shares {
				walked = append(walked, d.ID)
			}
			if p.Total != len(want) {
				t.Fatalf("%q: a page after %q counts %d matches, want %d", name, q.After, p.Total, len(want))
			}
			if p.NextCursor == "" {
				break
			}
			q.After = p.NextCursor
		}
		if !reflect.DeepEqual(walked, want) {
			t.Fatalf("%q: the walk in ranges reached %d shares, the one pass %d, or in another order", name, len(walked), len(want))
		}
	}
}

// The boot's read of the duplicates still copying walks the partial index
// that holds only those, never the shares table.
func TestCopyingSharesReadsItsPartialIndex(t *testing.T) {
	db := openTest(t)
	plan := planOf(t, db, copyingSharesSQL)
	if !strings.Contains(plan, "shares_copying") {
		t.Fatalf("the plan does not use shares_copying:\n%s", plan)
	}
}
