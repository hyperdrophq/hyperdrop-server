package metadb

import (
	"database/sql"
	"fmt"
	"math"
	"reflect"
	"strings"
	"sync/atomic"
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

// TestPiecesLeaveReadConnectionsForShortReads holds every piece slot and
// expects a page's pieces to wait for one, without taking a read
// connection, while a short read still gets its own at once.
func TestPiecesLeaveReadConnectionsForShortReads(t *testing.T) {
	db := openTest(t)
	if pieceConns >= readConns {
		t.Fatalf("pieceConns = %d leaves no read connection of the %d free", pieceConns, readConns)
	}
	for range pieceConns {
		db.pieceSlots <- struct{}{}
	}
	var ran atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- db.readPieces(3, 3, func(*sql.Tx, int) error { ran.Add(1); return nil })
	}()
	time.Sleep(50 * time.Millisecond)
	if n := ran.Load(); n != 0 {
		t.Fatalf("%d pieces ran with every slot held", n)
	}
	if got := db.r.Stats().InUse; got != 0 {
		t.Fatalf("%d read connections in use by pieces that wait for a slot", got)
	}
	if err := db.read(func(tx *sql.Tx) error { var n int; return tx.QueryRow(`SELECT 1`).Scan(&n) }); err != nil {
		t.Fatalf("a short read beside waiting pieces: %v", err)
	}
	for range pieceConns {
		<-db.pieceSlots
	}
	if err := <-done; err != nil || ran.Load() != 3 {
		t.Fatalf("pieces after the slots freed: ran %d, err %v", ran.Load(), err)
	}
}

// TestAPageWhoseSharesWereAllDeletedIsReadAgain deletes every share of a
// page between the read of its ids and the read of its rows, and expects the
// shares after them, never an empty page: an empty page ends a walk.
func TestAPageWhoseSharesWereAllDeletedIsReadAgain(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	var ids []string
	for i := range 3 {
		d := mustShare(t, db, CreateOptions{Name: fmt.Sprintf("share %d", i), Owner: "alice", CreatedAt: at.Add(time.Duration(i) * time.Second)})
		ids = append(ids, d.ID)
	}
	reads := 0
	db.afterPageIDs = func() {
		if reads++; reads > 1 {
			return
		}
		for _, id := range ids[1:] {
			if err := db.DeleteShare(id); err != nil {
				t.Errorf("delete %s: %v", id, err)
			}
		}
	}
	page, err := db.List(ListQuery{Owner: "alice", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Shares) != 1 || page.Shares[0].ID != ids[0] || page.NextCursor != "" {
		t.Fatalf("page = %d shares, cursor %q; want the one share left and no cursor", len(page.Shares), page.NextCursor)
	}
	if reads != 2 {
		t.Fatalf("the ids were read %d times, want 2", reads)
	}
}

func TestASearchWindowCannotOverflow(t *testing.T) {
	for _, c := range []struct {
		offset, limit int
		want          bool
	}{{0, 100, true}, {searchWindowMax - 100, 100, true}, {searchWindowMax, 1, false}, {math.MaxInt, 100, false}, {100, math.MaxInt, false}, {-1, 100, false}} {
		if got := inSearchWindow(c.offset, c.limit); got != c.want {
			t.Errorf("inSearchWindow(%d, %d) = %v, want %v", c.offset, c.limit, got, c.want)
		}
	}
}

// TestAnIDNamedTwiceIsFetchedOnce expects a row once however often its id is
// asked for: a row listed twice would be handed its files twice.
func TestAnIDNamedTwiceIsFetchedOnce(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustShare(t, db, CreateOptions{Name: "one", Owner: "alice", CreatedAt: at})
	commit(t, db, d.ID, "a.txt", 1)
	err := db.read(func(tx *sql.Tx) error {
		order, err := fetchRows(tx, []string{d.ID, d.ID})
		if err != nil {
			return err
		}
		if len(order) != 1 {
			t.Fatalf("fetchRows answered %d rows for one share named twice", len(order))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestAPanicInAPieceReachesTheCaller expects a piece's panic on the calling
// goroutine, where a request's recovery answers it, with every slot given
// back.
func TestAPanicInAPieceReachesTheCaller(t *testing.T) {
	db := openTest(t)
	func() {
		defer func() {
			if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), "piece 1 broke") {
				t.Fatalf("recovered %v, want the piece's panic", r)
			}
		}()
		_ = db.readPieces(4, 2, func(_ *sql.Tx, p int) error {
			if p == 1 {
				panic("piece 1 broke")
			}
			return nil
		})
		t.Fatal("readPieces returned")
	}()
	if n := len(db.pieceSlots); n != 0 {
		t.Fatalf("%d piece slots still held", n)
	}
}
