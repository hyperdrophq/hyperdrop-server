package store

import (
	"fmt"
	"strings"
	"testing"
)

func TestReceiveFieldsPersistAndRoundTrip(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "logs from alex", Owner: "bob",
		Receive: true, Note: "send me the crash logs",
		MaxBytes: 1 << 30, MaxFiles: 20})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Receive || got.Note != "send me the crash logs" ||
		got.Closed || got.MaxBytes != 1<<30 || got.MaxFiles != 20 {
		t.Fatalf("round trip = %+v", got)
	}
	// Close, reopen: the switch persists through UpdateShare.
	if _, err := s.UpdateShare(sh.ID, UpdateOptions{SetClosed: true, Closed: true}); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.Get(sh.ID); !got.Closed {
		t.Fatal("close did not persist")
	}
	if _, err := s.UpdateShare(sh.ID, UpdateOptions{SetClosed: true, Closed: false}); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.Get(sh.ID); got.Closed {
		t.Fatal("reopen did not persist")
	}
	if _, err := s.UpdateShare(sh.ID, UpdateOptions{SetNote: true, Note: "new note"}); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.Get(sh.ID); got.Note != "new note" {
		t.Fatalf("note = %q", got.Note)
	}
}

// The listing's kind filter: requests never appear in the default listing,
// ordinary shares never in the receive listing, and each total is scoped.
func TestListPageScopesByKind(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.CreateShare(CreateOptions{Name: "plain", Owner: "bob"}); err != nil {
		t.Fatal(err)
	}
	req, err := s.CreateShare(CreateOptions{Name: "inbox", Owner: "bob", Receive: true})
	if err != nil {
		t.Fatal(err)
	}
	shares, total, err := s.ListPage(ListQuery{Owner: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(shares) != 1 || shares[0].Name != "plain" {
		t.Fatalf("default listing = %d rows, total %d: %+v", len(shares), total, shares)
	}
	reqs, total, err := s.ListPage(ListQuery{Owner: "bob", Kind: KindReceive})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(reqs) != 1 || reqs[0].ID != req.ID || !reqs[0].Receive {
		t.Fatalf("receive listing = %+v total %d", reqs, total)
	}
}

// An empty request is WAITING, not abandoned: the empty-share sweep must
// never delete it, however old it is.
func TestSweepEmptySparesReceiveShares(t *testing.T) {
	s := newTestStore(t)
	req, err := s.CreateShare(CreateOptions{Name: "inbox", Receive: true})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := s.CreateShare(CreateOptions{Name: "abandoned"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SweepEmpty(0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(req.ID); err != nil {
		t.Fatal("sweep deleted a waiting request:", err)
	}
	if _, err := s.Get(plain.ID); err == nil {
		t.Fatal("sweep kept the abandoned empty share")
	}
}

func TestClaimReceiveNameRenamesOnCollision(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "inbox", Receive: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile(sh.ID, "report.pdf", strings.NewReader("one"), -1, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	// A fresh name passes through untouched.
	got, rel, err := s.ClaimReceiveName(sh.ID, "notes.txt", 10, "")
	if err != nil || got != "notes.txt" {
		t.Fatalf("fresh name = %q, %v", got, err)
	}
	rel()
	// A committed name renames; a concurrently CLAIMED name renames too.
	first, rel1, err := s.ClaimReceiveName(sh.ID, "report.pdf", 10, "")
	if err != nil || first != "report-2.pdf" {
		t.Fatalf("first collision = %q, %v", first, err)
	}
	second, rel2, err := s.ClaimReceiveName(sh.ID, "report.pdf", 10, "")
	if err != nil || second != "report-3.pdf" {
		t.Fatalf("concurrent collision = %q, %v", second, err)
	}
	rel1()
	rel2()
	// Released claims free their names again (the entries still hold
	// report.pdf, so the next claim lands back on -2).
	again, rel3, err := s.ClaimReceiveName(sh.ID, "report.pdf", 10, "")
	if err != nil || again != "report-2.pdf" {
		t.Fatalf("after release = %q, %v", again, err)
	}
	rel3()
}

// In-flight receive uploads are visible to the owner: a claim carries the
// sender's declared size, and releasing it clears the listing.
func TestIncomingReceiveListsStreamClaims(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "inbox", Receive: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := s.IncomingReceive(sh.ID); len(got) != 0 {
		t.Fatalf("idle incoming = %v", got)
	}
	_, rel, err := s.ClaimReceiveName(sh.ID, "big.bin", 1000, "")
	if err != nil {
		t.Fatal(err)
	}
	got := s.IncomingReceive(sh.ID)
	if len(got) != 1 || got[0].Name != "big.bin" || got[0].Total != 1000 {
		t.Fatalf("incoming = %+v", got)
	}
	rel()
	if got := s.IncomingReceive(sh.ID); len(got) != 0 {
		t.Fatalf("incoming after release = %v", got)
	}
}

// A claim carries the sender that made it, which is what lets a client group
// one person's drop instead of announcing each file on its own.
func TestClaimCarriesTheSenderIntoIncoming(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "inbox", Receive: true})
	if err != nil {
		t.Fatal(err)
	}
	_, rel, err := s.ClaimReceiveName(sh.ID, "a.txt", 10, "SENDER0123456789012345")
	if err != nil {
		t.Fatal(err)
	}
	defer rel()
	got := s.IncomingReceive(sh.ID)
	if len(got) != 1 || got[0].By != "SENDER0123456789012345" {
		t.Fatalf("incoming = %+v", got)
	}
}

// A receive link's row window keeps the NEWEST files. Its owner is watching
// for what just arrived; a front window hides every new arrival behind the
// first hundred, which is indistinguishable from a link that stopped working.
func TestReceiveRowWindowKeepsTheNewestFiles(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "inbox", Receive: true})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 12 {
		name := fmt.Sprintf("f%02d.txt", i)
		if _, err := s.AddFile(sh.ID, name, strings.NewReader("x"), -1, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.GetCapped(sh.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Truncated || len(got.Files) != 5 {
		t.Fatalf("window = %d files, truncated=%v", len(got.Files), got.Truncated)
	}
	if got.Files[0].Path != "f07.txt" || got.Files[4].Path != "f11.txt" {
		var names []string
		for _, f := range got.Files {
			names = append(names, f.Path)
		}
		t.Fatalf("window = %v, want the newest five", names)
	}
	// The whole-share figures still describe the whole share.
	if count, _ := got.Totals(); count != 12 {
		t.Fatalf("fileCount = %d, want 12", count)
	}
}

// An ordinary share is unchanged: it is published once and read from the top.
func TestOrdinaryShareWindowKeepsTheFirstFiles(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 8 {
		name := fmt.Sprintf("f%02d.txt", i)
		if _, err := s.AddFile(sh.ID, name, strings.NewReader("x"), -1, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.GetCapped(sh.ID, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 3 || got.Files[0].Path != "f00.txt" || got.Files[2].Path != "f02.txt" {
		t.Fatalf("window = %+v, want the first three", got.Files)
	}
}
