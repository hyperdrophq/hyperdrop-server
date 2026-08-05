package store

import (
	"strings"
	"testing"
	"time"
)

func TestListPageWindowsNewestFirst(t *testing.T) {
	s, _ := New(t.TempDir())
	var ids []string
	for i := 0; i < 5; i++ {
		sh, err := s.CreateShare(CreateOptions{Name: "s"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, sh.ID)
		// backdate (sweep_test.go) mutates createdAt through writeMeta, so
		// this also exercises the index following a sort-key rewrite.
		backdate(t, s, sh.ID, time.Duration(10-i)*time.Minute)
	}
	page, total, err := s.ListPage(ListQuery{Offset: 1, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if total != 5 {
		t.Fatalf("total = %d, want 5", total)
	}
	// Newest first: ids[4] is newest, so offset 1 limit 2 = ids[3], ids[2].
	if len(page) != 2 || page[0].ID != ids[3] || page[1].ID != ids[2] {
		got := make([]string, len(page))
		for i, sh := range page {
			got[i] = sh.ID
		}
		t.Fatalf("page = %v, want [%s %s]", got, ids[3], ids[2])
	}
	// Offset past the end: empty page, same total.
	page, total, err = s.ListPage(ListQuery{Offset: 10, Limit: 2})
	if err != nil || len(page) != 0 || total != 5 {
		t.Fatalf("past-end page = %d rows, total %d (err %v); want 0 rows, total 5", len(page), total, err)
	}
}

func TestListPageScopesByOwnerAndFiltersByName(t *testing.T) {
	s, _ := New(t.TempDir())
	mk := func(owner, name string) {
		if _, err := s.CreateShare(CreateOptions{Name: name, Owner: owner}); err != nil {
			t.Fatal(err)
		}
	}
	mk("alice", "Garden Plans")
	mk("alice", "taxes 2026")
	mk("bob", "garden photos")

	_, total, _ := s.ListPage(ListQuery{})
	if total != 3 {
		t.Fatalf("unscoped total = %d, want 3", total)
	}
	page, total, _ := s.ListPage(ListQuery{Owner: "alice"})
	if total != 2 || len(page) != 2 {
		t.Fatalf("alice: total %d / %d rows, want 2 / 2", total, len(page))
	}
	for _, sh := range page {
		if sh.Owner != "alice" {
			t.Fatalf("alice's page holds %s's share", sh.Owner)
		}
	}
	// Name filter is case-insensitive and composes with the owner scope.
	page, total, _ = s.ListPage(ListQuery{Owner: "alice", Name: "GARDEN"})
	if total != 1 || len(page) != 1 || page[0].Name != "Garden Plans" {
		t.Fatalf("filtered = total %d, %d rows", total, len(page))
	}
}

func TestListPageReturnsFullShares(t *testing.T) {
	s, _ := New(t.TempDir())
	sh, _ := s.CreateShare(CreateOptions{Name: "with-file"})
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("hello"), 5, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	page, _, err := s.ListPage(ListQuery{})
	if err != nil || len(page) != 1 {
		t.Fatalf("page = %d rows (err %v)", len(page), err)
	}
	if len(page[0].Files) != 1 || page[0].Files[0].Path != "a.txt" || page[0].Files[0].Size != 5 {
		t.Fatalf("page row lost its files: %+v", page[0].Files)
	}
}

func TestIndexSurvivesReopen(t *testing.T) {
	dir := t.TempDir()
	s1, _ := New(dir)
	sh, _ := s1.CreateShare(CreateOptions{Name: "persisted", Owner: "alice"})
	if _, err := s1.AddFile(sh.ID, "a.txt", strings.NewReader("hello"), 5, CommitMeta{}); err != nil {
		t.Fatal(err)
	}

	s2, _ := New(dir)
	if err := s2.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	page, total, _ := s2.ListPage(ListQuery{Owner: "alice"})
	if total != 1 || len(page) != 1 || page[0].ID != sh.ID {
		t.Fatalf("reopened index: total %d, %d rows", total, len(page))
	}
	if n := s2.CountShares(); n != 1 {
		t.Fatalf("CountShares = %d, want 1", n)
	}
	used, count := s2.TotalUsage()
	if used != 5 || count != 1 {
		t.Fatalf("TotalUsage = %d bytes / %d shares, want 5 / 1", used, count)
	}
}

func TestDeleteExpiredSparesTheRescued(t *testing.T) {
	s, _ := New(t.TempDir())
	past := time.Now().Add(-time.Hour)
	gone, _ := s.CreateShare(CreateOptions{Name: "gone", ExpiresAt: &past})
	kept, _ := s.CreateShare(CreateOptions{Name: "kept"})

	// Simulate a rescue racing the sweep: the row still says expired, but the
	// share on disk no longer is. The re-read must spare it.
	s.index.mu.Lock()
	s.index.expiring[kept.ID] = past.Unix()
	s.index.mu.Unlock()

	n, err := s.DeleteExpired()
	if err != nil || n != 1 {
		t.Fatalf("DeleteExpired = %d (err %v), want 1", n, err)
	}
	if _, err := s.Get(gone.ID); err == nil {
		t.Fatal("expired share survived")
	}
	if _, err := s.Get(kept.ID); err != nil {
		t.Fatalf("rescued share was deleted: %v", err)
	}
}

func TestApplyDuePendingNeedsNoListing(t *testing.T) {
	s, _ := New(t.TempDir())
	sh, _ := s.CreateShare(CreateOptions{Name: "scheduled"})
	if _, err := s.SchedulePending(sh.ID, PendingAction{
		Kind: PendingPassword, ApplyAt: time.Now().Add(-time.Minute), PasswordHash: "h",
	}); err != nil {
		t.Fatal(err)
	}
	if n := s.ApplyDuePending(); n != 1 {
		t.Fatalf("ApplyDuePending = %d, want 1", n)
	}
	got, _ := s.Get(sh.ID)
	if got.PasswordHash != "h" || len(got.Pending) != 0 {
		t.Fatalf("pending not applied: hash %q, %d pending", got.PasswordHash, len(got.Pending))
	}
	// The row's due marker must be gone, or every housekeeping pass re-reads it.
	if ids := s.dueIDs(time.Now()); len(ids) != 0 {
		t.Fatalf("dueIDs after apply = %v, want none", ids)
	}
}

func TestIndexTracksCommitsForEmptySweep(t *testing.T) {
	s, _ := New(t.TempDir())
	sh, _ := s.CreateShare(CreateOptions{Name: "fills-up"})
	backdate(t, s, sh.ID, 2*time.Hour)
	if ids := s.emptyCandidateIDs(time.Now().Add(-time.Hour)); len(ids) != 1 {
		t.Fatalf("empty candidates = %v, want the share", ids)
	}
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("x"), 1, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	if ids := s.emptyCandidateIDs(time.Now().Add(-time.Hour)); len(ids) != 0 {
		t.Fatalf("committed share still an empty candidate: %v", ids)
	}
}
