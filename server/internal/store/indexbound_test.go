package store

// The bounded index and its degraded mode: what keeps a volume that does not
// fit from OOM-looping the server on every boot.

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMaxSharesFollowsTheMemoryLimit(t *testing.T) {
	// 614 MiB (a 1 GB box's GOMEMLIMIT) at 40% and 160 B a share.
	if got, want := maxSharesFor(614*1024*1024), 1_609_564; got != want {
		t.Errorf("maxSharesFor(614 MiB) = %d, want %d", got, want)
	}
	// No limit to reason from: unbounded, because refusing shares on a guess
	// would be worse than the OOM it is meant to prevent.
	if got := maxSharesFor(0); got != 0 {
		t.Errorf("maxSharesFor(0) = %d, want 0 (unbounded)", got)
	}
	if got := maxSharesFor(-1); got != 0 {
		t.Errorf("maxSharesFor(-1) = %d, want 0 (unbounded)", got)
	}
}

func TestAdmissionLimitLeavesHeadroom(t *testing.T) {
	s, _ := New(t.TempDir())
	s.SetMaxShares(100)
	if got := s.AdmissionLimit(); got != 90 {
		t.Errorf("AdmissionLimit = %d, want 90 (90%% of 100)", got)
	}
	if s.AtCapacity() {
		t.Error("an empty store is at capacity")
	}
	// Unbounded stores never refuse.
	s.SetMaxShares(0)
	if s.AdmissionLimit() != 0 || s.AtCapacity() {
		t.Error("an unbounded store reports a limit")
	}
}

func TestAtCapacityRefusesPastTheAdmissionLimit(t *testing.T) {
	s, _ := New(t.TempDir())
	s.SetMaxShares(10) // admission at 9
	for i := 0; i < 9; i++ {
		if s.AtCapacity() {
			t.Fatalf("at capacity after %d of 9 shares", i)
		}
		if _, err := s.CreateShare(CreateOptions{Name: "s"}); err != nil {
			t.Fatal(err)
		}
	}
	if !s.AtCapacity() {
		t.Fatal("9 shares against an admission limit of 9 is not at capacity")
	}
	// Deleting gets back under it: the way out is always open.
	page, _, _ := s.ListPage(ListQuery{Limit: 1})
	if err := s.Delete(page[0].ID); err != nil {
		t.Fatal(err)
	}
	if s.AtCapacity() {
		t.Fatal("still at capacity after deleting a share")
	}
}

// The boot scan reads shares in directory order, which has nothing to do
// with recency, so a bounded index has to keep the NEWEST rows however they
// arrive - otherwise the listing window depends on readdir order.
func TestBoundedIndexKeepsTheNewestShares(t *testing.T) {
	var s Store
	s.owners.init()
	s.SetMaxShares(3)

	now := time.Now().UTC().Truncate(time.Second)
	// Insert oldest-last, so keeping the newest requires evicting rows that
	// were already held rather than just refusing new ones.
	order := []int{0, 5, 2, 9, 1, 7, 3}
	for _, age := range order {
		s.noteShareMeta(Share{
			ID:        fmt.Sprintf("id%d", age),
			Name:      fmt.Sprintf("share %d", age),
			Owner:     "admin",
			CreatedAt: now.Add(-time.Duration(age) * time.Minute),
		})
	}
	if got := s.CountShares(); got != 3 {
		t.Fatalf("CountShares = %d, want 3 (the ceiling)", got)
	}
	// Ages 0, 1, 2 are the newest three.
	page, _, _ := s.ListPage(ListQuery{})
	var got []string
	for _, sh := range page {
		got = append(got, sh.ID)
	}
	// ListPage reads from disk and this store has none, so assert on the
	// index rows directly.
	s.index.mu.Lock()
	var ids []string
	s.index.eachNewest(func(r *listRow) bool { ids = append(ids, r.id); return true })
	s.index.mu.Unlock()
	if strings.Join(ids, ",") != "id0,id1,id2" {
		t.Errorf("index holds %v (page %v), want the newest three id0,id1,id2", ids, got)
	}
	if !s.Degraded() {
		t.Error("evicting rows is exactly the degraded state")
	}
	if got, want := s.OverCapacity(), len(order)-3; got != want {
		t.Errorf("OverCapacity = %d, want %d", got, want)
	}
}

// A share arriving that is older than everything held must be refused
// outright rather than evicting a newer row to make room for it.
func TestBoundedIndexRefusesAnOlderShare(t *testing.T) {
	var s Store
	s.owners.init()
	s.SetMaxShares(2)
	now := time.Now().UTC().Truncate(time.Second)
	for _, age := range []int{1, 2} {
		s.noteShareMeta(Share{ID: fmt.Sprintf("id%d", age), Owner: "admin",
			CreatedAt: now.Add(-time.Duration(age) * time.Minute)})
	}
	s.noteShareMeta(Share{ID: "ancient", Owner: "admin", CreatedAt: now.Add(-time.Hour)})

	s.index.mu.Lock()
	_, held := s.index.rows["ancient"]
	s.index.mu.Unlock()
	if held {
		t.Error("an older share evicted a newer one")
	}
	if s.CountShares() != 2 {
		t.Errorf("CountShares = %d, want 2", s.CountShares())
	}
}

// Owner aggregates must stay complete through eviction: the evicted share is
// still ON DISK, still occupying quota. Only the LISTING is a window.
func TestEvictionKeepsOwnerTotalsComplete(t *testing.T) {
	var s Store
	s.owners.init()
	s.SetMaxShares(1)
	now := time.Now().UTC().Truncate(time.Second)
	for i := 0; i < 3; i++ {
		s.noteShareMeta(Share{ID: fmt.Sprintf("id%d", i), Owner: "alice",
			CreatedAt: now.Add(-time.Duration(i) * time.Minute),
			Files:     []FileEntry{{Path: "a", Size: 100}}})
	}
	used, count := s.OwnerUsage("alice")
	if used != 300 || count != 3 {
		t.Errorf("OwnerUsage = %d bytes / %d shares, want 300 / 3 - an evicted "+
			"share still occupies the disk and the quota", used, count)
	}
}

// Deleting an evicted share still corrects the owner's totals, using the
// record the caller read off disk since the index has no row for it.
func TestDeletingAnEvictedShareCorrectsTheTotals(t *testing.T) {
	s, _ := New(t.TempDir())
	var ids []string
	for i := 0; i < 3; i++ {
		sh, err := s.CreateShare(CreateOptions{Name: "s", Owner: "alice"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("hello"), 5, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, sh.ID)
	}
	// Rebuild under a ceiling that cannot hold them all.
	s.SetMaxShares(1)
	if err := s.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	if !s.Degraded() {
		t.Fatal("3 shares under a ceiling of 1 is not degraded")
	}
	used, count := s.OwnerUsage("alice")
	if used != 15 || count != 3 {
		t.Fatalf("before delete: %d bytes / %d shares, want 15 / 3", used, count)
	}
	// ids[0] is the oldest, so it is one of the evicted ones.
	if err := s.Delete(ids[0]); err != nil {
		t.Fatal(err)
	}
	used, count = s.OwnerUsage("alice")
	if used != 10 || count != 2 {
		t.Errorf("after deleting an evicted share: %d bytes / %d shares, want 10 / 2", used, count)
	}
}

// Deleting back under the ceiling restores a COMPLETE index with no restart
// and no command - otherwise a degraded server stays degraded forever, its
// listing permanently short of the shares it evicted at boot.
func TestDeletingBackUnderTheCeilingRestoresTheIndex(t *testing.T) {
	s, _ := New(t.TempDir())
	var ids []string
	for i := 0; i < 5; i++ {
		sh, err := s.CreateShare(CreateOptions{Name: "s", Owner: "alice"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, sh.ID)
		// Distinct creation seconds, so "newest three" is unambiguous.
		backdate(t, s, sh.ID, time.Duration(5-i)*time.Minute)
	}
	s.SetMaxShares(3)
	if err := s.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	if !s.Degraded() || s.OverCapacity() != 2 {
		t.Fatalf("5 shares under a ceiling of 3: degraded=%v over=%d, want true/2",
			s.Degraded(), s.OverCapacity())
	}
	if s.RestoreIndexIfRoom() {
		t.Fatal("restored while the volume still does not fit")
	}
	// Delete two shares FROM THE WINDOW. The volume now fits (3 <= 3), but
	// the index still holds only one row: this is the state a restore is for.
	for _, id := range ids[3:] {
		if err := s.Delete(id); err != nil {
			t.Fatal(err)
		}
	}
	if n := s.CountShares(); n != 1 {
		t.Fatalf("window holds %d rows before the restore, want 1", n)
	}
	if !s.RestoreIndexIfRoom() {
		t.Fatal("3 shares under a ceiling of 3 did not restore")
	}
	if s.Degraded() {
		t.Error("still degraded after a restore")
	}
	if n := s.CountShares(); n != 3 {
		t.Errorf("CountShares after restore = %d, want all 3", n)
	}
}

// The owner maps are nil until BuildIndexes, and noteShareRow guards for
// exactly that. dropShare must too: only main.go's single BuildIndexes call
// stands between the shipped server and an unrecovered panic, so any second
// entry point, tool or harness that opens a Store and deletes would crash it.
func TestDeletingWithoutBuiltIndexesDoesNotPanic(t *testing.T) {
	dir := t.TempDir()
	first, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	sh, err := first.CreateShare(CreateOptions{Name: "s", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	// A fresh Store over the same volume, indexes never built: the share is on
	// disk, so dropShare falls to the record the caller read rather than to a
	// row, which is the path that writes into the nil maps.
	second, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Delete(sh.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

// A share the index refuses to hold must stay out of the expiry/due side maps
// too. With no row, ApplyDuePending would drive it back through writeMeta into
// the same refusal - counting its bytes against the owner a SECOND time and
// incrementing evicted again, so the owner's quota reports more used than
// exists and RestoreIndexIfRoom's arithmetic never lets the server recover.
func TestARefusedShareStaysOutOfTheSideIndexes(t *testing.T) {
	var s Store
	s.owners.init()
	s.SetMaxShares(1)
	now := time.Now().UTC().Truncate(time.Second)
	soon := now.Add(time.Minute)
	s.noteShareMeta(Share{ID: "keep", Owner: "alice", CreatedAt: now})
	s.noteShareMeta(Share{ID: "refused", Owner: "alice",
		CreatedAt: now.Add(-time.Hour), ExpiresAt: &soon,
		Pending: []PendingAction{{Kind: PendingExpiry, ApplyAt: soon}}})

	s.index.mu.Lock()
	_, held := s.index.rows["refused"]
	_, inDue := s.index.due["refused"]
	_, inExpiring := s.index.expiring["refused"]
	s.index.mu.Unlock()
	if held {
		t.Fatal("the older share was not refused - the test proves nothing")
	}
	if inDue {
		t.Error("a refused share sits in the due index; ApplyDuePending will re-note it")
	}
	if inExpiring {
		t.Error("a refused share sits in the expiring index")
	}
}

// The behaviour the side-map rule protects: housekeeping's due pass must not
// corrupt a degraded server's owner totals. Every write is refused while
// degraded, and ApplyDuePending is the one path that reaches writeMeta anyway.
func TestApplyDuePendingLeavesADegradedStoresTotalsAlone(t *testing.T) {
	s, _ := New(t.TempDir())
	var ids []string
	for i := 0; i < 3; i++ {
		sh, err := s.CreateShare(CreateOptions{Name: "s", Owner: "alice"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("hello"), 5, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, sh.ID)
		backdate(t, s, sh.ID, time.Duration(3-i)*time.Minute)
	}
	// The oldest share carries a scheduled change that is already due.
	oldest, err := s.Get(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	oldest.Pending = []PendingAction{{Kind: PendingExpiry, ApplyAt: time.Now().Add(-time.Minute),
		Clear: true}}
	if err := s.writeMeta(ids[0], oldest); err != nil {
		t.Fatal(err)
	}
	s.SetMaxShares(1)
	if err := s.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	if !s.Degraded() {
		t.Fatal("3 shares under a ceiling of 1 is not degraded")
	}
	usedBefore, countBefore := s.OwnerUsage("alice")
	overBefore := s.OverCapacity()

	s.ApplyDuePending()

	if used, count := s.OwnerUsage("alice"); used != usedBefore || count != countBefore {
		t.Errorf("the due pass moved the owner totals: %d bytes / %d shares -> %d / %d",
			usedBefore, countBefore, used, count)
	}
	if over := s.OverCapacity(); over != overBefore {
		t.Errorf("the due pass moved OverCapacity: %d -> %d", overBefore, over)
	}
}

// RestoreIndexIfRoom rebuilds on a LIVE, serving process, so the rebuild must
// never be OBSERVABLE. Wiping the indexes first and refilling them made
// Degraded() report false and every owner's usage report zero for the whole
// multi-second rescan: refuseDegraded stopped refusing writes, and
// checkOwnerLimits admitted uploads against a quota it believed was empty.
func TestARebuildIsNeverObservableAsAHealthyEmptyServer(t *testing.T) {
	s, _ := New(t.TempDir())
	for i := 0; i < 200; i++ {
		sh, err := s.CreateShare(CreateOptions{Name: "s", Owner: "alice"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("hello"), 5, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
	}
	s.SetMaxShares(50)
	if err := s.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	if !s.Degraded() {
		t.Fatal("200 shares under a ceiling of 50 is not degraded")
	}

	// Sample what a request handler would see, throughout a second rebuild.
	stop := make(chan struct{})
	done := make(chan struct{})
	var sawHealthy, sawEmpty atomic.Bool
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if !s.Degraded() {
				sawHealthy.Store(true)
			}
			if used, count := s.OwnerUsage("alice"); used == 0 || count == 0 {
				sawEmpty.Store(true)
			}
		}
	}()
	if err := s.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	close(stop)
	<-done

	if sawHealthy.Load() {
		t.Error("a still-degraded server reported healthy mid-rebuild: writes stop being refused")
	}
	if sawEmpty.Load() {
		t.Error("owner usage read as zero mid-rebuild: a guest at their quota is admitted without limit")
	}
	// And the rebuild still produced the right answer.
	if used, count := s.OwnerUsage("alice"); used != 1000 || count != 200 {
		t.Errorf("after the rebuild: %d bytes / %d shares, want 1000 / 200", used, count)
	}
}

// Deletes are the one mutation a degraded server still accepts, so one landing
// mid-rebuild must not survive in the index the rebuild swaps in.
func TestASharesDeletedMidRebuildDoesNotComeBack(t *testing.T) {
	s, _ := New(t.TempDir())
	var ids []string
	for i := 0; i < 40; i++ {
		sh, err := s.CreateShare(CreateOptions{Name: "s", Owner: "alice"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("hello"), 5, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, sh.ID)
	}
	if err := s.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	// Delete while the rescan is walking the tree.
	victim := ids[0]
	deleted := make(chan error, 1)
	go func() { deleted <- s.Delete(victim) }()
	if err := s.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	if err := <-deleted; err != nil {
		t.Fatal(err)
	}
	s.index.mu.Lock()
	_, held := s.index.rows[victim]
	s.index.mu.Unlock()
	if held {
		t.Error("a share deleted during the rebuild is back in the index the rebuild swapped in")
	}
	if used, count := s.OwnerUsage("alice"); used != 195 || count != 39 {
		t.Errorf("owner totals = %d bytes / %d shares, want 195 / 39", used, count)
	}
}

// The sorted slice is appended to in O(1) for the normal case (a new share
// is the newest) and re-sorted only when something arrives out of order.
// Both orders must produce the same listing.
func TestOutOfOrderInsertsStillListNewestFirst(t *testing.T) {
	var s Store
	s.owners.init()
	now := time.Now().UTC().Truncate(time.Second)
	for _, age := range []int{3, 1, 4, 0, 2} { // deliberately unsorted
		s.noteShareMeta(Share{ID: fmt.Sprintf("id%d", age), Owner: "admin",
			CreatedAt: now.Add(-time.Duration(age) * time.Minute)})
	}
	s.index.mu.Lock()
	var ids []string
	s.index.eachNewest(func(r *listRow) bool { ids = append(ids, r.id); return true })
	s.index.mu.Unlock()
	if want := "id0,id1,id2,id3,id4"; strings.Join(ids, ",") != want {
		t.Errorf("newest-first order = %v, want %s", ids, want)
	}
}

// Tombstones must not accumulate: a long-lived server that creates and
// deletes would otherwise grow the sorted slice without bound.
func TestDeletesCompactTheSortedSlice(t *testing.T) {
	var s Store
	s.owners.init()
	now := time.Now().UTC().Truncate(time.Second)
	for i := 0; i < 100; i++ {
		s.noteShareMeta(Share{ID: fmt.Sprintf("id%03d", i), Owner: "admin",
			CreatedAt: now.Add(time.Duration(i) * time.Second)})
	}
	for i := 0; i < 90; i++ {
		s.dropShare(fmt.Sprintf("id%03d", i), Share{})
	}
	s.index.mu.Lock()
	slots, rows := len(s.index.sorted), len(s.index.rows)
	s.index.mu.Unlock()
	if rows != 10 {
		t.Fatalf("rows = %d, want 10", rows)
	}
	if slots > 20 {
		t.Errorf("sorted holds %d slots for %d live rows - tombstones are not being compacted", slots, rows)
	}
}

// The owner table interns: a single-user server must not hold one copy of
// its username per share.
func TestOwnerTableInterns(t *testing.T) {
	var s Store
	s.owners.init()
	for i := 0; i < 50; i++ {
		s.noteShareMeta(Share{ID: fmt.Sprintf("id%02d", i), Owner: "admin",
			CreatedAt: time.Now().UTC()})
	}
	s.noteShareMeta(Share{ID: "other", Owner: "bob", CreatedAt: time.Now().UTC()})
	s.index.mu.Lock()
	n := len(s.index.owners)
	s.index.mu.Unlock()
	if n != 2 {
		t.Errorf("owner table holds %d entries for 2 distinct owners", n)
	}
	// And scoping still works through the indirection.
	if ids := s.IDsOwnedBy("bob"); len(ids) != 1 || ids[0] != "other" {
		t.Errorf("IDsOwnedBy(bob) = %v, want [other]", ids)
	}
}

func TestMaxSharesOverride(t *testing.T) {
	t.Setenv("HYPERDROP_MAX_SHARES", "")
	if got := MaxSharesOverride(); got != -1 {
		t.Errorf("unset = %d, want -1 (use the computed budget)", got)
	}
	t.Setenv("HYPERDROP_MAX_SHARES", "500")
	if got := MaxSharesOverride(); got != 500 {
		t.Errorf("500 = %d", got)
	}
	// A deliberate "no ceiling" is 0, and must be distinguishable from unset.
	t.Setenv("HYPERDROP_MAX_SHARES", "0")
	if got := MaxSharesOverride(); got != 0 {
		t.Errorf("0 = %d, want 0 (no ceiling)", got)
	}
	// Nonsense falls back to the computed budget rather than to no ceiling:
	// a typo must not silently disable the guard.
	for _, bad := range []string{"lots", "-5", "3.5"} {
		t.Setenv("HYPERDROP_MAX_SHARES", bad)
		if got := MaxSharesOverride(); got != -1 {
			t.Errorf("%q = %d, want -1", bad, got)
		}
	}
}

func TestStoreHonorsTheOverride(t *testing.T) {
	t.Setenv("HYPERDROP_MAX_SHARES", "7")
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := s.MaxShares(); got != 7 {
		t.Errorf("MaxShares = %d, want the override's 7", got)
	}
}
