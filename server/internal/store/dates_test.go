package store

import (
	"strings"
	"testing"
	"time"
)

func TestFileDatesSurviveReplacementAndCacheEviction(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "dates"})
	if err != nil {
		t.Fatal(err)
	}
	if sh.ModifiedAt == nil || !sh.ModifiedAt.Equal(sh.CreatedAt) {
		t.Fatal("creation date missing")
	}
	put := func(name string) FileEntry {
		t.Helper()
		f, err := s.AddFile(sh.ID, name, strings.NewReader("content"), 7, CommitMeta{})
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	first := put("a.txt")
	if first.AddedAt == nil || !first.AddedAt.Equal(*first.CommittedAt) {
		t.Fatal("first commit dates disagree")
	}
	// Put the first upload in the past without sleeping, so even replacements
	// in the same wall-clock second must demonstrate that Modified advances.
	sh, _ = s.Get(sh.ID)
	past := first.AddedAt.Add(-time.Hour)
	first.AddedAt, first.CommittedAt = &past, &past
	sh.Files[0] = first
	unlock := s.lockShare(sh.ID)
	err = s.writeMeta(sh.ID, sh)
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	for _, cold := range []bool{false, true} {
		if cold {
			s.dropCache(sh.ID)
		}
		f := put("a.txt")
		if f.Slug != first.Slug || f.AddedAt == nil || !f.AddedAt.Equal(*first.AddedAt) || !f.CommittedAt.After(*first.CommittedAt) {
			t.Fatalf("replacement lost dates (cold=%v): %+v", cold, f)
		}
	}
	put("b.txt")
	sh, err = s.ReplaceEntry(sh.ID, "b.txt", "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !sh.Files[0].AddedAt.Equal(*first.AddedAt) {
		t.Fatal("renamed replacement lost added date")
	}
	put("c.txt")
	sh, err = s.ReplaceAll(sh.ID, "c.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !sh.Files[0].AddedAt.Equal(*first.AddedAt) {
		t.Fatal("replace all lost added date")
	}
	// Capped reads must carry the share date even if the newest file is
	// outside the file window, and rereading the disk must not advance it.
	last := put("z.txt")
	capped, err := s.GetCapped(sh.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !capped.Truncated || capped.ModifiedAt == nil || capped.ModifiedAt.Before(*last.CommittedAt) || capped.ModifiedAt.Sub(*last.CommittedAt) >= time.Second {
		t.Fatalf("capped read lost share date: %+v", capped)
	}
	full, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !full.ModifiedAt.Equal(*capped.ModifiedAt) {
		t.Fatal("read changed modified date")
	}
	removed, err := s.RemoveFiles(sh.ID, []string{"z.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if !removed.ModifiedAt.After(*full.ModifiedAt) {
		t.Fatal("removal did not advance date")
	}
	reopened, err := New(s.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := reopened.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !restored.ModifiedAt.Equal(*removed.ModifiedAt) || !restored.Files[0].AddedAt.Equal(*first.AddedAt) {
		t.Fatal("restart lost recorded dates")
	}
}

func TestSharePropertyDates(t *testing.T) {
	expires := time.Now().Add(time.Hour)
	for name, opts := range map[string]UpdateOptions{
		"title":      {SetName: true, Name: "new"},
		"password":   {SetPassword: true, PasswordHash: "hash"},
		"expiration": {SetExpiry: true, ExpiresAt: &expires},
		"entry":      {SetEntry: true, Entry: "index.html"},
		"gallery":    {SetMedia: true, Media: true},
		"listing":    {SetListing: true, Listing: true},
		"closed":     {SetClosed: true, Closed: true},
		"note":       {SetNote: true, Note: "new"},
		"notify":     {SetNotify: true, Notify: false},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestStore(t)
			sh, err := s.CreateShare(CreateOptions{Name: "dates"})
			if err != nil {
				t.Fatal(err)
			}
			got, err := s.UpdateShare(sh.ID, opts)
			if err != nil {
				t.Fatal(err)
			}
			if got.ModifiedAt == nil || !got.ModifiedAt.After(*sh.ModifiedAt) {
				t.Fatal("edit did not advance date")
			}
			reread, err := s.Get(sh.ID)
			if err != nil || !reread.ModifiedAt.Equal(*got.ModifiedAt) {
				t.Fatal("edit date was not persisted")
			}
		})
	}
}

func TestScheduledAndNonEditingDates(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "dates", Receive: true})
	now := time.Now()
	got, err := s.UpdateShare(sh.ID, UpdateOptions{SetName: true, Name: "dates", SeenAt: &now})
	if err != nil {
		t.Fatal(err)
	}
	if !got.ModifiedAt.Equal(*sh.ModifiedAt) {
		t.Fatal("no-op/read watermark changed date")
	}
	at := time.Now().Add(time.Hour).UTC()
	queued, err := s.SchedulePending(sh.ID, PendingAction{Kind: PendingPassword, ApplyAt: at, PasswordHash: "hash"})
	if err != nil {
		t.Fatal(err)
	}
	if !queued.ModifiedAt.After(*got.ModifiedAt) {
		t.Fatal("scheduling did not advance date")
	}
	if !applyDue(&queued, at.Add(time.Hour)) || !queued.ModifiedAt.Equal(at) {
		t.Fatal("scheduled edit date is not its effective time")
	}
	canceled, err := s.CancelPending(sh.ID, "all")
	if err != nil {
		t.Fatal(err)
	}
	if !canceled.ModifiedAt.After(*got.ModifiedAt) {
		t.Fatal("cancel did not advance date")
	}
}

func TestUnrecordedAddedDateStaysUnknownOnReplacement(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "old"})
	_, err := s.AddFile(sh.ID, "a", strings.NewReader("a"), 1, CommitMeta{})
	if err != nil {
		t.Fatal(err)
	}
	sh, _ = s.Get(sh.ID)
	sh.Files[0].AddedAt = nil
	unlock := s.lockShare(sh.ID)
	err = s.writeMeta(sh.ID, sh)
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	f, err := s.AddFile(sh.ID, "a", strings.NewReader("b"), 1, CommitMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if f.AddedAt != nil {
		t.Fatal("replacement invented an added date")
	}
}
