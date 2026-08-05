package store

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestUpdateSharePassword(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "x"})

	got, err := st.UpdateShare(sh.ID, UpdateOptions{SetPassword: true, PasswordHash: "hash1"})
	if err != nil {
		t.Fatal(err)
	}
	if got.PasswordHash != "hash1" || got.PasswordGen != 1 {
		t.Fatalf("got hash=%q gen=%d, want hash1/1", got.PasswordHash, got.PasswordGen)
	}

	got, err = st.UpdateShare(sh.ID, UpdateOptions{SetPassword: true, PasswordHash: ""})
	if err != nil {
		t.Fatal(err)
	}
	if got.PasswordHash != "" || got.PasswordGen != 2 {
		t.Fatalf("clear: got hash=%q gen=%d, want empty/2", got.PasswordHash, got.PasswordGen)
	}

	// Persisted, not just returned.
	reread, _ := st.Get(sh.ID)
	if reread.PasswordGen != 2 {
		t.Fatalf("persisted gen = %d, want 2", reread.PasswordGen)
	}
}

func TestUpdateShareExpiry(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "x"})

	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	got, err := st.UpdateShare(sh.ID, UpdateOptions{SetExpiry: true, ExpiresAt: &exp})
	if err != nil {
		t.Fatal(err)
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.Equal(exp) {
		t.Fatalf("expiry not set: %v", got.ExpiresAt)
	}
	// Expiry changes don't touch the password generation.
	if got.PasswordGen != 0 {
		t.Fatalf("gen = %d, want 0", got.PasswordGen)
	}

	got, err = st.UpdateShare(sh.ID, UpdateOptions{SetExpiry: true})
	if err != nil {
		t.Fatal(err)
	}
	if got.ExpiresAt != nil {
		t.Fatalf("expiry not cleared: %v", got.ExpiresAt)
	}
}

func TestUpdateShareNotFound(t *testing.T) {
	st := newTestStore(t)
	if _, err := st.UpdateShare("nope", UpdateOptions{SetPassword: true}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestSchedulePendingReplacesSameKind(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "x"})
	future := time.Now().Add(time.Hour)

	st.SchedulePending(sh.ID, PendingAction{Kind: PendingPassword, ApplyAt: future, PasswordHash: "h1"})
	got, err := st.SchedulePending(sh.ID, PendingAction{Kind: PendingPassword, ApplyAt: future, Clear: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Pending) != 1 || !got.Pending[0].Clear {
		t.Fatalf("pending = %+v, want single clear action", got.Pending)
	}

	// A different kind coexists.
	got, _ = st.SchedulePending(sh.ID, PendingAction{Kind: PendingExpiry, ApplyAt: future, Clear: true})
	if len(got.Pending) != 2 {
		t.Fatalf("pending = %+v, want two kinds", got.Pending)
	}
}

func TestSchedulePendingActionsAtomic(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "x"})
	future := time.Now().Add(time.Hour)

	got, err := st.SchedulePendingActions(sh.ID,
		PendingAction{Kind: PendingPassword, ApplyAt: future, PasswordHash: "h1"},
		PendingAction{Kind: PendingExpiry, ApplyAt: future, Clear: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Pending) != 2 {
		t.Fatalf("pending = %+v, want both actions in one write", got.Pending)
	}

	// A bad kind rejects the whole batch — nothing is written.
	if _, err := st.SchedulePendingActions(sh.ID,
		PendingAction{Kind: PendingPassword, ApplyAt: future, PasswordHash: "h2"},
		PendingAction{Kind: "nope", ApplyAt: future}); err == nil {
		t.Fatal("want error for unknown kind in batch")
	}
	after, _ := st.Get(sh.ID)
	if len(after.Pending) != 2 || after.Pending[0].PasswordHash != "h1" {
		t.Fatalf("rejected batch mutated state: %+v", after.Pending)
	}
}

func TestSchedulePendingBadKind(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "x"})
	if _, err := st.SchedulePending(sh.ID, PendingAction{Kind: "nope", ApplyAt: time.Now()}); err == nil {
		t.Fatal("want error for unknown kind")
	}
}

func TestImmediateChangeCancelsSameKindPending(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "x"})
	future := time.Now().Add(time.Hour)
	st.SchedulePending(sh.ID, PendingAction{Kind: PendingPassword, ApplyAt: future, Clear: true})
	st.SchedulePending(sh.ID, PendingAction{Kind: PendingExpiry, ApplyAt: future, Clear: true})

	got, err := st.UpdateShare(sh.ID, UpdateOptions{SetPassword: true, PasswordHash: "h"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Pending) != 1 || got.Pending[0].Kind != PendingExpiry {
		t.Fatalf("pending = %+v, want only the expiry action", got.Pending)
	}
}

func TestGetAppliesDuePending(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "x", PasswordHash: "orig"})
	past := time.Now().Add(-time.Minute)
	st.SchedulePending(sh.ID, PendingAction{Kind: PendingPassword, ApplyAt: past, Clear: true})

	got, err := st.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PasswordHash != "" || got.PasswordGen != 1 || len(got.Pending) != 0 {
		t.Fatalf("due action not applied: hash=%q gen=%d pending=%+v", got.PasswordHash, got.PasswordGen, got.Pending)
	}
	// Applied persistently, not per-read.
	raw, _ := st.getRaw(sh.ID)
	if raw.PasswordHash != "" || len(raw.Pending) != 0 {
		t.Fatalf("apply not persisted: %+v", raw)
	}
}

func TestGetAppliesDueExpirySet(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "x"})
	past := time.Now().Add(-2 * time.Minute)
	exp := past.Add(time.Minute) // already past too → share becomes expired
	st.SchedulePending(sh.ID, PendingAction{Kind: PendingExpiry, ApplyAt: past, ExpiresAt: &exp})

	got, err := st.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Expired() {
		t.Fatalf("share should be expired after due expiry-set, got %+v", got.ExpiresAt)
	}
	// And the sweeper (List → Get) now sees it as expired.
	if n, _ := st.DeleteExpired(); n != 1 {
		t.Fatalf("DeleteExpired = %d, want 1", n)
	}
}

func TestCancelPending(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "x"})
	future := time.Now().Add(time.Hour)
	st.SchedulePending(sh.ID, PendingAction{Kind: PendingPassword, ApplyAt: future, Clear: true})
	st.SchedulePending(sh.ID, PendingAction{Kind: PendingExpiry, ApplyAt: future, Clear: true})

	got, _ := st.CancelPending(sh.ID, PendingPassword)
	if len(got.Pending) != 1 || got.Pending[0].Kind != PendingExpiry {
		t.Fatalf("pending = %+v, want only expiry", got.Pending)
	}
	got, _ = st.CancelPending(sh.ID, "all")
	if len(got.Pending) != 0 {
		t.Fatalf("pending = %+v, want none", got.Pending)
	}
}

func TestReplaceEntry(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "x"})
	if _, err := st.AddFile(sh.ID, "old.txt", strings.NewReader("old content"), -1, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	oldSlug := fileBySuffix(t, st, sh.ID, "old.txt").Slug
	if _, err := st.AddFile(sh.ID, "new.txt", strings.NewReader("new content"), -1, CommitMeta{}); err != nil {
		t.Fatal(err)
	}

	got, err := st.ReplaceEntry(sh.ID, "new.txt", "old.txt")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 1 {
		t.Fatalf("files = %+v, want just new.txt", got.Files)
	}
	if got.Files[0].Path != "new.txt" || got.Files[0].Slug != oldSlug {
		t.Fatalf("slug not inherited: %+v (want slug %s)", got.Files[0], oldSlug)
	}
	// Old file gone from disk.
	p, _ := st.FilePath(sh.ID, "old.txt")
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old file still on disk: %v", err)
	}
}

func TestReplaceEntrySamePathNoop(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "x"})
	st.AddFile(sh.ID, "a.txt", strings.NewReader("v1"), -1, CommitMeta{})
	slug := fileBySuffix(t, st, sh.ID, "a.txt").Slug

	got, err := st.ReplaceEntry(sh.ID, "a.txt", "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 1 || got.Files[0].Slug != slug {
		t.Fatalf("same-path replace changed things: %+v", got.Files)
	}
}

func TestReplaceEntryMissingTarget(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "x"})
	st.AddFile(sh.ID, "new.txt", strings.NewReader("x"), -1, CommitMeta{})
	if _, err := st.ReplaceEntry(sh.ID, "new.txt", "ghost.txt"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if _, err := st.ReplaceEntry(sh.ID, "new.txt", "../evil"); !errors.Is(err, ErrBadPath) {
		t.Fatalf("err = %v, want ErrBadPath", err)
	}
}

func fileBySuffix(t *testing.T, st *Store, id, path string) FileEntry {
	t.Helper()
	sh, err := st.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range sh.Files {
		if f.Path == path {
			return f
		}
	}
	t.Fatalf("file %s not found in %+v", path, sh.Files)
	return FileEntry{}
}
