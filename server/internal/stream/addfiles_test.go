package stream

import (
	"testing"
	"time"
)

func addTestRegistry(t *testing.T) *Registry {
	t.Helper()
	n := 0
	return NewRegistry(Config{
		NewID:   func() string { return "aaaaaaaaaa" },
		NewSlug: func() string { n++; return "slug-" + string(rune('a'+n-1)) },
		Now:     func() time.Time { return time.Unix(1700000000, 0) },
	})
}

func addStreamShare(t *testing.T, g *Registry) Record {
	t.Helper()
	rec, err := g.Create(Record{Owner: "alice", Name: "relay", Files: []File{
		{Path: "a.txt", Size: 1, Mime: "text/plain"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// The whole point: a relay that is already serving can be handed more files,
// and each new one gets its own slug so its link works like the first's.
func TestAddFilesMintsSlugsAndKeepsTheOldOnes(t *testing.T) {
	g := addTestRegistry(t)
	rec := addStreamShare(t, g)
	firstSlug := rec.Files[0].Slug

	got, err := g.AddFiles(rec.ID, "alice", []File{{Path: "b.txt", Size: 2, Mime: "text/plain"}}, 0)
	if err != nil {
		t.Fatalf("AddFiles: %v", err)
	}
	if len(got.Files) != 2 {
		t.Fatalf("files = %d, want 2", len(got.Files))
	}
	if got.Files[0].Slug != firstSlug {
		t.Errorf("the existing file's slug changed: %q -> %q", firstSlug, got.Files[0].Slug)
	}
	if got.Files[1].Slug == "" || got.Files[1].Slug == firstSlug {
		t.Errorf("new file's slug = %q", got.Files[1].Slug)
	}
	// The registry, not just the returned copy.
	stored, _ := g.Get(rec.ID)
	if len(stored.Files) != 2 {
		t.Fatalf("registry files = %d, want 2", len(stored.Files))
	}
}

// A path the relay already serves is REPLACED in place and keeps its slug, the
// same rule `add` follows for a stored share: links already handed out keep
// working and point at the new bytes.
func TestAddFilesReplacesAKnownPathInPlace(t *testing.T) {
	g := addTestRegistry(t)
	rec := addStreamShare(t, g)
	firstSlug := rec.Files[0].Slug

	got, err := g.AddFiles(rec.ID, "alice", []File{{Path: "a.txt", Size: 99, Mime: "text/plain"}}, 0)
	if err != nil {
		t.Fatalf("AddFiles: %v", err)
	}
	if len(got.Files) != 1 {
		t.Fatalf("files = %d, want 1", len(got.Files))
	}
	if got.Files[0].Slug != firstSlug {
		t.Errorf("slug changed on replace: %q -> %q", firstSlug, got.Files[0].Slug)
	}
	if got.Files[0].Size != 99 {
		t.Errorf("size = %d, want the new one", got.Files[0].Size)
	}
}

// Owner-scoped like every other registry operation: another account cannot
// push files into someone's relay.
func TestAddFilesRefusesAnotherOwner(t *testing.T) {
	g := addTestRegistry(t)
	rec := addStreamShare(t, g)
	if _, err := g.AddFiles(rec.ID, "mallory", []File{{Path: "b.txt"}}, 0); err == nil {
		t.Fatal("another owner was allowed to add files")
	}
	if got, _ := g.Get(rec.ID); len(got.Files) != 1 {
		t.Fatalf("files = %d, want the relay untouched", len(got.Files))
	}
}

func TestAddFilesRefusesAnUnknownShare(t *testing.T) {
	g := addTestRegistry(t)
	if _, err := g.AddFiles("nosuchid00", "alice", []File{{Path: "b.txt"}}, 0); err == nil {
		t.Fatal("an unknown id was accepted")
	}
}

// Nothing to add is not an error worth failing a relay over, but it must not
// mint a slug or touch the record either.
func TestAddFilesWithNothingChangesNothing(t *testing.T) {
	g := addTestRegistry(t)
	rec := addStreamShare(t, g)
	got, err := g.AddFiles(rec.ID, "alice", nil, 0)
	if err != nil {
		t.Fatalf("AddFiles: %v", err)
	}
	if len(got.Files) != 1 {
		t.Fatalf("files = %d, want 1", len(got.Files))
	}
}

// The archive's declared length is set when the share is made, so a wider file
// list owes a new one or /zip ends short of its own Content-Length.
func TestAddFilesUpdatesTheZipLength(t *testing.T) {
	g := addTestRegistry(t)
	rec, err := g.Create(Record{Owner: "alice", ZipSize: 100, Files: []File{{Path: "a.txt", Size: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := g.AddFiles(rec.ID, "alice", []File{{Path: "b.txt", Size: 2}}, 250)
	if err != nil {
		t.Fatal(err)
	}
	if got.ZipSize != 250 {
		t.Errorf("ZipSize = %d, want 250", got.ZipSize)
	}
	// Zero means "unchanged", for a caller that cannot recompute one.
	again, err := g.AddFiles(rec.ID, "alice", []File{{Path: "c.txt", Size: 3}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if again.ZipSize != 250 {
		t.Errorf("ZipSize = %d, want it left alone", again.ZipSize)
	}
}

func TestSetListingOnAOneFileShare(t *testing.T) {
	g := addTestRegistry(t)
	rec := addStreamShare(t, g)
	if rec.Listing {
		t.Fatal("a new stream share lists only when asked")
	}
	got, err := g.SetListing(rec.ID, "alice", true)
	if err != nil {
		t.Fatalf("SetListing: %v", err)
	}
	if !got.Listing {
		t.Fatal("Listing stayed false")
	}
	again, err := g.SetListing(rec.ID, "alice", false)
	if err != nil {
		t.Fatalf("SetListing off: %v", err)
	}
	if again.Listing {
		t.Fatal("Listing stayed true")
	}
}

func TestSetListingRefusesAnotherOwner(t *testing.T) {
	g := addTestRegistry(t)
	rec := addStreamShare(t, g)
	if _, err := g.SetListing(rec.ID, "mallory", true); err == nil {
		t.Fatal("wanted an error")
	}
}

func TestPatchMetaSetsPasswordAndExpiry(t *testing.T) {
	g := addTestRegistry(t)
	rec := addStreamShare(t, g)
	hash := "hashed"
	exp := time.Unix(1800000000, 0)
	got, err := g.PatchMeta(rec.ID, "alice", Meta{PasswordHash: &hash, SetExpiry: true, ExpiresAt: &exp})
	if err != nil {
		t.Fatal(err)
	}
	if got.PasswordHash != hash {
		t.Fatalf("PasswordHash = %q", got.PasswordHash)
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.Equal(exp) {
		t.Fatalf("ExpiresAt = %v", got.ExpiresAt)
	}
}

func TestReplaceFilesKeepsMatchingSlugs(t *testing.T) {
	g := addTestRegistry(t)
	rec := addStreamShare(t, g)
	old := rec.Files[0].Slug
	got, err := g.ReplaceFiles(rec.ID, "alice", []File{
		{Path: "a.txt", Size: 9, Mime: "text/plain"},
		{Path: "b.txt", Size: 2, Mime: "text/plain"},
	}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 2 {
		t.Fatalf("files = %d", len(got.Files))
	}
	if got.Files[0].Slug != old {
		t.Fatalf("slug = %q, want kept %q", got.Files[0].Slug, old)
	}
	if got.Files[1].Slug == "" {
		t.Fatal("new file has no slug")
	}
}
