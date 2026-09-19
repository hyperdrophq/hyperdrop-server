package store

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"hyperdrop/server/internal/linked"
)

func linkedFixture(t *testing.T) (*Store, string) {
	t.Helper()
	s := newTestStore(t)
	vol := t.TempDir()
	mk := func(p, body string) {
		os.MkdirAll(filepath.Dir(filepath.Join(vol, p)), 0o755)
		os.WriteFile(filepath.Join(vol, p), []byte(body), 0o644)
	}
	mk("photo/2024/a.jpg", "aa")
	mk("photo/2024/b.jpg", "b")
	mk("photo/2024/.hidden", "x")
	mk("photo/one.txt", "one")
	roots, err := linked.NewRoots(nil, []string{vol})
	if err != nil {
		t.Fatal(err)
	}
	s.SetLinkedRoots(roots)
	return s, vol
}

func TestLinkedDropListsItsFolderLiveWithStableSlugs(t *testing.T) {
	s, vol := linkedFixture(t)
	sh, err := s.CreateDrop(CreateOptions{Name: "trip", Source: "photo/2024", Folder: true})
	if err != nil {
		t.Fatal(err)
	}
	// A linked drop takes uploads beside its linked entries, so it gets a
	// files directory like any drop; it holds nothing until one lands.
	if entries, err := os.ReadDir(filepath.Join(s.dropDir(sh.ID), "files")); err != nil || len(entries) != 0 {
		t.Fatalf("files dir: %v, %d entries", err, len(entries))
	}
	got, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Linked() || len(got.Files) != 2 || got.Files[0].Path != "a.jpg" || got.Files[0].Size != 2 {
		t.Fatalf("Files = %+v", got.Files)
	}
	if got.Files[0].Slug == "" || got.Files[0].Mime != "image/jpeg" || got.Files[0].Pending {
		t.Fatalf("entry not filled: %+v", got.Files[0])
	}
	slugA := got.Files[0].Slug
	os.WriteFile(filepath.Join(vol, "photo", "2024", "c.jpg"), []byte("ccc"), 0o644)
	os.Remove(filepath.Join(vol, "photo", "2024", "b.jpg"))
	again, _ := s.Get(sh.ID)
	if len(again.Files) != 2 || again.Files[0].Slug != slugA || again.Files[1].Path != "c.jpg" {
		t.Fatalf("second read = %+v", again.Files)
	}
	os.WriteFile(filepath.Join(vol, "photo", "2024", "b.jpg"), []byte("b"), 0o644)
	third, _ := s.Get(sh.ID)
	if third.Files[1].Path != "b.jpg" || third.Files[1].Slug != got.Files[1].Slug {
		t.Fatalf("a returning file must keep its slug: %+v vs %+v", third.Files[1], got.Files[1])
	}
	// The log holds STORED files only: a linked entry is the walk's answer
	// on every read and is never logged.
	if logged, err := s.readEntries(sh.ID); err != nil && !errors.Is(err, os.ErrNotExist) || len(logged) != 0 {
		t.Fatalf("a linked entry must never be logged: %v %+v", err, logged)
	}
}

func TestLinkedDropOfOneFile(t *testing.T) {
	s, _ := linkedFixture(t)
	sh, _ := s.CreateDrop(CreateOptions{Source: "photo/one.txt"})
	got, _ := s.Get(sh.ID)
	if len(got.Files) != 1 || got.Files[0].Path != "one.txt" || got.Files[0].Size != 3 {
		t.Fatalf("Files = %+v", got.Files)
	}
	f, fi, err := s.OpenFile(got, "one.txt")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if fi.Size() != 3 {
		t.Fatal(fi.Size())
	}
}

func TestLinkedCappedReadTruncates(t *testing.T) {
	s, _ := linkedFixture(t)
	sh, _ := s.CreateDrop(CreateOptions{Source: "photo/2024", Folder: true})
	got, err := s.GetCapped(sh.ID, 1)
	if err != nil || !got.Truncated || len(got.Files) != 1 || got.FileCount != 1 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestLinkedDropWhoseRootVanishedIsMarkedMissing(t *testing.T) {
	s, vol := linkedFixture(t)
	sh, _ := s.CreateDrop(CreateOptions{Source: "photo/2024", Folder: true})
	os.RemoveAll(filepath.Join(vol, "photo", "2024"))
	got, err := s.Get(sh.ID)
	if err != nil || !got.SourceMissing || len(got.Files) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	s.SetLinkedRoots(nil)
	got, err = s.Get(sh.ID)
	if err != nil || !got.SourceMissing {
		t.Fatalf("no roots at all: %+v %v", got, err)
	}
}

func TestOpenFileRefusesEscapeAndUnknownPath(t *testing.T) {
	s, vol := linkedFixture(t)
	os.Symlink("/etc", filepath.Join(vol, "photo", "2024", "esc"))
	sh, _ := s.CreateDrop(CreateOptions{Source: "photo/2024", Folder: true})
	got, _ := s.Get(sh.ID)
	if _, _, err := s.OpenFile(got, "esc/passwd"); err == nil {
		t.Fatal("escaped the root")
	}
	if _, _, err := s.OpenFile(got, "../one.txt"); err == nil {
		t.Fatal("dotdot accepted")
	}
	if _, _, err := s.OpenFile(got, "zzz.jpg"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
}

func TestLinkedDropCostsNoQuotaAndSurvivesTheEmptySweep(t *testing.T) {
	s, _ := linkedFixture(t)
	sh, _ := s.CreateDrop(CreateOptions{Owner: "bob", Source: "photo/2024", Folder: true})
	s.Get(sh.ID)
	used, count := s.OwnerUsage("bob")
	if used != 0 || count != 1 {
		t.Fatalf("usage = %d, %d", used, count)
	}
	if n, _ := s.SweepEmpty(0); n != 0 {
		t.Fatal("empty sweep deleted a linked drop")
	}
	if _, err := s.Get(sh.ID); err != nil {
		t.Fatal(err)
	}
}

func TestLinkedDropImportsWithItsSourceAndNoBlobs(t *testing.T) {
	s, _ := linkedFixture(t)
	sh, _ := s.CreateDrop(CreateOptions{Name: "trip", Source: "photo/2024", Folder: true})
	meta, _ := s.readMeta(sh.ID)
	dst := newTestStore(t)
	dst.SetLinkedRoots(s.LinkedRoots())
	if err := dst.ImportDrop(meta); err != nil {
		t.Fatalf("ImportDrop: %v", err)
	}
	got, err := dst.Get(sh.ID)
	if err != nil || got.Source != "photo/2024" || len(got.Files) != 2 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestLinkedSourceIsValidatedAndFingerprinted(t *testing.T) {
	s, _ := linkedFixture(t)
	if _, err := s.CreateDrop(CreateOptions{Source: "../x"}); err == nil {
		t.Fatal("bad source accepted")
	}
	a, _ := s.CreateDrop(CreateOptions{Source: "photo/2024"})
	b := a
	b.Source = "photo"
	if dropFingerprint(a) == dropFingerprint(b) {
		t.Fatal("source does not change the fingerprint")
	}
	if !validSidecarName(linkedSlugsFileName) {
		t.Fatal("slugs.json is not a sidecar")
	}
}

// What the walk hides is not reachable by asking for it directly, and what
// is not a regular file is not served at all: opening a FIFO would block the
// request until somebody wrote to it.
func TestLinkedOpenFileRefusesHiddenSegmentsAndNonRegularFiles(t *testing.T) {
	s, vol := linkedFixture(t)
	dir := filepath.Join(vol, "photo", "2024")
	os.WriteFile(filepath.Join(dir, ".env"), []byte("secret"), 0o644)
	os.MkdirAll(filepath.Join(dir, "sub", "@eaDir"), 0o755)
	os.WriteFile(filepath.Join(dir, "sub", "@eaDir", "x"), []byte("tile"), 0o644)
	os.MkdirAll(filepath.Join(dir, "#recycle"), 0o755)
	os.WriteFile(filepath.Join(dir, "#recycle", "deleted.txt"), []byte("deleted"), 0o644)
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateDrop(CreateOptions{Source: "photo/2024", Folder: true})
	got, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Every one of these files EXISTS on disk: the refusal is the hidden
	// segment, not a missing file. A NAS keeps a shared folder's deleted
	// files in #recycle, so a drop of the whole folder that served them
	// would publish what its owner deleted.
	for _, rel := range []string{".env", "sub/@eaDir/x", "#recycle/deleted.txt"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("fixture %s: %v", rel, err)
		}
		if _, _, err := s.OpenFile(got, rel); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s served: %v", rel, err)
		}
	}
	for _, f := range got.Files {
		if strings.HasPrefix(f.Path, "#") || strings.HasPrefix(f.Path, "@") || strings.HasPrefix(f.Path, ".") {
			t.Errorf("listed a hidden path: %q", f.Path)
		}
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := s.OpenFile(got, "pipe")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("fifo: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("OpenFile blocked on a fifo: it opened before checking the type")
	}
}

// A linked drop transfers nothing and its folder is not the migration's to
// carry, so it weighs nothing and its fingerprint answers the same on both
// sides however the folder changes.
func TestLinkedDropWeighsNothingAndConvergesAcrossServers(t *testing.T) {
	s, vol := linkedFixture(t)
	sh, _ := s.CreateDrop(CreateOptions{Source: "photo/2024", Folder: true})
	states, err := s.DropStates()
	if err != nil {
		t.Fatal(err)
	}
	before, ok := states[sh.ID]
	if !ok || before.Bytes != 0 {
		t.Fatalf("state = %+v (present %v)", before, ok)
	}
	os.WriteFile(filepath.Join(vol, "photo", "2024", "d.jpg"), []byte("dddd"), 0o644)
	states, err = s.DropStates()
	if err != nil {
		t.Fatal(err)
	}
	if states[sh.ID].Bytes != 0 {
		t.Fatalf("bytes = %d, want 0", states[sh.ID].Bytes)
	}
	if states[sh.ID].Fingerprint != before.Fingerprint {
		t.Fatal("a file appearing in the folder changed the drop's fingerprint")
	}
}

// A cutover keeps SERVING while it stops accepting writes, so a linked read
// still answers a slug per file without persisting one.
func TestLinkedReadOnlyStoreServesWithoutWritingSlugs(t *testing.T) {
	s, _ := linkedFixture(t)
	sh, _ := s.CreateDrop(CreateOptions{Source: "photo/2024", Folder: true})
	s.SetReadOnly(true)
	got, err := s.Get(sh.ID)
	if err != nil || len(got.Files) != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	for _, f := range got.Files {
		if f.Slug == "" {
			t.Fatalf("no slug for %q", f.Path)
		}
	}
	if _, err := os.Stat(filepath.Join(s.dropDir(sh.ID), linkedSlugsFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a read-only store wrote the slug map")
	}
}

// The slug map is what makes a per-file link survive a backup or a
// migration, so it travels as a sidecar and the destination serves the slugs
// it carried rather than minting its own.
func TestLinkedSlugMapTravelsAsASidecar(t *testing.T) {
	s, _ := linkedFixture(t)
	sh, _ := s.CreateDrop(CreateOptions{Name: "trip", Source: "photo/2024", Folder: true})
	got, err := s.Get(sh.ID)
	if err != nil || len(got.Files) != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	names, err := s.SidecarNames(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(names, linkedSlugsFileName) {
		t.Fatalf("SidecarNames = %v, want the slug map", names)
	}
	rc, _, err := s.OpenSidecar(sh.ID, linkedSlugsFileName)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		t.Fatal(err)
	}

	meta, _ := s.readMeta(sh.ID)
	dst := newTestStore(t)
	dst.SetLinkedRoots(s.LinkedRoots())
	if err := dst.ImportDrop(meta); err != nil {
		t.Fatal(err)
	}
	batch, err := dst.OpenSidecars(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := batch.Put(linkedSlugsFileName, body); err != nil {
		t.Fatalf("Put: %v", err)
	}
	batch.Close()
	moved, err := dst.Get(sh.ID)
	if err != nil || len(moved.Files) != len(got.Files) {
		t.Fatalf("%+v %v", moved, err)
	}
	for i, f := range moved.Files {
		if f.Path != got.Files[i].Path || f.Slug != got.Files[i].Slug {
			t.Fatalf("entry %d = %+v, want %+v", i, f, got.Files[i])
		}
	}
	if err := batch.Put(linkedSlugsFileName, []byte(`{"slugs":{"a.jpg":"nope"}}`)); err == nil {
		t.Fatal("a slug map naming a bad slug was accepted")
	}
	if err := batch.Put(linkedSlugsFileName, []byte(`{"slugs":{"../a.jpg":"`+got.Files[0].Slug+`"}}`)); err == nil {
		t.Fatal("a slug map naming a bad path was accepted")
	}
	for _, empty := range []string{`{"slugs":{}}`, `{}`} {
		if err := batch.Put(linkedSlugsFileName, []byte(empty)); err == nil {
			t.Fatalf("an empty slug map was accepted: %s", empty)
		}
	}
}

// A capped read that finds a due change re-reads the drop UNCAPPED under
// the drop lock, and that uncapped walk sees files the capped one never
// did: minting their slugs takes the same lock, so the fill must run outside
// it.
func TestLinkedDueChangeUnderACappedReadDoesNotBlock(t *testing.T) {
	s, _ := linkedFixture(t)
	sh, _ := s.CreateDrop(CreateOptions{Source: "photo/2024", Folder: true})
	if _, err := s.SchedulePending(sh.ID, PendingAction{
		Kind: PendingPassword, ApplyAt: time.Now().Add(-time.Minute), Clear: true}); err != nil {
		t.Fatal(err)
	}
	done := make(chan Drop, 1)
	go func() {
		got, _ := s.GetCapped(sh.ID, 1)
		done <- got
	}()
	select {
	case got := <-done:
		if len(got.Files) != 1 || !got.Truncated {
			t.Fatalf("%+v", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("GetCapped never returned: the linked fill ran under the drop lock")
	}
}

// An upload into a linked drop is refused only where it would list on top
// of, or beneath, an entry the source serves. A folder the source holds is
// open to uploads inside it, the way a stored folder is; a file the source
// holds is taken, and so is anything below it, since a file holds nothing.
func TestUploadCollidesWithSourceNamesOnlyWhatTheSourceServes(t *testing.T) {
	s, _ := linkedFixture(t)
	cases := []struct {
		opts CreateOptions
		want map[string]bool
	}{
		{CreateOptions{Source: "photo", Folder: true}, map[string]bool{
			"one.txt": true, "2024": true, "2024/a.jpg": true, "2024/a.jpg/x.txt": true,
			"2024/new.txt": false, "2024/sub/deep.txt": false, "new.txt": false,
			".hidden": false, "2024/.hidden": false, "": false,
		}},
		{CreateOptions{Sources: []string{"photo/2024", "photo/one.txt"}}, map[string]bool{
			"2024": true, "2024/a.jpg": true, "2024/a.jpg/x": true, "2024/new.txt": false,
			"2024/sub/deep.txt": false, "one.txt": true, "one.txt/x": true,
			"other.txt": false, "elsewhere/x.txt": false,
		}},
		{CreateOptions{Source: "photo/one.txt"}, map[string]bool{
			"one.txt": true, "one.txt/x": true, "x.txt": false,
		}},
	}
	for _, c := range cases {
		sh, err := s.CreateDrop(c.opts)
		if err != nil {
			t.Fatal(err)
		}
		for rel, want := range c.want {
			if got := s.UploadCollidesWithSource(sh, rel); got != want {
				t.Errorf("%v %q: %v, want %v", sh.SourceList(), rel, got, want)
			}
		}
	}
	if s.UploadCollidesWithSource(Drop{}, "a.jpg") {
		t.Error("an unlinked drop has no source to collide with")
	}
}

// A stored file shadows a linked entry of the same relpath: the listing names
// the path once, as the upload, and the bytes are the upload's. This is how a
// file created on the server after the upload, or a source added over an
// existing upload, stays one entry rather than two rows of one name.
func TestAStoredFileShadowsALinkedEntryOfItsName(t *testing.T) {
	s, vol := linkedFixture(t)
	sh, err := s.CreateDrop(CreateOptions{Source: "photo/2024", Folder: true,
		Files: []PendingFile{{Path: "a.jpg", Size: 3}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile(sh.ID, "a.jpg", strings.NewReader("new"), 3, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(vol, "photo", "2024", "a.jpg"), []byte("nas-bytes"), 0o644)
	got, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range got.Files {
		paths = append(paths, f.Path)
		if f.Path == "a.jpg" && f.Linked {
			t.Fatal("the linked a.jpg must not list beside the stored one")
		}
	}
	if strings.Join(paths, ",") != "a.jpg,b.jpg" || got.FileCount != 2 {
		t.Fatalf("paths %v, count %d", paths, got.FileCount)
	}
	f, _, err := s.OpenFile(got, "a.jpg")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, _ := io.ReadAll(f)
	if string(b) != "new" {
		t.Fatalf("served %q, want the upload", b)
	}
}

// A second source prefixes the first one's entries under its base name and
// the slug map follows; the extra source leaving un-prefixes them, and the
// map has to follow back, or every entry is minted a new slug and every
// link copied while the drop had one source dies.
func TestRemovingTheExtraSourceKeepsTheFirstSourcesSlugs(t *testing.T) {
	s, _ := linkedFixture(t)
	sh, err := s.CreateDrop(CreateOptions{Name: "trip", Source: "photo/2024", Folder: true})
	if err != nil {
		t.Fatal(err)
	}
	slugOf := func(path string) string {
		got, err := s.Get(sh.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range got.Files {
			if f.Path == path {
				return f.Slug
			}
		}
		t.Fatalf("%s is not listed in %v", path, linkedPaths(got))
		return ""
	}
	bare := slugOf("a.jpg")
	if _, err := s.UpdateDrop(sh.ID, UpdateOptions{SetSources: true,
		Sources: []string{"photo/2024", "photo/one.txt"}, SourcesFolder: true}); err != nil {
		t.Fatal(err)
	}
	if got := slugOf("2024/a.jpg"); got != bare {
		t.Fatalf("prefixed slug %s, want the bare one %s", got, bare)
	}
	if _, err := s.UpdateDrop(sh.ID, UpdateOptions{SetSources: true,
		Sources: []string{"photo/2024"}, SourcesFolder: true}); err != nil {
		t.Fatal(err)
	}
	if got := slugOf("a.jpg"); got != bare {
		t.Fatalf("slug after the extra source left is %s, want %s", got, bare)
	}
}
