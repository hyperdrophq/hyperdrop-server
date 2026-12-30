package sharefs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A removal clearing the folders it emptied takes no file another upload
// stored under such a folder's name once the folder was gone.
func TestPruningTakesNoFile(t *testing.T) {
	f := openTest(t)
	store(t, f, "d/a", "first")
	store(t, f, "d/b", "other")
	defer func() { pruneSeam = func() {} }()
	done := make(chan error, 1)
	pruneSeam = func() {
		pruneSeam = func() {}
		go func() {
			if err := f.RemoveFile(testID, "d/b"); err != nil {
				done <- err
				return
			}
			stage(t, f, testID, "d", "a file")
			_, err := f.Commit(testID, "d", -1, func(Committed) error { return nil })
			done <- err
		}()
		select {
		case err := <-done:
			done <- err
		case <-time.After(300 * time.Millisecond):
		}
	}
	if err := f.RemoveFile(testID, "d/a"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Minute):
		t.Fatal("the upload never ran")
	}
	if !exists(filepath.Join(shareDir(f, testID), fileRel("d"))) {
		t.Error("the stored file went with the emptied folder")
	}
}

// A commit into a folder another commit made and has not made durable yet
// syncs the folder's own entry itself, before its row is written; so does the
// next one after a sync that failed.
func TestACommitSyncsTheFoldersItReliesOn(t *testing.T) {
	if !dirSyncs {
		t.Skip("this system syncs no directory")
	}
	for _, inRun := range []bool{false, true} {
		f := openTest(t)
		store(t, f, "first", "first") // files/ itself is durable
		commit := func(rel string) {
			t.Helper()
			var err error
			if inRun {
				w, werr := f.WriteUnsynced(testID, rel, strings.NewReader("text"))
				if werr != nil {
					t.Fatal(werr)
				}
				_, err = f.CommitRun(testID, []RunEntry{{Rel: rel, Expect: 4, Written: w}}, RunHooks{
					Record: func(es []RunEntry, _ []Committed) (int, error) { return len(es), nil }})
			} else {
				stage(t, f, testID, rel, "text")
				_, err = f.Commit(testID, rel, -1, func(Committed) error { return nil })
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		var mu sync.Mutex // a run syncs its folders side by side
		var synced []string
		nested := false
		set := func(v bool) { mu.Lock(); nested = v; mu.Unlock() }
		f.DirSyncFault = func(dir string) error {
			mu.Lock()
			first := !nested
			if !first {
				synced = append(synced, dir)
			}
			mu.Unlock()
			if first && dir == filepath.Join(filesDirName, "d", "e") {
				set(true)
				commit("d/e/b")
				set(false)
			}
			return nil
		}
		stage(t, f, testID, "d/e/a", "text")
		if _, err := f.Commit(testID, "d/e/a", -1, func(Committed) error { return nil }); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{filesDirName, filepath.Join(filesDirName, "d"), filepath.Join(filesDirName, "d", "e")} {
			if !slices.Contains(synced, want) {
				t.Errorf("in a run %v: %s was not synced: %v", inRun, want, synced)
			}
		}
		synced, nested = nil, true
		commit("d/e/c")
		if slices.Contains(synced, filesDirName) {
			t.Errorf("in a run %v: a durable folder is synced again: %v", inRun, synced)
		}

		// A folder removed and made again, or moved, is a new entry.
		for _, rel := range []string{"d/e/a", "d/e/b", "d/e/c"} {
			if err := f.RemoveFile(testID, rel); err != nil {
				t.Fatal(err)
			}
		}
		synced = nil
		commit("d/e/a")
		if !slices.Contains(synced, filesDirName) {
			t.Errorf("in a run %v: a folder made again is not synced: %v", inRun, synced)
		}
		if err := f.WithSwap(testID, nil, nil, func() error { return f.RenameLocked(testID, "d", "moved") }); err != nil {
			t.Fatal(err)
		}
		synced = nil
		commit("moved/e/b")
		if !slices.Contains(synced, filesDirName) {
			t.Errorf("in a run %v: a moved folder is not synced: %v", inRun, synced)
		}
	}
}

// A commit settles its path's earlier replacement holding no lock on the
// share's folders: a removal waiting for them would keep it waiting too.
func TestSettlingHoldsNoFolderLock(t *testing.T) {
	if !dirSyncs {
		t.Skip("this system syncs no directory")
	}
	f := openTest(t)
	store(t, f, "d/a", "the row's")
	sum := sha256.Sum256([]byte("the row's"))
	f.committedSHA = func(_, _ string) (string, error) { return hex.EncodeToString(sum[:]), nil }
	dir := shareDir(f, testID)
	if err := os.Rename(filepath.Join(dir, fileRel("d/a")), filepath.Join(dir, partRel("d/a")+partPrevExt)); err != nil {
		t.Fatal(err)
	}
	f.setUnsettled(testID, "d/a")
	stage(t, f, testID, "d/a", "new")
	looked := false
	f.DirSyncFault = func(string) error {
		if !looked {
			looked = true
			l, done := f.treeLocks.acquire(testID)
			defer done()
			if !l.TryLock() {
				t.Error("the folders are locked while the path is settled")
				return nil
			}
			l.Unlock()
		}
		return nil
	}
	if _, err := f.Commit(testID, "d/a", -1, func(Committed) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if !looked {
		t.Fatal("nothing was settled")
	}
}

// One folder under two spellings, on a volume that folds case, is a new entry
// under both once it is removed.
func TestAFolderRemovedUnderAnotherSpellingIsSyncedAgain(t *testing.T) {
	f := openTest(t)
	store(t, f, "d/a", "one")
	if !dirSyncs || !exists(filepath.Join(shareDir(f, testID), fileRel("D/A"))) {
		t.Skip("the volume keeps case apart, or syncs no directory")
	}
	store(t, f, "D/b", "two")
	for _, rel := range []string{"d/a", "D/b"} {
		if err := f.RemoveFile(testID, rel); err != nil {
			t.Fatal(err)
		}
	}
	var synced []string
	f.DirSyncFault = func(dir string) error { synced = append(synced, dir); return nil }
	store(t, f, "d/c", "three")
	if !slices.Contains(synced, filesDirName) {
		t.Errorf("the folder made again is not synced: %v", synced)
	}
}

// A removal of a path that is an emptied folder by now takes the folder, a
// new entry once it is made again.
func TestAFolderRemovedAsAFileIsSyncedAgain(t *testing.T) {
	if !dirSyncs {
		t.Skip("this system syncs no directory")
	}
	f := openTest(t)
	store(t, f, "first", "first")
	defer func() { unplaceSeam = func() {} }()
	unplaceSeam = func() {
		if err := f.RemoveFile(testID, "d"); err != nil {
			t.Error(err)
		}
	}
	stage(t, f, testID, "d/a", "refused")
	refused := errors.New("refused")
	if _, err := f.Commit(testID, "d/a", -1, func(Committed) error { return refused }); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	unplaceSeam = func() {}
	var synced []string
	f.DirSyncFault = func(dir string) error { synced = append(synced, dir); return nil }
	store(t, f, "d/b", "two")
	if !slices.Contains(synced, filesDirName) {
		t.Errorf("the folder made again is not synced: %v", synced)
	}
}

// Commits and removals side by side in one folder refuse no upload.
func TestCommitsBesideRemovalsOfTheirFolder(t *testing.T) {
	f := openTest(t)
	store(t, f, "first", "first")
	end := time.Now().Add(1500 * time.Millisecond)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel := "d/e/" + string(rune('a'+i))
			for time.Now().Before(end) {
				if _, err := f.Write(testID, rel, strings.NewReader("text")); err != nil {
					t.Error(err)
					return
				}
				if _, err := f.Commit(testID, rel, -1, func(Committed) error { return nil }); err != nil {
					t.Errorf("%s: %v", rel, err)
					return
				}
				if err := f.RemoveFile(testID, rel); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
