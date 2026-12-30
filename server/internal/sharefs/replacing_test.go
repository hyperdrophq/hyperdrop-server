package sharefs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/shareid"
)

// cutShort runs commit, which must stop by a panic: nothing after that point
// runs but the release of the locks, as when the process dies there.
func cutShort(t *testing.T, commit func() error) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("the commit was not cut short")
		}
	}()
	t.Fatalf("the commit ended: %v", commit())
}

// replaceRecords is what is left in the replace records' directory.
func replaceRecords(t *testing.T, f *FS) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(f.DataDir(), replacingDirName))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// A stop at any step of a commit over a file leaves, once the next start is
// done, the bytes the row names: the earlier ones until the row is written
// and the new ones after. The two are of one size, so nothing but the hash
// tells them apart.
func TestAReplacementCutShortLeavesTheBytesItsRowNames(t *testing.T) {
	const before, after = "first", "other"
	link := linkFile
	noLinks := func(*os.Root, string, string) error { return errors.New("no hard links here") }
	for _, links := range []bool{true, false} {
		for _, step := range []string{"recorded", "kept", "placed", "before the row", "after the row"} {
			for _, run := range []bool{false, true} {
				name := step
				if !links {
					name += ", no hard links"
				}
				if run {
					name += ", in a run"
				}
				t.Run(name, func(t *testing.T) {
					if !links {
						linkFile = noLinks
					}
					defer func() { linkFile, onReplaceStep = link, nil }()
					f := openTest(t)
					store(t, f, "d/a.txt", before)
					onReplaceStep = func(s string) {
						if s == step {
							panic(s)
						}
					}
					row := sha256Hex(before)
					record := func() error {
						if step == "after the row" {
							row = sha256Hex(after)
						}
						panic(step)
					}
					cutShort(t, func() error {
						if run {
							w, err := f.WriteUnsynced(testID, "d/a.txt", strings.NewReader(after))
							if err != nil {
								return err
							}
							_, err = f.CommitRun(testID, []RunEntry{{Rel: "d/a.txt", Expect: w.Size, Written: w}}, RunHooks{
								Record: func([]RunEntry, []Committed) (int, error) { return 0, record() }})
							return err
						}
						stage(t, f, testID, "d/a.txt", after)
						_, err := f.Commit(testID, "d/a.txt", -1, func(Committed) error { return record() })
						return err
					})
					onReplaceStep = nil

					g, err := Open(f.DataDir())
					if err != nil {
						t.Fatal(err)
					}
					rowOf := func(id, rel string) (string, error) {
						if id != testID || rel != "d/a.txt" {
							t.Errorf("asked for %s %s", id, rel)
						}
						return row, nil
					}
					// A start that cannot read the rows settles nothing and
					// leaves it to the next one.
					if err, _ := g.FinishReplacements(func(string, string) (string, error) { return "", errors.New("unreadable") }, false); err == nil {
						t.Error("a row that could not be read was not told")
					}
					if data, _ := os.ReadFile(filepath.Join(shareDir(g, testID), fileRel("d/a.txt"))); g.Settled(testID, "d/a.txt", row) != (sha256Hex(string(data)) == row) {
						t.Errorf("Settled over %q", data)
					}
					if _, err := g.Orphans(func(string) bool { return true }); err != nil {
						t.Fatal(err)
					}
					g.noteStaged(testID)
					g.AbandonedWindow = time.Nanosecond
					g.SweepStaleParts()
					if g, err = Open(f.DataDir()); err != nil {
						t.Fatal(err)
					}
					finish(t, g, rowOf)
					if _, err := g.Orphans(func(string) bool { return true }); err != nil {
						t.Fatal(err)
					}
					data, err := os.ReadFile(filepath.Join(shareDir(g, testID), fileRel("d/a.txt")))
					if err != nil || sha256Hex(string(data)) != row {
						t.Errorf("the path holds %q, %v", data, err)
					}
					if exists(filepath.Join(shareDir(g, testID), partRel("d/a.txt")+partPrevExt)) {
						t.Error("the kept copy stays")
					}
					if left := replaceRecords(t, g); len(left) != 0 {
						t.Errorf("records stay: %v", left)
					}
				})
			}
		}
	}
}

// A commit that ends, its row written or refused, leaves no record.
func TestAFinishedReplacementLeavesNoRecord(t *testing.T) {
	f := openTest(t)
	store(t, f, "a.txt", "first")
	for _, refusal := range []error{nil, errors.New("refused")} {
		stage(t, f, testID, "a.txt", "other")
		seen := 0
		_, err := f.Commit(testID, "a.txt", -1, func(Committed) error {
			seen = len(replaceRecords(t, f))
			return refusal
		})
		if !errors.Is(err, refusal) || seen != 1 {
			t.Fatalf("%v, %d records at the row", err, seen)
		}
		if left := replaceRecords(t, f); len(left) != 0 {
			t.Fatalf("records stay: %v", left)
		}
	}
}

// A record with nothing to settle goes, touching nothing: an interrupted
// write, one of a share or a row since deleted, and an old one over a file
// whose bytes its row names.
func TestAReplaceRecordWithNothingToSettleGoes(t *testing.T) {
	f := openTest(t)
	store(t, f, "a.txt", "first")
	other := strings.Repeat("z", len(testID))
	dir := filepath.Join(f.DataDir(), replacingDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		testID + "." + partName("x") + ".tmp":  `{"sha`,
		other + "." + partName("a.txt"):        `{"share":"` + other + `","path":"a.txt"}`,
		testID + "." + partName("deleted.txt"): `{"share":"` + testID + `","path":"deleted.txt"}`,
		testID + "." + partName("a.txt"):       `{"share":"` + testID + `","path":"a.txt"}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	finish(t, f, func(_, rel string) (string, error) {
		if rel == "a.txt" {
			return sha256Hex("first"), nil
		}
		return "", nil
	})
	if left := replaceRecords(t, f); len(left) != 0 {
		t.Errorf("records stay: %v", left)
	}
	if data, err := os.ReadFile(filepath.Join(shareDir(f, testID), fileRel("a.txt"))); string(data) != "first" {
		t.Errorf("a.txt holds %q, %v", data, err)
	}
}

// finish is FinishReplacements by a start that must settle every record.
func finish(t *testing.T, f *FS, row func(id, rel string) (string, error)) {
	t.Helper()
	if err, fatal := f.FinishReplacements(row, false); err != nil || fatal != nil {
		t.Fatal(err, fatal)
	}
}

func rowNaming(content string) func(string, string) (string, error) {
	return func(string, string) (string, error) { return sha256Hex(content), nil }
}

// holdsFile checks the bytes at a.txt, "" for no file.
func holdsFile(t *testing.T, f *FS, want string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(shareDir(f, testID), fileRel("a.txt")))
	if string(data) != want || (err != nil) != (want == "") {
		t.Errorf("a.txt holds %q, %v, want %q", data, err, want)
	}
}

// refuse commits body over a.txt with a row that is refused.
func refuse(t *testing.T, f *FS, body string) error {
	t.Helper()
	stage(t, f, testID, "a.txt", body)
	_, err := f.Commit(testID, "a.txt", -1, func(Committed) error { return errors.New("refused") })
	if err == nil {
		t.Fatal("the refusal was lost")
	}
	return err
}

// cutAt commits body over a.txt and stops at step.
func cutAt(t *testing.T, f *FS, step, body string) {
	t.Helper()
	stage(t, f, testID, "a.txt", body)
	onReplaceStep = func(s string) {
		if s == step {
			panic(s)
		}
	}
	defer func() { onReplaceStep = nil }()
	cutShort(t, func() error {
		_, err := f.Commit(testID, "a.txt", -1, func(Committed) error { return nil })
		return err
	})
}

// A kept file that will not go back after a refusal is not lost: the
// refused bytes leave the path, no row is taken for lost, a move leaves the
// path alone, staging and the sweeps leave the copy, and the next commit of
// the path, or the next start, has the file back.
func TestAFileThatWillNotGoBackIsKept(t *testing.T) {
	back := renameBack
	defer func() { renameBack = back }()
	setup := func(t *testing.T) *FS {
		f := openTest(t)
		f.LostFile = func(string, string) { t.Error("told lost") }
		store(t, f, "a.txt", "first")
		finish(t, f, rowNaming("first"))
		renameBack = func(*os.Root, string, string) error { return errors.New("not now") }
		refuse(t, f, "other")
		renameBack = back
		holdsFile(t, f, "")
		if f.Settled(testID, "a.txt", sha256Hex("first")) {
			t.Error("served without its bytes")
		}
		if err := f.Rename(testID, "a.txt", "b.txt"); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("moved away from its kept copy: %v", err)
		}
		stage(t, f, testID, "a.txt", "again")
		f.noteStaged(testID)
		f.AbandonedWindow = time.Nanosecond
		f.SweepStaleParts()
		return f
	}
	t.Run("the next start", func(t *testing.T) {
		g, err := Open(setup(t).DataDir())
		if err != nil {
			t.Fatal(err)
		}
		finish(t, g, rowNaming("first"))
		holdsFile(t, g, "first")
	})
	t.Run("the next commit", func(t *testing.T) {
		f := setup(t)
		refuse(t, f, "third")
		holdsFile(t, f, "first")
		if !f.Settled(testID, "a.txt", sha256Hex("first")) {
			t.Error("not served again")
		}
	})
}

// The record goes only once the file that went back is durable there.
func TestARecordOutlivesAnUnsyncedPutBack(t *testing.T) {
	if !dirSyncs {
		t.Skip("this system syncs no directory")
	}
	f := openTest(t)
	store(t, f, "a.txt", "first")
	syncs := 0
	f.DirSyncFault = func(string) error {
		if syncs++; syncs == 2 { // the first is the commit's own
			if n := len(replaceRecords(t, f)); n != 1 {
				t.Errorf("%d records while the put back is synced", n)
			}
			return errors.New("disk trouble")
		}
		return nil
	}
	refuse(t, f, "other")
	if syncs != 2 || len(replaceRecords(t, f)) != 1 {
		t.Errorf("%d syncs, records %v", syncs, replaceRecords(t, f))
	}
	holdsFile(t, f, "first")
}

// A commit whose record cannot be made durable is refused with the path
// unchanged.
func TestACommitWithoutItsRecordIsRefused(t *testing.T) {
	f := openTest(t)
	store(t, f, "a.txt", "first")
	if err := os.WriteFile(filepath.Join(f.DataDir(), replacingDirName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stage(t, f, testID, "a.txt", "other")
	if _, err := f.Commit(testID, "a.txt", -1, func(Committed) error { return nil }); err == nil {
		t.Error("committed")
	}
	holdsFile(t, f, "first")
}

// A record a release without records passed over decides nothing: that
// release's own interrupted replacement is put right by the hashes.
func TestAnOutlivedRecordNeverCostsTheGoodCopy(t *testing.T) {
	f := openTest(t)
	store(t, f, "a.txt", "third")
	cutAt(t, f, "placed", "wrong")
	// The record as an earlier commit of the row's own bytes left it.
	finish(t, f, rowNaming("third"))
	holdsFile(t, f, "third")
}

// With another server live on the volume a start touches nothing, serves a
// recorded path only when its bytes are the row's, and sweeps none of it.
func TestAStartBesideALiveServerLeavesItsCommitAlone(t *testing.T) {
	f := openTest(t)
	store(t, f, "a.txt", "first")
	cutAt(t, f, "placed", "other")
	g, err := Open(f.DataDir())
	if err != nil {
		t.Fatal(err)
	}
	if err, fatal := g.FinishReplacements(rowNaming("first"), true); err != nil || fatal != nil {
		t.Fatal(err, fatal)
	}
	if _, err := g.Orphans(func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	holdsFile(t, g, "other")
	if g.Settled(testID, "a.txt", sha256Hex("first")) || !g.Settled(testID, "a.txt", sha256Hex("other")) {
		t.Error("what is served does not follow the row")
	}
	if len(replaceRecords(t, g)) != 1 || !exists(filepath.Join(shareDir(g, testID), partRel("a.txt")+partPrevExt)) {
		t.Error("the live commit lost its record or its kept copy")
	}
}

// Bytes no row names, with no good copy left, are not served and stay so
// across a refused upload; a new upload replaces them.
func TestAPathWithNoGoodCopyWaitsForANewUpload(t *testing.T) {
	f := openTest(t)
	store(t, f, "a.txt", "wrong")
	cutAt(t, f, "recorded", "other")
	row := "first"
	rowOf := func(string, string) (string, error) { return sha256Hex(row), nil }
	for range 2 { // and a start later
		if err, fatal := f.FinishReplacements(rowOf, false); !errors.Is(err, errNeitherCopy) || fatal != nil {
			t.Fatal(err, fatal)
		}
		if f.Settled(testID, "a.txt", sha256Hex(row)) {
			t.Error("served")
		}
		refuse(t, f, "refused")
	}
	if _, err := f.StageCopy(testID, "a.txt", testID, "copy.txt"); err == nil {
		t.Error("copied")
	}
	if err := f.Rename(testID, "a.txt", "b.txt"); err == nil {
		t.Error("moved")
	}
	stage(t, f, testID, "a.txt", "newer")
	if _, err := f.Commit(testID, "a.txt", -1, func(Committed) error { row = "newer"; return nil }); err != nil {
		t.Fatal(err)
	}
	holdsFile(t, f, "newer")
	if !f.Settled(testID, "a.txt", sha256Hex(row)) || len(replaceRecords(t, f)) != 0 {
		t.Error("still unsettled")
	}
}

// A record that cannot be read leaves its whole share to be checked; a
// directory of records that cannot be is fatal.
func TestUnreadableRecordsAreNotPassedOver(t *testing.T) {
	f := openTest(t)
	store(t, f, "a.txt", "wrong")
	dir := filepath.Join(f.DataDir(), replacingDirName)
	name := filepath.Join(dir, testID+"."+partName("a.txt"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"", `{"share":"` + testID, `{"share":"` + testID + `","path":"../x"}`, `{"share":"` + testID + `","path":"other.txt"}`} {
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		f.unsettled = nil
		if err, fatal := f.FinishReplacements(rowNaming("first"), false); err == nil || fatal != nil {
			t.Fatal(body, err, fatal)
		}
		if f.Settled(testID, "a.txt", sha256Hex("first")) || !exists(name) {
			t.Errorf("a record holding %q was passed over", body)
		}
	}
	os.Remove(name)
	if err := os.Mkdir(name, 0o700); err != nil {
		t.Fatal(err)
	}
	f.unsettled = nil
	if err, fatal := f.FinishReplacements(rowNaming("first"), false); err == nil || fatal != nil {
		t.Fatal(err, fatal)
	}
	if f.Settled(testID, "a.txt", sha256Hex("first")) || !f.Settled(testID, "a.txt", sha256Hex("wrong")) {
		t.Error("what is served does not follow the row")
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, fatal := f.FinishReplacements(rowNaming("first"), false); fatal == nil {
		t.Error("passed over")
	}
}

// A path a start could not settle is settled by its next commit, before it
// takes the copy it keeps: a refusal then leaves the committed file, and
// while the rows cannot be read the commit is refused with both copies there.
func TestACommitSettlesThePathFirst(t *testing.T) {
	f := openTest(t)
	store(t, f, "a.txt", "first")
	cutAt(t, f, "placed", "other")
	readable := false
	if err, fatal := f.FinishReplacements(func(string, string) (string, error) {
		if !readable {
			return "", errors.New("unreadable")
		}
		return sha256Hex("first"), nil
	}, false); err == nil || fatal != nil {
		t.Fatal(err, fatal)
	}
	refuse(t, f, "third")
	holdsFile(t, f, "other")
	readable = true
	refuse(t, f, "third")
	holdsFile(t, f, "first")
	if !f.Settled(testID, "a.txt", sha256Hex("first")) || len(replaceRecords(t, f)) != 0 {
		t.Error("still unsettled")
	}
}

// A sweep that starts while a commit fails to put its file back finds the
// path unsettled once it holds the share, and leaves the kept copy.
func TestASweepLooksAgainOnceItHoldsTheShare(t *testing.T) {
	f := openTest(t)
	store(t, f, "a.txt", "first")
	cutAt(t, f, "placed", "other")
	prev := filepath.Join(shareDir(f, testID), partRel("a.txt")+partPrevExt)
	backdate(t, prev, 2*DefaultAbandonedUpload)
	defer func() { sweepSeam = func() {} }()
	probe, err := openShareProbe(filepath.Join(f.DataDir(), sharesDirName))
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	for name, sweep := range map[string]func(){
		"running": func() { f.noteStaged(testID); f.SweepStaleParts() },
		"boot":    func() { f.sweepPartsAtBoot(probe, testID, DefaultAbandonedUpload, time.Now()) },
	} {
		f.unsettled = nil
		sweepSeam = func() { f.setUnsettled(testID, "a.txt") }
		sweep()
		if !exists(prev) {
			t.Fatalf("the %s sweep took the kept copy", name)
		}
	}
}

// Two names the volume keeps apart may share a lock, never a verdict: one
// file read or replaced leaves the other unsettled.
func TestAnotherFileNeverSettlesAPath(t *testing.T) {
	f := openTest(t)
	f.foldsCase = true
	shareid.PrepareFold()
	a, b := "", ""
	for _, pair := range [][2]string{{"ı.txt", "i.txt"}, {"straße.txt", "strasse.txt"}, {"ſ.txt", "s.txt"}, {"K.txt", "k.txt"}, {"ẞ.txt", "ss.txt"}, {"A.txt", "a.txt"}} {
		if f.pathKey(pair[0]) != f.pathKey(pair[1]) {
			continue
		}
		store(t, f, pair[0], "wrong")
		if !exists(filepath.Join(shareDir(f, testID), fileRel(pair[1]))) {
			a, b = pair[0], pair[1]
			break
		}
		if err := f.RemoveFile(testID, pair[0]); err != nil {
			t.Fatal(err)
		}
	}
	if a == "" {
		t.Skip("this volume keeps no two names apart that share a key")
	}
	store(t, f, b, "fine")
	f.setUnsettled(testID, a)
	if !f.Settled(testID, b, sha256Hex("fine")) {
		t.Error("the other file is not served")
	}
	stage(t, f, testID, b, "newer")
	if _, err := f.Commit(testID, b, -1, func(Committed) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if f.Settled(testID, a, sha256Hex("first")) {
		t.Error("served after the other file was settled")
	}
}

// A placement that fails over an unsettled path leaves it recorded.
func TestAFailedPlacementKeepsAnUnsettledRecord(t *testing.T) {
	f := openTest(t)
	store(t, f, "a.txt", "wrong")
	cutAt(t, f, "recorded", "other")
	if err, _ := f.FinishReplacements(rowNaming("first"), false); !errors.Is(err, errNeitherCopy) {
		t.Fatal(err)
	}
	stage(t, f, testID, "a.txt", "newer")
	// The part goes once the earlier bytes are kept, so the rename fails.
	onReplaceStep = func(step string) {
		if step == "kept" {
			os.Remove(filepath.Join(shareDir(f, testID), partRel("a.txt")))
		}
	}
	defer func() { onReplaceStep = nil }()
	if _, err := f.Commit(testID, "a.txt", -1, func(Committed) error { return nil }); err == nil {
		t.Fatal("placed")
	}
	holdsFile(t, f, "wrong")
	if len(replaceRecords(t, f)) != 1 {
		t.Error("the record went")
	}
}

// The kept copy of a file deleted since is no file to put back.
func TestADeletedFilesKeptCopyNeverComesBack(t *testing.T) {
	back := renameBack
	defer func() { renameBack = back }()
	f := openTest(t)
	store(t, f, "a.txt", "first")
	finish(t, f, func(string, string) (string, error) { return "", nil }) // no row from here on
	renameBack = func(*os.Root, string, string) error { return errors.New("not now") }
	refuse(t, f, "other")
	renameBack = back
	refuse(t, f, "third")
	holdsFile(t, f, "")
}

// A path left with no file, its kept copy waiting, is no file another name
// may settle, read or deleted.
func TestAnotherFileNeverTakesAWaitingCopy(t *testing.T) {
	f := openTest(t)
	f.foldsCase = true
	shareid.PrepareFold()
	a, b := "ı.txt", "i.txt"
	store(t, f, a, "first")
	if exists(filepath.Join(shareDir(f, testID), fileRel(b))) || f.pathKey(a) != f.pathKey(b) {
		t.Skip("this volume takes the two names for one")
	}
	back := renameBack
	defer func() { renameBack = back }()
	renameBack = func(*os.Root, string, string) error { return errors.New("not now") }
	stage(t, f, testID, a, "other")
	if _, err := f.Commit(testID, a, -1, func(Committed) error { return errors.New("refused") }); err == nil {
		t.Fatal("not refused")
	}
	renameBack = back
	store(t, f, b, "fine")
	if !f.Settled(testID, b, sha256Hex("fine")) {
		t.Error("the other file is not served")
	}
	if err := f.RemoveFile(testID, b); err != nil {
		t.Fatal(err)
	}
	if !f.unsettledUnder(testID, a) || !exists(filepath.Join(shareDir(f, testID), partRel(a)+partPrevExt)) || len(replaceRecords(t, f)) != 1 {
		t.Error("the waiting copy lost its protection")
	}
}

// Bytes put where a committed file is missing are served only once their row
// is written, and a stop or a failed sync before it leaves them recorded.
func TestAMissingFilesReplacementIsHeldToItsRow(t *testing.T) {
	setup := func(t *testing.T) *FS {
		f := openTest(t)
		store(t, f, "a.txt", "first")
		finish(t, f, rowNaming("first"))
		if err := os.Remove(filepath.Join(shareDir(f, testID), fileRel("a.txt"))); err != nil {
			t.Fatal(err)
		}
		return f
	}
	unserved := func(t *testing.T, f *FS) {
		t.Helper()
		if f.Settled(testID, "a.txt", sha256Hex("first")) {
			t.Error("served before its row")
		}
	}
	t.Run("written", func(t *testing.T) {
		f := setup(t)
		stage(t, f, testID, "a.txt", "other")
		if _, err := f.Commit(testID, "a.txt", -1, func(Committed) error { unserved(t, f); return nil }); err != nil {
			t.Fatal(err)
		}
		if f.unsettledUnder(testID, "") || len(replaceRecords(t, f)) != 0 {
			t.Error("still unsettled")
		}
	})
	t.Run("refused", func(t *testing.T) {
		f := setup(t)
		refuse(t, f, "other")
		holdsFile(t, f, "")
		if f.unsettledUnder(testID, "") || len(replaceRecords(t, f)) != 0 {
			t.Error("still unsettled")
		}
	})
	t.Run("cut short", func(t *testing.T) {
		f := setup(t)
		stage(t, f, testID, "a.txt", "other")
		cutShort(t, func() error {
			_, err := f.Commit(testID, "a.txt", -1, func(Committed) error { panic("here") })
			return err
		})
		g, err := Open(f.DataDir())
		if err != nil {
			t.Fatal(err)
		}
		if err, _ := g.FinishReplacements(rowNaming("first"), false); !errors.Is(err, errNeitherCopy) {
			t.Error(err)
		}
		unserved(t, g)
	})
	t.Run("not synced", func(t *testing.T) {
		if !dirSyncs {
			t.Skip("this system syncs no directory")
		}
		f := setup(t)
		f.DirSyncFault = func(string) error { return errors.New("disk trouble") }
		stage(t, f, testID, "a.txt", "other")
		if _, err := f.Commit(testID, "a.txt", -1, func(Committed) error { return nil }); !errors.Is(err, ErrNotDurable) {
			t.Fatal(err)
		}
		unserved(t, f)
	})
}

// A kept copy goes back though its emptied folder was pruned meanwhile, and
// one that will not go away is not settled.
func TestSettlingAPrunedFolderAndAStuckCopy(t *testing.T) {
	f := openTest(t)
	store(t, f, "d/a.txt", "first")
	final := filepath.Join(shareDir(f, testID), fileRel("d/a.txt"))
	prev := filepath.Join(shareDir(f, testID), partRel("d/a.txt")+partPrevExt)
	record := func() {
		t.Helper()
		root, err := f.root(testID)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		if err := f.beginReplacing(testID, root, "d/a.txt"); err != nil {
			t.Fatal(err)
		}
	}
	record()
	if err := os.MkdirAll(filepath.Dir(prev), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(final, prev); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Dir(final)); err != nil {
		t.Fatal(err)
	}
	finish(t, f, rowNaming("first"))
	if data, err := os.ReadFile(final); string(data) != "first" {
		t.Errorf("%q, %v", data, err)
	}
	// A directory with something in it stands in for a copy that stays.
	if err := os.MkdirAll(filepath.Join(prev, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	record()
	for _, row := range []func(string, string) (string, error){rowNaming("first"), func(string, string) (string, error) { return "", nil }} {
		if err, _ := f.FinishReplacements(row, false); err == nil || len(replaceRecords(t, f)) != 1 {
			t.Errorf("settled beside a copy that stays: %v", err)
		}
	}
}

// A committed publish whose rename failed leaves the earlier bytes under the
// new row: they are not served until the rename is done.
func TestAFailedSwapIsNotServed(t *testing.T) {
	f := openTest(t)
	store(t, f, "a.txt", "first")
	pid := openStage(t, f)
	stageWhole(t, f, pid, "a.txt", []byte("other"))
	files := filepath.Join(shareDir(f, testID), filesDirName)
	if err := os.Chmod(files, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(files, 0o700)
	swap := func() error { return f.SwapIn(testID, pid, []Rename{{From: "a.txt", To: "a.txt"}}, nil) }
	if err := swap(); err == nil {
		t.Skip("the folder's mode stops no rename here")
	}
	if f.Settled(testID, "a.txt", sha256Hex("other")) {
		t.Error("the earlier bytes are served")
	}
	if err := os.Chmod(files, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := swap(); err != nil {
		t.Fatal(err)
	}
	if f.unsettledUnder(testID, "") || !f.Settled(testID, "a.txt", sha256Hex("other")) {
		t.Error("not served once in place")
	}
}

// A committed publish whose share cannot be opened leaves its paths
// unsettled as one whose rename fails does.
func TestASwapThatCannotStartIsNotServed(t *testing.T) {
	f := openTest(t)
	store(t, f, "a.txt", "first")
	dir := shareDir(f, testID)
	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}
	if err := f.SwapIn(testID, shareid.NewPublishID(), []Rename{{From: "a.txt", To: "a.txt"}}, nil); err == nil {
		t.Fatal("swapped with no share")
	}
	if err := os.Rename(dir+".away", dir); err != nil {
		t.Fatal(err)
	}
	if f.Settled(testID, "a.txt", sha256Hex("other")) {
		t.Error("the earlier bytes are served")
	}
}
