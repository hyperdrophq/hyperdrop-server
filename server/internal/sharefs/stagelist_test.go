package sharefs

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"hyperdrop/server/internal/shareid"
)

const runA, runB = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"

func listPath(f *FS) string { return filepath.Join(f.DataDir(), StageListFile) }

// listed reads the list as a store opened after a crash would, for
// the run the crashed process recorded.
func listed(t *testing.T, f *FS, run string) []string {
	t.Helper()
	g, err := Open(f.DataDir())
	if err != nil {
		t.Fatal(err)
	}
	ids, ok := g.ReadStageList(run)
	if !ok {
		t.Fatalf("the list is not trusted for run %s", run)
	}
	slices.Sort(ids)
	return ids
}

// The list names a share before OpenStage makes its stage/, durably, so
// a process that stops at any point leaves no stage/ the list omits.
func TestOpenStageListsTheShareBeforeItMakesTheStage(t *testing.T) {
	f := openTest(t)
	if err := f.BeginStageList(runA, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { afterStageMark = func() {} })
	seen := false
	afterStageMark = func() {
		seen = true
		if exists(filepath.Join(shareDir(f, testID), stageDirName)) {
			t.Error("the stage/ was made before its share was listed")
		}
		if got := listed(t, f, runA); !slices.Equal(got, []string{testID}) {
			t.Errorf("list names %v before the stage/ is made, want the share", got)
		}
	}
	openStage(t, f)
	if !seen {
		t.Fatal("OpenStage never reached the seam")
	}
}

// Every share a stage/ was made in is in the list a process leaves
// behind without closing, once each, with the ones the boot's visit left
// holding one; another run's list is not trusted.
func TestTheListNamesEveryShareAStageWasMadeIn(t *testing.T) {
	f := openTest(t)
	const other, kept = "abcdefghjm", "abcdefghjn"
	f.noteStageShare(kept)
	if err := f.BeginStageList(runA, nil); err != nil {
		t.Fatal(err)
	}
	openStage(t, f)
	openStage(t, f)
	closed := shareid.NewPublishID()
	if err := f.OpenStage(other, closed, "bob", "bob"); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveStage(other, closed); err != nil {
		t.Fatal(err)
	}
	if got := listed(t, f, runA); !slices.Equal(got, []string{testID, other, kept}) {
		t.Fatalf("list names %v, want the three shares: a share whose stage went keeps its line until the list is rewritten", got)
	}
	data, _ := os.ReadFile(listPath(f))
	if n := strings.Count(string(data), testID); n != 1 {
		t.Fatalf("the list names a share %d times, want once:\n%s", n, data)
	}
	g, err := Open(f.DataDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, run := range []string{runB, ""} {
		if ids, ok := g.ReadStageList(run); ok {
			t.Fatalf("the list of run %s answered %v for run %q", runA, ids, run)
		}
	}
}

// A list that cannot be read whole is not trusted, except for a last
// line a stopped process left unfinished: its stage/ was not made yet.
func TestAListThatCannotBeReadIsNotTrusted(t *testing.T) {
	header := `{"v":1,"run":"` + runA + `"}` + "\n"
	for _, c := range []struct {
		name, content string
		want          []string
		ok            bool
	}{
		{"header alone", header, []string{}, true},
		{"two shares", header + "abcdefghjk\nabcdefghjm\n", []string{"abcdefghjk", "abcdefghjm"}, true},
		{"a torn last line", header + "abcdefghjk\nabcdef", []string{"abcdefghjk"}, true},
		{"a torn header", `{"v":1,"run":"` + runA, nil, false},
		{"another shape", `{"v":2,"run":"` + runA + `"}` + "\nabcdefghjk\n", nil, false},
		{"no run", `{"v":1}` + "\nabcdefghjk\n", nil, false},
		{"a line that is no share id", header + "abcdefghjk\n../../etc\n", nil, false},
		{"empty", "", nil, false},
		{"garbage", "not a list\n", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := openTest(t)
			if err := os.WriteFile(listPath(f), []byte(c.content), 0o600); err != nil {
				t.Fatal(err)
			}
			ids, ok := f.ReadStageList(runA)
			if ok != c.ok || ok && !slices.Equal(ids, c.want) {
				t.Fatalf("ReadStageList = %v, %t, want %v, %t", ids, ok, c.want, c.ok)
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		if ids, ok := openTest(t).ReadStageList(runA); ok {
			t.Fatalf("ReadStageList = %v with no list", ids)
		}
	})
}

// Beginning a list replaces the last run's whole: it names the new run
// and only the shares the boot's visit left holding a stage/.
func TestBeginningAListReplacesTheLastRuns(t *testing.T) {
	f := openTest(t)
	if err := f.BeginStageList(runA, nil); err != nil {
		t.Fatal(err)
	}
	const emptied = "abcdefghjm"
	openStage(t, f)
	pid := shareid.NewPublishID()
	if err := f.OpenStage(emptied, pid, "bob", "bob"); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveStage(emptied, pid); err != nil {
		t.Fatal(err)
	}
	g, err := Open(f.DataDir())
	if err != nil {
		t.Fatal(err)
	}
	ids, ok := g.ReadStageList(runA)
	if !ok {
		t.Fatal("the list is not trusted")
	}
	if _, err := g.BootVisit(ids, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if err := g.BeginStageList(runB, nil); err != nil {
		t.Fatal(err)
	}
	if got := listed(t, g, runB); !slices.Equal(got, []string{testID}) {
		t.Fatalf("list names %v, want the share still holding a publish alone", got)
	}
	if _, ok := g.ReadStageList(runA); ok {
		t.Fatal("the last run's list is still trusted")
	}
}

// A share the list cannot take is refused its publish and gets no
// stage/, and a store that never began a list keeps none.
func TestAPublishTheListCannotTakeIsRefused(t *testing.T) {
	f := openTest(t)
	openStage(t, f)
	if exists(listPath(f)) {
		t.Fatal("a store that began no list wrote one")
	}
	if err := f.BeginStageList(runA, nil); err != nil {
		t.Fatal(err)
	}
	f.stageList.Close()
	const other = "abcdefghjm"
	if err := f.OpenStage(other, shareid.NewPublishID(), "bob", "bob"); err == nil || errors.Is(err, ErrClosing) {
		t.Fatalf("OpenStage with a list that cannot be written: %v, want the write's error", err)
	}
	if exists(filepath.Join(shareDir(f, other), stageDirName)) {
		t.Fatal("a refused publish made a stage/")
	}
	if got := listed(t, f, runA); !slices.Equal(got, []string{testID}) {
		t.Fatalf("list names %v, want the first share alone", got)
	}
}

// notedNow answers the shares the store holds as ones that may hold a
// stage/.
func notedNow(f *FS) []string { return f.notedShares() }

// A share is noted while a publish is open in it, retired and not yet
// purged, or being opened, and no longer: once its last publish is purged,
// or the share removed, neither the close's record nor a rewritten list
// names it.
func TestAShareWhoseLastPublishIsGoneIsNotedNoMore(t *testing.T) {
	f := openTest(t)
	open, retired, purged, removed, twice := shareid.NewID(), shareid.NewID(), shareid.NewID(), shareid.NewID(), shareid.NewID()
	if err := f.BeginStageList(runA, nil); err != nil {
		t.Fatal(err)
	}
	pids := map[string]string{}
	for _, id := range []string{open, retired, purged, removed, twice} {
		pids[id] = shareid.NewPublishID()
		if err := f.OpenStage(id, pids[id], "alice", "alice"); err != nil {
			t.Fatal(err)
		}
	}
	second := shareid.NewPublishID()
	if err := f.OpenStage(twice, second, "alice", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := f.RetireStageLocked(retired, pids[retired]); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveStage(purged, pids[purged]); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveStage(twice, pids[twice]); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveShare(removed); err != nil {
		t.Fatal(err)
	}
	want := []string{open, retired, twice}
	slices.Sort(want)
	if got := notedNow(f); !slices.Equal(got, want) {
		t.Fatalf("noted %v, want %v: the open, the retired and the one with a second publish", got, want)
	}
	if err := f.PurgeStage(retired, pids[retired]); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveStage(twice, second); err != nil {
		t.Fatal(err)
	}
	if got := notedNow(f); !slices.Equal(got, []string{open}) {
		t.Fatalf("noted %v, want the share with the open publish alone", got)
	}
	// A share dropped and staged in again is listed again.
	if err := f.OpenStage(purged, shareid.NewPublishID(), "alice", "alice"); err != nil {
		t.Fatal(err)
	}
	want = []string{open, purged}
	slices.Sort(want)
	if got := notedNow(f); !slices.Equal(got, want) {
		t.Fatalf("noted %v, want %v", got, want)
	}
	if got := recordedShares(t, f); !slices.Equal(got, want) {
		t.Fatalf("the close's record names %v, want %v", got, want)
	}
}

// The list is rewritten to the noted shares once it holds far more lines
// than there are, so a server that opens and finishes publishes for months
// keeps a short list, and a share staged in again after a rewrite is
// listed again.
func TestTheListIsRewrittenWhenItHoldsFarMoreLinesThanNotedShares(t *testing.T) {
	known := stageListSlack
	t.Cleanup(func() { stageListSlack = known })
	stageListSlack = 4
	f := openTest(t)
	placed := 0
	if err := f.BeginStageList(runA, func(path string) {
		placed++
		if path != listPath(f) {
			t.Errorf("placed names %s, want the list", path)
		}
	}); err != nil {
		t.Fatal(err)
	}
	live := openStage(t, f)
	var last string
	for range 50 {
		last = shareid.NewID()
		pid := shareid.NewPublishID()
		if err := f.OpenStage(last, pid, "alice", "alice"); err != nil {
			t.Fatal(err)
		}
		if err := f.RemoveStage(last, pid); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(listPath(f))
		if err != nil {
			t.Fatal(err)
		}
		if lines := strings.Count(string(data), "\n") - 1; lines > stageListSlack+2 {
			t.Fatalf("the list holds %d share lines with one share noted", lines)
		}
		if got := listed(t, f, runA); !slices.Contains(got, testID) {
			t.Fatalf("the list names %v, without the share whose publish is open", got)
		}
	}
	if placed < 10 {
		t.Fatalf("placed was told of %d files, want the first and one for each rewrite", placed)
	}
	if err := f.OpenStage(last, shareid.NewPublishID(), "alice", "alice"); err != nil {
		t.Fatal(err)
	}
	want := []string{testID, last}
	slices.Sort(want)
	if got := notedNow(f); !slices.Equal(got, want) {
		t.Fatalf("noted %v, want %v", got, want)
	}
	if got := listed(t, f, runA); !slices.Contains(got, last) || !slices.Contains(got, testID) {
		t.Fatalf("the list names %v, want the share staged in again and the open one", got)
	}
	if !f.StageExists(testID, live) {
		t.Fatal("a rewrite touched an open publish")
	}
}

// Whatever step of a rewrite a process stops at, the file under the list's
// name reads whole and names every share that holds a publish; and until
// placed has been told of the new file, the record it writes still names
// the one replaced.
func TestARewriteCutShortLeavesEveryLiveStageListed(t *testing.T) {
	known := stageListSlack
	t.Cleanup(func() { stageListSlack, stageListSeam = known, func(string) {} })
	stageListSlack = 2
	f := openTest(t)
	placed := 0
	if err := f.BeginStageList(runA, func(string) { placed++ }); err != nil {
		t.Fatal(err)
	}
	openStage(t, f)
	other := shareid.NewID()
	if err := f.OpenStage(other, shareid.NewPublishID(), "alice", "alice"); err != nil {
		t.Fatal(err)
	}
	want := []string{testID, other}
	slices.Sort(want)
	var points []string
	stageListSeam = func(point string) {
		points = append(points, point)
		data, err := os.ReadFile(listPath(f))
		if err != nil {
			t.Errorf("%s: %v", point, err)
			return
		}
		ids, ok := parseStageList(data, runA)
		if !ok {
			t.Errorf("%s: the list does not read: %q", point, data)
			return
		}
		for _, id := range want {
			if !slices.Contains(ids, id) {
				t.Errorf("%s: the list names %v, without %s", point, ids, id)
			}
		}
		if told := point == "record bound"; (placed == 2) != told {
			t.Errorf("%s: placed told %d times", point, placed)
		}
	}
	for range 100 {
		if len(points) > 0 {
			break
		}
		id, pid := shareid.NewID(), shareid.NewPublishID()
		if err := f.OpenStage(id, pid, "alice", "alice"); err != nil {
			t.Fatal(err)
		}
		if err := f.RemoveStage(id, pid); err != nil {
			t.Fatal(err)
		}
	}
	if steps := []string{"temporary file written", "renamed", "directory synced", "record bound"}; !slices.Equal(points, steps) {
		t.Fatalf("the rewrite passed %v, want %v", points, steps)
	}
	if got := listed(t, f, runA); !slices.Equal(got, want) {
		t.Fatalf("the rewritten list names %v, want %v", got, want)
	}
}

// A publish opened while the store is closing, by a request that outlived
// the shutdown's wait, is refused at every point of CloseRecord: none is
// made that neither the list on disk nor the close's record names.
func TestAPublishOpenedDuringTheCloseIsRefused(t *testing.T) {
	f := openTest(t)
	if err := f.BeginStageList(runA, nil); err != nil {
		t.Fatal(err)
	}
	late := shareid.NewID()
	t.Cleanup(func() { closeRecordSeam = func() {} })
	reached := false
	closeRecordSeam = func() {
		reached = true
		if err := f.OpenStage(late, shareid.NewPublishID(), "alice", "alice"); !errors.Is(err, ErrClosing) {
			t.Errorf("a publish opened inside CloseRecord: %v, want ErrClosing", err)
		}
		if exists(filepath.Join(shareDir(f, late), stageDirName)) {
			t.Error("a publish refused inside CloseRecord made a stage/")
		}
	}
	rec := f.CloseRecord()
	if !reached {
		t.Fatal("CloseRecord never reached the seam")
	}
	if ids, ok := StageShares(rec); !ok || slices.Contains(ids, late) {
		t.Fatalf("the close's record names %v, %v", ids, ok)
	}
	if got := listed(t, f, runA); slices.Contains(got, late) {
		t.Fatalf("the list names %v", got)
	}
}

// A store whose list has ended notes no share: the file a boot may trust
// is still on disk, and a share it does not name must hold no stage/.
func TestAShareTheEndedListCannotTakeIsNotNoted(t *testing.T) {
	f := openTest(t)
	if err := f.BeginStageList(runA, nil); err != nil {
		t.Fatal(err)
	}
	f.endStageList()
	if err := f.OpenStage(testID, shareid.NewPublishID(), "alice", "alice"); !errors.Is(err, ErrClosing) {
		t.Fatalf("OpenStage after the list ended: %v, want ErrClosing", err)
	}
	if exists(filepath.Join(shareDir(f, testID), stageDirName)) {
		t.Fatal("a refused publish made a stage/")
	}
	// A store that keeps no list at all notes shares in memory alone.
	g := openTest(t)
	if err := g.OpenStage(testID, shareid.NewPublishID(), "alice", "alice"); err != nil {
		t.Fatalf("OpenStage on a store that keeps no list: %v", err)
	}
}
