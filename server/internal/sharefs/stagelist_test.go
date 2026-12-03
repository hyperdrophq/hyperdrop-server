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
		t.Fatalf("list names %v, want the three shares", got)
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
