package sharefs

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"hyperdrop/server/internal/shareid"
)

// recordedShares reads back what CloseRecord wrote.
func recordedShares(t *testing.T, f *FS) []string {
	t.Helper()
	ids, ok := StageShares(f.CloseRecord())
	if !ok {
		t.Fatal("CloseRecord wrote a record StageShares refuses")
	}
	return ids
}

// Every share a stage/ was made in since the boot is named by the record,
// a closed publish's share included (its stage/ stays), and once the record
// is written a publish is refused and makes nothing.
func TestTheCloseRecordNamesEveryShareAStageWasMadeIn(t *testing.T) {
	f := openTest(t)
	const other, late = "abcdefghjm", "abcdefghjn"
	pid := openStage(t, f)
	closed := shareid.NewPublishID()
	if err := f.OpenStage(other, closed, "bob", "bob"); err != nil {
		t.Fatal(err)
	}
	if err := f.RetireStageLocked(other, closed); err != nil {
		t.Fatal(err)
	}
	if got := recordedShares(t, f); !slices.Equal(got, []string{testID, other}) {
		t.Fatalf("record names %v, want the share with an open publish and the one with a retired publish not yet purged", got)
	}
	if err := f.OpenStage(late, shareid.NewPublishID(), "bob", "bob"); !errors.Is(err, ErrClosing) {
		t.Fatalf("a publish opened after the record: %v, want ErrClosing", err)
	}
	if exists(filepath.Join(shareDir(f, late), stageDirName)) {
		t.Fatal("a refused publish made a stage/")
	}
	if !f.StageExists(testID, pid) {
		t.Fatal("the record touched an open publish")
	}
}

// The boot visit keeps a share in the next record only while its stage/
// holds something after cleaning: an empty stage/ goes, and so does one
// holding only an interrupted open.
func TestTheBootVisitKeepsOnlySharesStillHoldingAStage(t *testing.T) {
	f := openTest(t)
	const emptied, interrupted = "abcdefghjm", "abcdefghjn"
	openStage(t, f)
	pid := shareid.NewPublishID()
	if err := f.OpenStage(emptied, pid, "bob", "bob"); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveStage(emptied, pid); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(shareDir(f, interrupted), stageDirName, shareid.NewPublishID()), 0o700); err != nil {
		t.Fatal(err)
	}
	ids := []string{testID, emptied, interrupted, "abcdefghjp"}
	g, err := Open(f.DataDir())
	if err != nil {
		t.Fatal(err)
	}
	st, err := g.BootVisit(ids, func(string) bool { return true })
	if err != nil || st.Shares != len(ids) {
		t.Fatalf("BootVisit: %+v, %v", st, err)
	}
	if n := g.OpenPublishes("alice"); n != 1 {
		t.Fatalf("alice has %d open publishes after the visit, want 1", n)
	}
	for _, id := range []string{emptied, interrupted} {
		if exists(filepath.Join(shareDir(g, id), stageDirName)) {
			t.Fatalf("%s kept a stage/ with nothing open in it", id)
		}
	}
	if got := recordedShares(t, g); !slices.Equal(got, []string{testID}) {
		t.Fatalf("record names %v, want the share still holding a publish alone", got)
	}
}

// A share hasRow denies is not visited: its publishes are not counted.
func TestTheBootVisitSkipsARowlessShare(t *testing.T) {
	f := openTest(t)
	openStage(t, f)
	g, err := Open(f.DataDir())
	if err != nil {
		t.Fatal(err)
	}
	if st, err := g.BootVisit([]string{testID}, func(string) bool { return false }); err != nil || st.Shares != 0 {
		t.Fatalf("BootVisit: %+v, %v", st, err)
	}
	if n := g.OpenPublishes("alice"); n != 0 {
		t.Fatalf("a rowless share's publish was counted: %d", n)
	}
}

// StageShares reads only a record of this build's shape.
func TestStageSharesRefusesWhatItCannotRead(t *testing.T) {
	for _, raw := range []string{"", "null", `{}`, `{"v":2,"stageShares":[]}`, `{"v":1}`, `{"v":1,"stageShares":["../x"]}`, `[1]`} {
		if ids, ok := StageShares(json.RawMessage(raw)); ok {
			t.Errorf("StageShares(%s) = %v, true; want refused", raw, ids)
		}
	}
	if ids, ok := StageShares(json.RawMessage(`{"v":1,"stageShares":[]}`)); !ok || len(ids) != 0 {
		t.Fatalf("an empty record: %v, %v", ids, ok)
	}
}

// BootList lists shares/ as BootScan does but visits nothing and removes no
// case probe's scratch entry, since a probe may be under way.
func TestBootListLeavesProbesAndVisitsNothing(t *testing.T) {
	f := openTest(t)
	openStage(t, f)
	probe := filepath.Join(f.DataDir(), sharesDirName, probePrefix+"x")
	if err := os.MkdirAll(probe, 0o700); err != nil {
		t.Fatal(err)
	}
	g, err := Open(f.DataDir())
	if err != nil {
		t.Fatal(err)
	}
	st, w, err := g.BootList(func(string) bool { return true })
	if err != nil || st.Shares != 1 || len(w.shares) != 1 {
		t.Fatalf("BootList: %+v, %+v, %v", st, w, err)
	}
	if !exists(probe) {
		t.Fatal("BootList removed a case probe's directory")
	}
	if n := g.OpenPublishes("alice"); n != 0 {
		t.Fatalf("BootList visited: alice has %d open publishes", n)
	}
}
