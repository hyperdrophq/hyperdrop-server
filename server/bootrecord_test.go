package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/sharefs"
	"hyperdrop/server/internal/shareid"
)

// bootRecordVolume is a volume for the stage record's tests: alice's share
// holding an open publish with a staged file, her second share holding a
// stale part, and a rowless directory past the orphan window.
type bootRecordVolume struct {
	dir                    string
	published, parted, pid string
	stalePart, orphan      string
}

func newBootRecordVolume(t *testing.T) bootRecordVolume {
	t.Helper()
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := sharefs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("alice", "pw", metadb.RoleUser, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	v := bootRecordVolume{dir: dir, pid: shareid.NewPublishID(), orphan: shareid.NewID()}
	for _, p := range []*string{&v.published, &v.parted} {
		sh, err := db.CreateShare(metadb.CreateOptions{Owner: "alice", Name: "s"})
		if err != nil {
			t.Fatal(err)
		}
		*p = sh.ID
	}
	if err := store.OpenStage(v.published, v.pid, "alice", "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.WriteStaged(v.published, v.pid, "a.txt", strings.NewReader("staged"), -1); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write(v.parted, "stale.bin", strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * sharefs.DefaultAbandonedUpload)
	parts := filepath.Join(dir, "shares", v.parted, "parts")
	ents, err := os.ReadDir(parts)
	if err != nil || len(ents) == 0 {
		t.Fatalf("parts of the parted share: %v, %v", ents, err)
	}
	for _, e := range ents {
		if err := os.Chtimes(filepath.Join(parts, e.Name()), old, old); err != nil {
			t.Fatal(err)
		}
	}
	v.stalePart = filepath.Join(parts, ents[0].Name())
	orphanDir := filepath.Join(dir, "shares", v.orphan)
	if err := os.MkdirAll(filepath.Join(orphanDir, "files"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(orphanDir, old, old); err != nil {
		t.Fatal(err)
	}
	closeVolume(api.Backend{DB: db, FS: store}, upkeep{bg: new(sync.WaitGroup)})
	return v
}

// openBooted opens v's volume as a serving boot does and runs the boot pass.
func (v bootRecordVolume) openBooted(t *testing.T) (api.Backend, bootSweep) {
	t.Helper()
	db, err := metadb.Open(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store, err := sharefs.Open(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	return api.Backend{DB: db, FS: store}, bootPass(db, store)
}

// sweepAll runs the boot sweep to its end.
func sweepAll(t *testing.T, vol api.Backend, s bootSweep) {
	t.Helper()
	u := upkeep{bg: new(sync.WaitGroup)}
	<-u.startBootSweep(context.Background(), vol, s)
	if !u.wait(30 * time.Second) {
		t.Fatal("the boot sweep did not finish")
	}
}

// A boot after a clean close visits only the shares the close's stage
// record names, before the listener, and finds the open publish there; the
// sweep, after the listener, lists shares/ itself and still cleans the stale
// part and removes the old rowless directory.
func TestACleanRestartVisitsOnlyTheRecordedShares(t *testing.T) {
	v := newBootRecordVolume(t)
	vol, sweep := v.openBooted(t)
	if !vol.DB.OpenStats().Trusted || !sweep.listLater {
		t.Fatalf("trusted %v, list later %v: want the close's record used", vol.DB.OpenStats().Trusted, sweep.listLater)
	}
	if n := vol.FS.OpenPublishes("alice"); n != 1 || !vol.FS.StageExists(v.published, v.pid) {
		t.Fatalf("after the boot pass alice has %d open publishes, want 1", n)
	}
	if staged, _ := vol.FS.StagedFiles(v.published, v.pid); len(staged) != 1 {
		t.Fatalf("the open publish holds %v", staged)
	}
	if _, err := os.Stat(v.stalePart); err != nil {
		t.Fatalf("the stale part went before the sweep: %v", err)
	}
	sweepAll(t, vol, sweep)
	if _, err := os.Stat(v.stalePart); !os.IsNotExist(err) {
		t.Fatalf("the stale part survived the sweep: %v", err)
	}
	if _, err := os.Stat(filepath.Join(v.dir, "shares", v.orphan)); !os.IsNotExist(err) {
		t.Fatalf("the old rowless directory survived the sweep: %v", err)
	}
}

// What the record names is all a trusted boot visits: a publish another
// process opened behind the last close's back, in a share the record does
// not name, is not seen, while a boot without the record finds it. That is
// why every serving open takes the record and only a trusted one hands it
// on: no other process can have made a stage/ since.
func TestATrustedBootVisitsNothingTheRecordLeavesOut(t *testing.T) {
	plant := func(v bootRecordVolume) {
		t.Helper()
		other, err := sharefs.Open(v.dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := other.OpenStage(v.parted, shareid.NewPublishID(), "alice", "alice"); err != nil {
			t.Fatal(err)
		}
	}
	trusted := newBootRecordVolume(t)
	plant(trusted)
	vol, _ := trusted.openBooted(t)
	if n := vol.FS.OpenPublishes("alice"); n != 1 {
		t.Fatalf("a trusted boot counted %d open publishes for alice, want the recorded one alone", n)
	}
	untrusted := newBootRecordVolume(t)
	plant(untrusted)
	if err := os.Remove(filepath.Join(untrusted.dir, metadb.CleanCloseFile)); err != nil {
		t.Fatal(err)
	}
	vol, _ = untrusted.openBooted(t)
	if n := vol.FS.OpenPublishes("alice"); n != 2 {
		t.Fatalf("a boot without the record counted %d open publishes for alice, want 2", n)
	}
}

// A boot whose last close left no record (a kill, a crash, a close under a
// connection still open) visits every share directory before the listener.
func TestABootWithoutARecordVisitsEveryShare(t *testing.T) {
	v := newBootRecordVolume(t)
	if err := os.Remove(filepath.Join(v.dir, metadb.CleanCloseFile)); err != nil {
		t.Fatal(err)
	}
	vol, sweep := v.openBooted(t)
	if sweep.listLater {
		t.Fatal("an untrusted boot left the listing for later")
	}
	if n := vol.FS.OpenPublishes("alice"); n != 1 {
		t.Fatalf("alice has %d open publishes, want 1", n)
	}
	sweepAll(t, vol, sweep)
	if _, err := os.Stat(v.stalePart); !os.IsNotExist(err) {
		t.Fatalf("the stale part survived the sweep: %v", err)
	}
}

// The record carries over a trusted boot to the next close: a boot that
// used it writes the shares still holding a stage/ into its own close, so
// the boot after finds the publish again.
func TestTheRecordCarriesAcrossRestarts(t *testing.T) {
	v := newBootRecordVolume(t)
	for i := range 3 {
		vol, sweep := v.openBooted(t)
		if !sweep.listLater {
			t.Fatalf("restart %d did not use the record", i)
		}
		if n := vol.FS.OpenPublishes("alice"); n != 1 {
			t.Fatalf("restart %d: alice has %d open publishes, want 1", i, n)
		}
		closeVolume(vol, upkeep{bg: new(sync.WaitGroup)})
	}
}
