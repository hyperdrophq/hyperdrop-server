package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/housekeep"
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

// machineWentDown makes the open record v's serving process left name
// another boot of the kernel, as it does once the machine has restarted.
func (v bootRecordVolume) machineWentDown(t *testing.T) {
	t.Helper()
	recPath := filepath.Join(v.dir, metadb.CleanCloseFile)
	data, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	rec["open"].(map[string]any)["boot"] = "another boot of the kernel"
	data, _ = json.Marshal(rec)
	if err := os.WriteFile(recPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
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

// A boot after the serving process stopped without closing, on a machine
// that stayed up, visits only the shares that process listed: the ones its
// own boot left holding a stage/ and every one a publish was opened in
// since. The list carries over such a boot to the next.
func TestARestartAfterAProcessStopVisitsOnlyTheListedShares(t *testing.T) {
	v := newBootRecordVolume(t)
	vol, _ := v.openBooted(t)
	if err := vol.FS.OpenStage(v.parted, shareid.NewPublishID(), "alice", "alice"); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		// The process ends here: nothing is closed.
		vol.DB.StopWithoutClosing()
		var sweep bootSweep
		vol, sweep = v.openBooted(t)
		st := vol.DB.OpenStats()
		if st.Checked || st.PriorRun == "" || !sweep.listLater {
			t.Fatalf("restart %d: OpenStats = %+v, list later %v: want the stopped process's list used", i, st, sweep.listLater)
		}
		if n := vol.FS.OpenPublishes("alice"); n != 2 {
			t.Fatalf("restart %d: alice has %d open publishes, want the recorded one and the one opened since", i, n)
		}
		if i == 0 {
			sweepAll(t, vol, sweep)
			if _, err := os.Stat(v.stalePart); !os.IsNotExist(err) {
				t.Fatalf("the stale part survived the sweep: %v", err)
			}
		}
	}
}

// When the machine itself went down, or the open cannot tell, the stage
// list is not used: the boot checks the file and visits every share
// directory, and still finds every open publish.
func TestARestartAfterTheMachineStoppedVisitsEveryShare(t *testing.T) {
	v := newBootRecordVolume(t)
	vol, _ := v.openBooted(t)
	if err := vol.FS.OpenStage(v.parted, shareid.NewPublishID(), "alice", "alice"); err != nil {
		t.Fatal(err)
	}
	vol.DB.StopWithoutClosing()
	v.machineWentDown(t)
	vol, sweep := v.openBooted(t)
	st := vol.DB.OpenStats()
	if !st.Checked || st.PriorRun != "" || sweep.listLater {
		t.Fatalf("OpenStats = %+v, list later %v: want the file checked and every share visited", st, sweep.listLater)
	}
	if n := vol.FS.OpenPublishes("alice"); n != 2 {
		t.Fatalf("alice has %d open publishes, want 2", n)
	}
}

// A publish another process opened behind the stopped one's back, in a
// share its list does not name, is not seen by the boot that uses the list,
// while a boot the list is not trusted for finds it. That is why the list
// is read only for the run the database's record names.
func TestABootUsingTheStageListVisitsNothingItLeavesOut(t *testing.T) {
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
	listed := newBootRecordVolume(t)
	vol, _ := listed.openBooted(t)
	plant(listed)
	vol.DB.StopWithoutClosing()
	vol, _ = listed.openBooted(t)
	if n := vol.FS.OpenPublishes("alice"); n != 1 {
		t.Fatalf("a boot using the list counted %d open publishes for alice, want the listed one alone", n)
	}
	unlisted := newBootRecordVolume(t)
	vol, _ = unlisted.openBooted(t)
	plant(unlisted)
	vol.DB.StopWithoutClosing()
	if err := os.WriteFile(filepath.Join(unlisted.dir, sharefs.StageListFile), []byte("{\"v\":1,\"run\":\"0123456789abcdef0123456789abcdef\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vol, sweep := unlisted.openBooted(t)
	if sweep.listLater {
		t.Fatal("a boot used the list of another run")
	}
	if n := vol.FS.OpenPublishes("alice"); n != 2 {
		t.Fatalf("a boot without the list counted %d open publishes for alice, want 2", n)
	}
}

// A commit renames the staged part, then writes the row. A process that
// stops between the two leaves a pending row and a file under files/, and
// one that stops after the row leaves it in the write-ahead log alone. The
// restart that skips the check and the one that runs it end in the same
// state: the stalled sweep gives up the pending row with the file it names,
// the row in the log is read back with its bytes, and files/ holds nothing
// a committed row does not name.
func TestACommitCutShortEndsTheSameWhicheverBootFollows(t *testing.T) {
	const body = "bytes"
	for _, c := range []struct {
		stopped string
		row     bool // the commit's row was written
		want    string
	}{
		{"renamed, the row not written", false, "rows: kept=committed; files: kept"},
		{"the row written, the log not checkpointed", true, "rows: cut=committed kept=committed; files: cut kept"},
	} {
		t.Run(c.stopped, func(t *testing.T) {
			var ends []string
			for _, restart := range []struct {
				name    string
				checked bool
			}{{"the process alone stopped", false}, {"the machine went down", true}} {
				v := newBootRecordVolume(t)
				vol, _ := v.openBooted(t)
				sh, err := vol.DB.CreateShare(metadb.CreateOptions{Owner: "alice", Name: "cut short",
					Files: []metadb.PendingFile{{Path: "kept", Size: int64(len(body))}, {Path: "cut", Size: int64(len(body))}}})
				if err != nil {
					t.Fatal(err)
				}
				for _, rel := range []string{"kept", "cut"} {
					if _, err := vol.FS.Write(sh.ID, rel, strings.NewReader(body)); err != nil {
						t.Fatal(err)
					}
					done, err := vol.FS.Commit(sh.ID, rel, int64(len(body)), nil)
					if err != nil {
						t.Fatal(err)
					}
					if rel == "cut" && !c.row {
						break
					}
					if _, err := vol.DB.CommitFile(metadb.CommitInput{ShareID: sh.ID, Path: rel, Size: done.Size, SHA256: done.SHA256, Mime: done.Mime}); err != nil {
						t.Fatal(err)
					}
				}
				if fi, err := os.Stat(filepath.Join(v.dir, "hyperdrop.db-wal")); err != nil || fi.Size() == 0 {
					t.Fatalf("%s: the write-ahead log holds nothing to replay: %v", restart.name, err)
				}
				// The process ends here: nothing is closed.
				vol.DB.StopWithoutClosing()
				if restart.checked {
					v.machineWentDown(t)
				}
				vol, sweep := v.openBooted(t)
				if st := vol.DB.OpenStats(); st.Checked != restart.checked {
					t.Fatalf("%s: OpenStats = %+v, want checked: %t", restart.name, st, restart.checked)
				}
				sweepAll(t, vol, sweep)
				late := time.Now().Add(2 * sharefs.DefaultAbandonedUpload)
				res := (&housekeep.Pass{DB: vol.DB, FS: vol.FS, Now: func() time.Time { return late }}).Run(context.Background())
				if res.StalledErr != nil {
					t.Fatalf("%s: the stalled sweep: %v", restart.name, res.StalledErr)
				}
				got, err := vol.DB.Share(sh.ID)
				if err != nil {
					t.Fatal(err)
				}
				var rows, files []string
				for _, f := range got.Files {
					state := "committed"
					if f.Pending {
						state = "pending"
					}
					rows = append(rows, f.Path+"="+state)
				}
				ents, err := os.ReadDir(filepath.Join(v.dir, "shares", sh.ID, "files"))
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range ents {
					data, err := os.ReadFile(filepath.Join(v.dir, "shares", sh.ID, "files", e.Name()))
					if err != nil || string(data) != body {
						t.Fatalf("%s: %s holds %q, %v", restart.name, e.Name(), data, err)
					}
					files = append(files, e.Name())
				}
				slices.Sort(rows)
				slices.Sort(files)
				end := "rows: " + strings.Join(rows, " ") + "; files: " + strings.Join(files, " ")
				if end != c.want {
					t.Fatalf("%s: the volume ends as %q, want %q", restart.name, end, c.want)
				}
				ends = append(ends, end)
			}
			if ends[0] != ends[1] {
				t.Fatalf("the two restarts end apart: %q and %q", ends[0], ends[1])
			}
		})
	}
}

// A server stopped while an upload replaces a file serves, from its next
// start, the bytes the row names, whichever boot follows: the earlier ones
// when the row was not written, the new ones when it was.
func TestAReplacementCutShortIsSettledBeforeTheListener(t *testing.T) {
	for _, written := range []bool{false, true} {
		for _, machine := range []bool{false, true} {
			t.Run(fmt.Sprintf("row written %t, machine down %t", written, machine), func(t *testing.T) {
				v := newBootRecordVolume(t)
				vol, _ := v.openBooted(t)
				sh, err := vol.DB.CreateShare(metadb.CreateOptions{Owner: "alice", Name: "cut short"})
				if err != nil {
					t.Fatal(err)
				}
				commit := func(body string, stop bool) {
					if _, err := vol.FS.Write(sh.ID, "a.txt", strings.NewReader(body)); err != nil {
						t.Fatal(err)
					}
					_, err := vol.FS.Commit(sh.ID, "a.txt", int64(len(body)), func(c sharefs.Committed) error {
						if !stop || written {
							if _, err := vol.DB.CommitFile(metadb.CommitInput{ShareID: sh.ID, Path: "a.txt", Size: c.Size, SHA256: c.SHA256, Mime: c.Mime}); err != nil {
								return err
							}
						}
						if stop {
							panic("the process ends here")
						}
						return nil
					})
					if err != nil {
						t.Fatal(err)
					}
				}
				commit("first", false)
				func() {
					defer func() { _ = recover() }()
					commit("other", true)
				}()
				vol.DB.StopWithoutClosing()
				if machine {
					v.machineWentDown(t)
				}
				vol, sweep := v.openBooted(t)
				check := func(when string) {
					t.Helper()
					row, err := vol.DB.File(sh.ID, "a.txt")
					if err != nil {
						t.Fatal(err)
					}
					want := "first"
					if written {
						want = "other"
					}
					data, err := os.ReadFile(filepath.Join(v.dir, "shares", sh.ID, "files", "a.txt"))
					sum := sha256.Sum256(data)
					if err != nil || string(data) != want || hex.EncodeToString(sum[:]) != row.SHA256 {
						t.Errorf("%s: a.txt holds %q, %v; its row names %s", when, data, err, row.SHA256)
					}
				}
				check("before the listener")
				sweepAll(t, vol, sweep)
				check("after the sweep")
			})
		}
	}
}

// A second server started on the data directory of one that serves takes
// neither its record on trust nor its stage list for its own, and leaves
// none: once both have stopped, the next start visits every share and
// finds the publish the first one opened after the second one's visit.
func TestAfterTwoServersOnOneDirectoryTheNextStartVisitsEveryShare(t *testing.T) {
	v := newBootRecordVolume(t)
	first, _ := v.openBooted(t)
	list := filepath.Join(v.dir, sharefs.StageListFile)
	kept, err := os.ReadFile(list)
	if err != nil {
		t.Fatal(err)
	}
	second, sweep := v.openBooted(t)
	if st := second.DB.OpenStats(); st.Exclusive || !st.Checked || sweep.listLater {
		t.Fatalf("the second server's OpenStats = %+v, list later %v: want every share visited without the lock", st, sweep.listLater)
	}
	if now, err := os.ReadFile(list); err != nil || string(now) != string(kept) {
		t.Fatalf("the second server replaced the first one's stage list: %q, %v, was %q", now, err, kept)
	}
	if err := first.FS.OpenStage(v.parted, shareid.NewPublishID(), "alice", "alice"); err != nil {
		t.Fatal(err)
	}
	// Both processes end here: nothing is closed.
	first.DB.StopWithoutClosing()
	second.DB.StopWithoutClosing()
	third, sweep := v.openBooted(t)
	if st := third.DB.OpenStats(); !st.Exclusive || !st.Checked || st.PriorRun != "" || sweep.listLater {
		t.Fatalf("the next start's OpenStats = %+v, list later %v: want the file checked and every share visited", st, sweep.listLater)
	}
	if n := third.FS.OpenPublishes("alice"); n != 2 {
		t.Fatalf("alice has %d open publishes, want the recorded one and the first server's later one", n)
	}
}

// A copy of the data directory's files taken while the server ran holds an
// open record, a database and a stage list of one run, the list older than
// a publish opened since. Put back file by file while the machine stays up,
// it is in other inodes than the record names: the start checks the file
// and visits every share, and finds the later publish.
func TestAVolumePutBackFromACopyIsCheckedAndVisitedWhole(t *testing.T) {
	v := newBootRecordVolume(t)
	vol, _ := v.openBooted(t)
	names := []string{metadb.CleanCloseFile, "hyperdrop.db", "hyperdrop.db-wal", sharefs.StageListFile}
	copied := map[string][]byte{}
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(v.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		copied[name] = data
	}
	if err := vol.FS.OpenStage(v.parted, shareid.NewPublishID(), "alice", "alice"); err != nil {
		t.Fatal(err)
	}
	// The process ends here: nothing is closed.
	vol.DB.StopWithoutClosing()
	os.Remove(filepath.Join(v.dir, "hyperdrop.db-shm"))
	for _, name := range names {
		path := filepath.Join(v.dir, name)
		if err := os.WriteFile(path+".restored", copied[name], 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".restored", path); err != nil {
			t.Fatal(err)
		}
	}
	vol, sweep := v.openBooted(t)
	if st := vol.DB.OpenStats(); !st.Checked || st.PriorRun != "" || sweep.listLater {
		t.Fatalf("OpenStats = %+v, list later %v: want the file checked and every share visited", st, sweep.listLater)
	}
	if n := vol.FS.OpenPublishes("alice"); n != 2 {
		t.Fatalf("alice has %d open publishes, want the recorded one and the one opened after the copy", n)
	}
}
