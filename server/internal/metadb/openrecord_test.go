package metadb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"hyperdrop/server/internal/shareid"
)

// readRecord answers the record the data directory holds.
func readRecord(t *testing.T, dir string) cleanClose {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, CleanCloseFile))
	if err != nil {
		t.Fatal(err)
	}
	var rec cleanClose
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatalf("record %s: %v", data, err)
	}
	return rec
}

// editRecord rewrites the record in place, numbers kept exact.
func editRecord(t *testing.T, dir string, edit func(rec map[string]any)) {
	t.Helper()
	path := filepath.Join(dir, CleanCloseFile)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&rec); err != nil {
		t.Fatal(err)
	}
	edit(rec)
	data, _ = json.Marshal(rec)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// runHeldBy answers the run token the database holds.
func runHeldBy(t *testing.T, db *DB) string {
	t.Helper()
	var v string
	if err := db.r.QueryRow(`SELECT value FROM meta WHERE key = ?`, openRunKey).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// crashedVolume is a volume a serving open filled and its process then left
// without closing: an account, 201 shares, one file row whose fold_key is
// stale (which only rekeyFolds puts right), a write-ahead log, a stage list
// the open record is bound to and the open record. The serving lock is let go as the kernel lets a dead process's
// go, and the handles stay open until the test ends, as its pages stay in
// the kernel.
func crashedVolume(t *testing.T) (v cleanVolume, run string) {
	t.Helper()
	v = writeCleanVolume(t)
	db, err := Open(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	seedShare(t, db, "crashed", "alice")
	list := filepath.Join(v.dir, "stage-shares")
	if err := os.WriteFile(list, []byte("the share store's list\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db.NoteStageList(list)
	db.StopWithoutClosing()
	return v, db.OpenStats().Run
}

// replaceWithCopy puts a copy of the file in its place under the same
// name, as a restore that writes files anew does: the same bytes in
// another inode.
func replaceWithCopy(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".copy", data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".copy", path); err != nil {
		t.Fatal(err)
	}
}

// asAnotherReleaseLeftIt removes the record, which is how a volume stands
// once a release that writes none, or one that stopped before writing its
// own, has served it: every serving open takes the record it finds.
func asAnotherReleaseLeftIt(t *testing.T, dir string) {
	t.Helper()
	if err := os.Remove(filepath.Join(dir, CleanCloseFile)); err != nil {
		t.Fatal(err)
	}
}

func stubBootID(t *testing.T, id string) {
	t.Helper()
	known := kernelBootID
	t.Cleanup(func() { kernelBootID = known })
	kernelBootID = func() string { return id }
}

func TestAServingOpenLeavesAnOpenRecord(t *testing.T) {
	stubBootID(t, "boot-a")
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec := readRecord(t, dir)
	st := db.OpenStats()
	if rec.Open == nil || len(rec.Open.Run) != 32 || rec.Open.Run != st.Run || rec.Open.Run != runHeldBy(t, db) ||
		rec.Open.Boot != "boot-a" || rec.Open.Strikes != 0 {
		t.Fatalf("record %+v open %+v, stats %+v: want this open's run, the kernel's boot id and no strike", rec, rec.Open, st)
	}
	if rec.Generation != RepairGeneration || rec.KeyTables != keyTables() || rec.Size != 0 || rec.MtimeNs != 0 || rec.Inode != 0 {
		t.Fatalf("record %+v: want this build's generation and tables and no file measured", rec)
	}
	if recorded, err := db.CloseClean(nil); err != nil || !recorded {
		t.Fatalf("CloseClean = %v, %v", recorded, err)
	}
	if rec := readRecord(t, dir); rec.Open != nil || rec.Size == 0 {
		t.Fatalf("record after a clean close %+v: want the file measured and no open part", rec)
	}
}

func TestAProcessCrashSkipsTheCheckAndTheRepairs(t *testing.T) {
	v, run := crashedVolume(t)
	db, err := Open(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := db.OpenStats()
	if st.Trusted || st.Checked || st.Skipped != skipProcessStop || st.PriorRun != run || st.Run == run || st.Volume != nil {
		t.Fatalf("OpenStats = %+v, want the check skipped for a process stop after run %s", st, run)
	}
	if st.Names != 0 || st.Folds != 0 || st.Seal != 0 {
		t.Fatalf("OpenStats = %+v, want no repair run", st)
	}
	if got := v.foldKeyOf(t, db); got != "stale" {
		t.Fatalf("fold_key = %q, want the stale key a skipped rekeyFolds leaves", got)
	}
	if !hasShare(t, db, "crashed") {
		t.Fatal("the share written before the crash is gone")
	}
	if rec := readRecord(t, v.dir); rec.Open == nil || rec.Open.Run != st.Run || rec.Open.Strikes != 1 || runHeldBy(t, db) != st.Run {
		t.Fatalf("record %+v open %+v: want this open's run and one strike", rec, rec.Open)
	}
}

// Every state in which the open cannot tell that only the process stopped
// checks the file before it serves it. The repairs run again unless the
// record still proves this build was the last to serve the volume.
func TestAnOpenThatCannotTellChecksTheFile(t *testing.T) {
	for _, c := range []struct {
		name, distrust string
		repairs        bool
		change         func(t *testing.T, v cleanVolume)
	}{
		{"no kernel boot id", distrustNoBootID, false, func(t *testing.T, v cleanVolume) { stubBootID(t, "") }},
		{"the record names no boot id", distrustNoBootID, false, func(t *testing.T, v cleanVolume) {
			editRecord(t, v.dir, func(rec map[string]any) { rec["open"].(map[string]any)["boot"] = "" })
		}},
		{"another kernel boot", distrustRestarted, false, func(t *testing.T, v cleanVolume) { stubBootID(t, "another boot") }},
		{"another device", distrustDevice, false, func(t *testing.T, v cleanVolume) {
			editRecord(t, v.dir, func(rec map[string]any) { rec["open"].(map[string]any)["dev"] = 1 })
		}},
		{"a check is owed", "a check is owed", false, func(t *testing.T, v cleanVolume) {
			if err := os.WriteFile(filepath.Join(v.dir, CheckOwedFile), []byte(`{"at":"2026-09-19T12:00:00Z","reason":"test"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"strikes", fmt.Sprintf("%d stops in a row without a clean close", strikeLimit), false, func(t *testing.T, v cleanVolume) {
			editRecord(t, v.dir, func(rec map[string]any) { rec["open"].(map[string]any)["strikes"] = strikeLimit - 1 })
		}},
		{"another run in the record", distrustOtherDatabase, true, func(t *testing.T, v cleanVolume) {
			editRecord(t, v.dir, func(rec map[string]any) { rec["open"].(map[string]any)["run"] = "0123456789abcdef0123456789abcdef" })
		}},
		{"no run in the record", "record unreadable", true, func(t *testing.T, v cleanVolume) {
			editRecord(t, v.dir, func(rec map[string]any) { rec["open"].(map[string]any)["run"] = "" })
		}},
		{"another run in the database", distrustOtherDatabase, true, func(t *testing.T, v cleanVolume) {
			other, err := OpenAsIs(v.dir)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			if _, err := other.w.Exec(`UPDATE meta SET value = 'a restored file' WHERE key = ?`, openRunKey); err != nil {
				t.Fatal(err)
			}
		}},
		{"the database file put back from a copy", distrustReplaced, true, func(t *testing.T, v cleanVolume) {
			replaceWithCopy(t, v.file())
		}},
		{"the record names no database file", distrustReplaced, true, func(t *testing.T, v cleanVolume) {
			editRecord(t, v.dir, func(rec map[string]any) { delete(rec["open"].(map[string]any), "ino") })
		}},
		{"the stage list put back from a copy", distrustListReplaced, true, func(t *testing.T, v cleanVolume) {
			replaceWithCopy(t, filepath.Join(v.dir, "stage-shares"))
		}},
		{"the stage list gone", distrustListReplaced, true, func(t *testing.T, v cleanVolume) {
			if err := os.Remove(filepath.Join(v.dir, "stage-shares")); err != nil {
				t.Fatal(err)
			}
		}},
		{"generation", fmt.Sprintf("generation 1, this build repairs to %d", RepairGeneration), true, func(t *testing.T, v cleanVolume) {
			editRecord(t, v.dir, func(rec map[string]any) { rec["generation"] = 1 })
		}},
		{"key tables", distrustKeyTables, true, func(t *testing.T, v cleanVolume) {
			editRecord(t, v.dir, func(rec map[string]any) { rec["keyTables"] = "unicode 15.0.0, golang.org/x/text v0.21.0" })
		}},
		{"unknown key tables", distrustKeyTables, true, func(t *testing.T, v cleanVolume) {
			known := keyTables
			t.Cleanup(func() { keyTables = known })
			keyTables = func() string { return "" }
		}},
		{"garbage", "record unreadable", true, func(t *testing.T, v cleanVolume) {
			if err := os.WriteFile(v.record(), []byte("not a record"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"missing", "no record", true, func(t *testing.T, v cleanVolume) {
			if err := os.Remove(v.record()); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			v, _ := crashedVolume(t)
			c.change(t, v)
			db, err := Open(v.dir)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			st := db.OpenStats()
			if st.Trusted || !st.Checked || st.Skipped != "" || st.Distrust != c.distrust || st.PriorRun != "" {
				t.Fatalf("OpenStats = %+v, want checked for %q", st, c.distrust)
			}
			want := "stale"
			if c.repairs {
				want = shareid.FoldPath(v.path)
			}
			if got := v.foldKeyOf(t, db); got != want {
				t.Fatalf("fold_key = %q, want %q (repairs run: %t)", got, want, c.repairs)
			}
			if !hasShare(t, db, "crashed") {
				t.Fatal("the share written before the crash is gone")
			}
			if rec := readRecord(t, v.dir); rec.Open == nil || rec.Open.Strikes != 0 || rec.Open.Run != st.Run {
				t.Fatalf("record %+v open %+v: want this open's run and the strikes cleared by the check", rec, rec.Open)
			}
		})
	}
}

// An open that stops at any point before its record is written leaves a
// volume the next open checks and repairs in full; one that stops after it
// was the last to serve, and only the process stopped.
func TestAnOpenCutShortLeavesNothingToTrust(t *testing.T) {
	stop := errors.New("the process stopped here")
	for _, c := range []struct {
		point  string
		crash  bool // the first open got as far as serving
		leaves string
	}{
		{"record taken", false, "no record"},
		{"schema settled", false, "no record"},
		{"record written", true, ""},
	} {
		t.Run(c.point, func(t *testing.T) {
			v, _ := crashedVolume(t)
			t.Cleanup(func() { openSeam = func(string) error { return nil } })
			openSeam = func(point string) error {
				if point == c.point {
					return stop
				}
				return nil
			}
			if _, err := Open(v.dir); !errors.Is(err, stop) {
				t.Fatalf("Open = %v, want it stopped at %q", err, c.point)
			}
			openSeam = func(string) error { return nil }
			db, err := Open(v.dir)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			st := db.OpenStats()
			if c.crash {
				if st.Checked || st.Skipped != skipProcessStop {
					t.Fatalf("OpenStats = %+v, want the check skipped after an open that wrote its record", st)
				}
				return
			}
			if !st.Checked || st.Distrust != c.leaves || st.PriorRun != "" {
				t.Fatalf("OpenStats = %+v, want checked for %q", st, c.leaves)
			}
			if got := v.foldKeyOf(t, db); got != shareid.FoldPath(v.path) {
				t.Fatalf("fold_key = %q, want rekeyFolds' %q", got, shareid.FoldPath(v.path))
			}
		})
	}
}

// The third stop in a row without a clean close checks the file, and the
// check clears the count.
func TestTheThirdStopInARowChecksTheFile(t *testing.T) {
	v := writeCleanVolume(t)
	var checked []bool
	for range strikeLimit + 1 {
		db, err := Open(v.dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		seedShare(t, db, fmt.Sprintf("s9%04d", len(checked)), "alice")
		db.StopWithoutClosing()
		checked = append(checked, db.OpenStats().Checked)
	}
	// The first open trusts the clean close; then two process stops are
	// taken on trust and the third is checked.
	if want := []bool{false, false, false, true}; !slices.Equal(checked, want) {
		t.Fatalf("checked = %v, want %v", checked, want)
	}
	if rec := readRecord(t, v.dir); rec.Open == nil || rec.Open.Strikes != 0 {
		t.Fatalf("record open %+v: want the strikes cleared", rec.Open)
	}
}

// A file damaged under an open record that passes every test is checked
// once SQLite's own codes say so, and the newest good backup restored.
func TestAProcessStopOverADamagedFileChecksAfterAll(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	seedUser(t, db, "admin")
	seedShare(t, db, "s1s1", "admin")
	good, err := Backup(context.Background(), db, filepath.Join(dir, "backups"), at)
	if err != nil {
		t.Fatal(err)
	}
	// The process ends: its log is checkpointed by the close, its record stays.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	corruptSchemaTree(t, filepath.Join(dir, FileName))

	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := db.OpenStats()
	if !st.Checked || st.Recovered != good || st.Distrust != distrustDamaged || st.Skipped != "" || st.PriorRun != "" {
		t.Fatalf("OpenStats = %+v, want checked after all and restored from %s", st, good)
	}
	if !hasShare(t, db, "s1s1") {
		t.Fatal("the restored copy lacks the share")
	}
}

// A clean close by a build of other repairs or key tables left the file as
// its record measures it, so the file is not checked; the open owes only
// the repairs that build lacks.
func TestACleanCloseOfAnotherBuildSkipsOnlyTheCheck(t *testing.T) {
	feedRestarts := func(t *testing.T, db *DB) int {
		t.Helper()
		var n int
		if err := db.r.QueryRow(`SELECT count(*) FROM grant_changes WHERE grantee = '' AND kind = ?`, grantChangeReset).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// What a volume's feed holds before the open under test: a trusted
	// open adds no restart.
	base := func() int {
		v := writeCleanVolume(t)
		db, err := Open(v.dir)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if !db.OpenStats().Trusted {
			t.Fatalf("OpenStats = %+v, want trusted", db.OpenStats())
		}
		return feedRestarts(t, db)
	}()
	for _, c := range []struct {
		name, distrust string
		restarts       bool // the open also restarts the grantee feed
		edit           func(rec map[string]any)
	}{
		{"the first generation", fmt.Sprintf("generation 1, this build repairs to %d", RepairGeneration), true,
			func(rec map[string]any) { rec["generation"] = 1 }},
		{"the previous generation", fmt.Sprintf("generation 2, this build repairs to %d", RepairGeneration), false,
			func(rec map[string]any) { rec["generation"] = 2 }},
		{"a generation this build does not know", fmt.Sprintf("generation 0, this build repairs to %d", RepairGeneration), true,
			func(rec map[string]any) { rec["generation"] = 0 }},
		{"a later generation", fmt.Sprintf("generation %d, this build repairs to %d", RepairGeneration+1, RepairGeneration), true,
			func(rec map[string]any) { rec["generation"] = RepairGeneration + 1 }},
		{"the first generation, other key tables", fmt.Sprintf("generation 1, this build repairs to %d", RepairGeneration), true,
			func(rec map[string]any) {
				rec["generation"] = 1
				rec["keyTables"] = "unicode 15.0.0, golang.org/x/text v0.21.0"
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := writeCleanVolume(t)
			editRecord(t, v.dir, c.edit)
			db, err := Open(v.dir)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			st := db.OpenStats()
			if st.Trusted || st.Checked || st.Skipped != skipCleanClose || st.Distrust != c.distrust || st.PriorRun != "" || st.Volume != nil {
				t.Fatalf("OpenStats = %+v, want the check alone skipped for %q", st, c.distrust)
			}
			want := shareid.FoldPath(v.path)
			if got := v.foldKeyOf(t, db); got != want {
				t.Fatalf("fold_key = %q, want %q", got, want)
			}
			restarts := base
			if c.restarts {
				restarts++
			}
			if n := feedRestarts(t, db); n != restarts {
				t.Fatalf("the grantee feed holds %d restarts, want %d", n, restarts)
			}
		})
	}
	t.Run("key tables alone", func(t *testing.T) {
		v := writeCleanVolume(t)
		editRecord(t, v.dir, func(rec map[string]any) { rec["keyTables"] = "unicode 15.0.0, golang.org/x/text v0.21.0" })
		db, err := Open(v.dir)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		st := db.OpenStats()
		if st.Trusted || st.Checked || st.Skipped != skipCleanClose || st.Distrust != distrustKeyTables {
			t.Fatalf("OpenStats = %+v, want the check alone skipped", st)
		}
		if got := v.foldKeyOf(t, db); got != shareid.FoldPath(v.path) {
			t.Fatalf("fold_key = %q, want rekeyFolds' %q", got, shareid.FoldPath(v.path))
		}
		if n := feedRestarts(t, db); n != base {
			t.Fatalf("the grantee feed holds %d restarts, want %d: a build of this generation closed the file", n, base)
		}
	})
	t.Run("a file the record no longer measures", func(t *testing.T) {
		v := writeCleanVolume(t)
		editRecord(t, v.dir, func(rec map[string]any) { rec["generation"] = 1 })
		if err := os.WriteFile(v.file()+"-wal", nil, 0o600); err != nil {
			t.Fatal(err)
		}
		db, err := Open(v.dir)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if st := db.OpenStats(); !st.Checked || st.Skipped != "" {
			t.Fatalf("OpenStats = %+v, want checked", st)
		}
		if got := v.foldKeyOf(t, db); got != shareid.FoldPath(v.path) {
			t.Fatalf("fold_key = %q, want rekeyFolds' %q", got, shareid.FoldPath(v.path))
		}
	})
}

// generationLacks names, for every generation before this build's, repairs
// the serving open knows.
func TestEveryEarlierGenerationNamesWhatItLacks(t *testing.T) {
	for g := 1; g < RepairGeneration; g++ {
		lacks, ok := generationLacks[g]
		if !ok {
			t.Fatalf("generationLacks has no entry for generation %d: a clean close of that generation would owe every repair", g)
		}
		for _, r := range lacks {
			if !slices.Contains(bootRepairs[:], r) {
				t.Fatalf("generationLacks[%d] names %q, which is no boot repair (%v)", g, r, bootRepairs)
			}
		}
	}
	if _, ok := generationLacks[RepairGeneration]; ok {
		t.Fatalf("generationLacks lists this build's own generation %d", RepairGeneration)
	}
}

// shortServingWait makes an open that finds the serving lock held give up
// after d.
func shortServingWait(t *testing.T, d time.Duration) {
	known := servingLockWait
	t.Cleanup(func() { servingLockWait = known })
	servingLockWait = d
}

// A server that starts while another serves the data directory is refused
// before it touches anything there: the first server's record stands, and
// its own clean close is still the next start's to trust.
func TestASecondServerOnTheDirectoryIsRefused(t *testing.T) {
	shortServingWait(t, 50*time.Millisecond)
	v := writeCleanVolume(t)
	first, err := Open(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { first.Close() })
	record, err := os.ReadFile(v.record())
	if err != nil {
		t.Fatal(err)
	}
	second, err := Open(v.dir)
	if err == nil {
		second.Close()
	}
	if !errors.Is(err, ErrServing) {
		t.Fatalf("a second server's open = %v, want ErrServing", err)
	}
	if now, err := os.ReadFile(v.record()); err != nil || !bytes.Equal(now, record) {
		t.Fatalf("the first server's open record changed: %s, %v", now, err)
	}
	if recorded, err := first.CloseClean(nil); err != nil || !recorded {
		t.Fatalf("the first server's CloseClean = %v, %v, want a record", recorded, err)
	}
	next, err := Open(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if st := next.OpenStats(); !st.Trusted {
		t.Fatalf("the next start's OpenStats = %+v, want the clean close trusted", st)
	}
}

// A server started while the one it replaces is still stopping waits for it.
func TestAServerWaitsForTheOneItReplacesToStop(t *testing.T) {
	shortServingWait(t, 10*time.Second)
	v := writeCleanVolume(t)
	first, err := Open(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(300*time.Millisecond, func() { _, _ = first.CloseClean(nil) })
	next, err := Open(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if st := next.OpenStats(); !st.Exclusive || !st.Trusted {
		t.Fatalf("OpenStats = %+v, want the lock held and the clean close trusted", st)
	}
}

// A lock file that is there and cannot be opened may be held, so the open is
// refused rather than taken for a system without locks.
func TestALockFileThatCannotBeOpenedRefusesTheOpen(t *testing.T) {
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("a mode keeps no open out here")
	}
	v := writeCleanVolume(t)
	path := filepath.Join(v.dir, ServingLockFile)
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(path, 0o600) })
	if db, err := Open(v.dir); !errors.Is(err, os.ErrPermission) {
		if err == nil {
			db.Close()
		}
		t.Fatalf("Open = %v, want the lock file's error", err)
	}
}

// The operator subcommands open the database beside the serving process.
func TestAnOperatorOpensTheDatabaseBesideTheServer(t *testing.T) {
	shortServingWait(t, 0)
	v := writeCleanVolume(t)
	db, err := Open(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	op, err := OpenAsIs(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	op.Close()
}

// Where the serving lock cannot be had at all, an open leaves no open
// record and trusts none it finds, and a clean close is still trusted.
func TestWithoutAServingLockNoOpenRecordIsLeftOrTrusted(t *testing.T) {
	v, _ := crashedVolume(t)
	known := lockServing
	t.Cleanup(func() { lockServing = known })
	lockServing = func(string) (*os.File, lockState, error) { return nil, lockUnsupported, nil }
	db, err := Open(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	if st := db.OpenStats(); st.Exclusive || !st.Checked || st.Distrust != distrustNoLock {
		t.Fatalf("OpenStats = %+v, want checked for %q", st, distrustNoLock)
	}
	if _, err := os.Stat(v.record()); !os.IsNotExist(err) {
		t.Fatalf("an open without the lock left a record: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	v = writeCleanVolume(t)
	for range 2 {
		if db, err = Open(v.dir); err != nil {
			t.Fatal(err)
		}
		if recorded, err := db.CloseClean(nil); err != nil || !recorded {
			t.Fatalf("CloseClean = %v, %v, want a record", recorded, err)
		}
	}
	if st := db.OpenStats(); !st.Trusted || st.Checked {
		t.Fatalf("OpenStats after the clean close = %+v, want it trusted", st)
	}
}

// The open record names the database file and, once the share store has
// written its stage list, that file too; an open that does not hold the
// serving lock notes nothing.
func TestTheOpenRecordNamesTheFilesItIsBoundTo(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	inodeOf := func(path string) uint64 {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		inode, _ := fileIdentity(fi)
		return inode
	}
	if rec := readRecord(t, dir); rec.Open.Ino == 0 || rec.Open.Ino != inodeOf(filepath.Join(dir, FileName)) || rec.Open.List != nil {
		t.Fatalf("open record %+v: want the database file's inode and no list yet", rec.Open)
	}
	list := filepath.Join(dir, "stage-shares")
	if err := os.WriteFile(list, []byte("a list\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db.NoteStageList(list)
	rec := readRecord(t, dir)
	if rec.Open.List == nil || rec.Open.List.Name != "stage-shares" || rec.Open.List.Ino != inodeOf(list) || rec.Open.Run != db.OpenStats().Run {
		t.Fatalf("open record %+v, list %+v: want the list's name and inode beside this open's run", rec.Open, rec.Open.List)
	}
}

// On a filesystem another machine can mount, the serving lock proves
// nothing about that machine's servers: an open there leaves no open record
// and trusts none, checks after every stop without a clean close, and
// still stands in a second local server's way.
func TestOnANetworkFilesystemNoOpenRecordIsLeftOrTrusted(t *testing.T) {
	v, _ := crashedVolume(t)
	known := networkFS
	t.Cleanup(func() { networkFS = known })
	networkFS = func(string) bool { return true }
	db, err := Open(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if st := db.OpenStats(); st.Exclusive || !st.Checked || st.Distrust != distrustShared || st.PriorRun != "" {
		t.Fatalf("OpenStats = %+v, want checked for %q", st, distrustShared)
	}
	if _, err := os.Stat(v.record()); !os.IsNotExist(err) {
		t.Fatalf("an open on a network filesystem left a record: %v", err)
	}
	shortServingWait(t, 0)
	if second, err := Open(v.dir); !errors.Is(err, ErrServing) {
		if err == nil {
			second.Close()
		}
		t.Fatalf("a second local server's open = %v, want ErrServing", err)
	}
}

// The filesystems this build takes for local ones keep the fast restart.
func TestALocalDataDirectoryIsNotTakenForANetworkOne(t *testing.T) {
	if onNetworkFS(t.TempDir()) {
		t.Skip("the temporary directory is on a network filesystem")
	}
	if !onNetworkFS(filepath.Join(t.TempDir(), "missing")) {
		t.Fatal("a directory that cannot be asked was taken for a local one")
	}
}

// The filesystem asked is the one of what the server opens: a database
// file or a shares directory that is a link to a network mount makes the
// volume a network one, whatever the data directory itself is on.
func TestAVolumeWithAPartOnANetworkFilesystemIsANetworkOne(t *testing.T) {
	for _, part := range []string{FileName, "shares"} {
		t.Run(part, func(t *testing.T) {
			v, _ := crashedVolume(t)
			if err := os.MkdirAll(filepath.Join(v.dir, "shares"), 0o700); err != nil {
				t.Fatal(err)
			}
			known := networkFS
			t.Cleanup(func() { networkFS = known })
			networkFS = func(path string) bool { return path == filepath.Join(v.dir, part) }
			db, err := Open(v.dir)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if st := db.OpenStats(); st.Exclusive || !st.Checked || st.Distrust != distrustShared {
				t.Fatalf("OpenStats = %+v, want checked for %q", st, distrustShared)
			}
			if _, err := os.Stat(v.record()); !os.IsNotExist(err) {
				t.Fatalf("an open left a record: %v", err)
			}
		})
	}
}
