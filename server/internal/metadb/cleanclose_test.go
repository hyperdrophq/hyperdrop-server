package metadb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/shareid"
)

// cleanVolume is a volume a serving open filled and CloseClean closed: an
// account, a share of 200 more beside it so the file has pages to damage,
// and one file row whose fold_key a writer outside the store left stale,
// which only rekeyFolds puts right.
type cleanVolume struct {
	dir, shareID, path string
}

func writeCleanVolume(t *testing.T) cleanVolume {
	t.Helper()
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "alice")
	sh := mustShare(t, db, CreateOptions{Name: "s", Owner: "alice", Files: []PendingFile{{Path: "Docs/Report.pdf", Size: 1}}})
	for i := range 200 {
		seedShare(t, db, fmt.Sprintf("s%05d", i), "alice")
	}
	if _, err := db.w.Exec(`UPDATE files SET fold_key = 'stale' WHERE share_id = ? AND path = ?`, sh.ID, "Docs/Report.pdf"); err != nil {
		t.Fatal(err)
	}
	recorded, err := db.CloseClean(nil)
	if err != nil || !recorded {
		t.Fatalf("CloseClean = %v, %v, want a record", recorded, err)
	}
	return cleanVolume{dir: dir, shareID: sh.ID, path: "Docs/Report.pdf"}
}

// foldKeyOf answers the fold_key the row of v's file holds.
func (v cleanVolume) foldKeyOf(t *testing.T, db *DB) string {
	t.Helper()
	var k string
	if err := db.r.QueryRow(`SELECT fold_key FROM files WHERE share_id = ? AND path = ?`, v.shareID, v.path).Scan(&k); err != nil {
		t.Fatal(err)
	}
	return k
}

func (v cleanVolume) file() string   { return filepath.Join(v.dir, FileName) }
func (v cleanVolume) record() string { return filepath.Join(v.dir, CleanCloseFile) }

// keepMtime runs damage on the database file and puts its modification
// time back, the shape bit rot or a tamperer that preserves it leaves.
func (v cleanVolume) keepMtime(t *testing.T, damage func()) {
	t.Helper()
	fi, err := os.Stat(v.file())
	if err != nil {
		t.Fatal(err)
	}
	damage()
	if err := os.Chtimes(v.file(), fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
}

func TestACleanCloseSkipsTheCheckAndTheRepairs(t *testing.T) {
	v := writeCleanVolume(t)
	var rec struct {
		Generation int    `json:"generation"`
		KeyTables  string `json:"keyTables"`
		Size       int64  `json:"size"`
		MtimeNs    int64  `json:"mtimeNs"`
		Inode      uint64 `json:"inode"`
	}
	data, err := os.ReadFile(v.record())
	if err != nil || json.Unmarshal(data, &rec) != nil {
		t.Fatalf("record %s: %v", data, err)
	}
	fi, _ := os.Stat(v.file())
	if rec.Generation != RepairGeneration || rec.KeyTables == "" || rec.KeyTables != keyTables() || rec.Size != fi.Size() || rec.MtimeNs != fi.ModTime().UnixNano() || rec.Inode == 0 {
		t.Fatalf("record %s, file %d bytes at %d", data, fi.Size(), fi.ModTime().UnixNano())
	}

	db, err := Open(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := db.OpenStats()
	if !st.Trusted || st.Checked || st.Distrust != "" || st.Size != fi.Size() {
		t.Fatalf("OpenStats = %+v, want trusted and not checked", st)
	}
	if st.Names != 0 || st.Folds != 0 || st.Seal != 0 {
		t.Fatalf("OpenStats = %+v, want no repair run", st)
	}
	if got := v.foldKeyOf(t, db); got != "stale" {
		t.Fatalf("fold_key = %q, want the stale key a skipped rekeyFolds leaves", got)
	}
	if rec := readRecord(t, v.dir); rec.Open == nil || rec.Size != 0 {
		t.Fatalf("record %+v after the open, want the open's own in the clean close's place", rec)
	}
}

func TestEachInvalidatorForcesTheFullOpen(t *testing.T) {
	for _, c := range []struct {
		name, distrust string
		change         func(t *testing.T, v cleanVolume)
	}{
		{"size", "size differs", func(t *testing.T, v cleanVolume) {
			v.keepMtime(t, func() {
				fi, _ := os.Stat(v.file())
				if err := os.Truncate(v.file(), fi.Size()+4096); err != nil {
					t.Fatal(err)
				}
			})
		}},
		{"mtime", "modification time differs", func(t *testing.T, v cleanVolume) {
			fi, _ := os.Stat(v.file())
			moved := fi.ModTime().Add(time.Nanosecond)
			if err := os.Chtimes(v.file(), moved, moved); err != nil {
				t.Fatal(err)
			}
		}},
		{"wal", "-wal present", func(t *testing.T, v cleanVolume) {
			if err := os.WriteFile(v.file()+"-wal", nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"check owed", "a check is owed", func(t *testing.T, v cleanVolume) {
			if err := os.WriteFile(filepath.Join(v.dir, CheckOwedFile), []byte(`{"at":"2026-09-19T12:00:00Z","reason":"test"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"missing", "no record", func(t *testing.T, v cleanVolume) {
			if err := os.Remove(v.record()); err != nil {
				t.Fatal(err)
			}
		}},
		{"garbage", "record unreadable", func(t *testing.T, v cleanVolume) {
			if err := os.WriteFile(v.record(), []byte("not a record"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"inode", "inode differs", func(t *testing.T, v cleanVolume) {
			v.keepMtime(t, func() {
				in, err := os.Open(v.file())
				if err != nil {
					t.Fatal(err)
				}
				defer in.Close()
				out, err := os.OpenFile(v.file()+".copy", os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := io.Copy(out, in); err != nil {
					t.Fatal(err)
				}
				if err := out.Close(); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(v.file()+".copy", v.file()); err != nil {
					t.Fatal(err)
				}
			})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := writeCleanVolume(t)
			c.change(t, v)
			db, err := Open(v.dir)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			st := db.OpenStats()
			if st.Trusted || !st.Checked || st.Distrust != c.distrust {
				t.Fatalf("OpenStats = %+v, want checked for %q", st, c.distrust)
			}
			if got := v.foldKeyOf(t, db); got != shareid.FoldPath(v.path) {
				t.Fatalf("fold_key = %q, want rekeyFolds' %q", got, shareid.FoldPath(v.path))
			}
			if rec := readRecord(t, v.dir); rec.Open == nil || rec.Size != 0 {
				t.Fatalf("record %+v after the open, want the open's own in the clean close's place", rec)
			}
			if _, err := os.Stat(filepath.Join(v.dir, CheckOwedFile)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the passing check left %s: %v", CheckOwedFile, err)
			}
		})
	}
}

// A build that cannot name its key tables (no build info, or no version for
// golang.org/x/text) records none and trusts no record's keys, its own
// included: a file a clean close left is not checked, and the names and
// fold keys are keyed again.
func TestUnknownKeyTablesAreNeverTrusted(t *testing.T) {
	known := keyTables
	t.Cleanup(func() { keyTables = known })
	keyTables = func() string { return "" }
	v := writeCleanVolume(t)
	db, err := Open(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if st := db.OpenStats(); st.Trusted || st.Checked || st.Skipped != skipCleanClose || st.Distrust != distrustKeyTables {
		t.Fatalf("OpenStats = %+v, want the check alone skipped for %q", st, distrustKeyTables)
	}
	if got := v.foldKeyOf(t, db); got != shareid.FoldPath(v.path) {
		t.Fatalf("fold_key = %q, want rekeyFolds' %q", got, shareid.FoldPath(v.path))
	}
}

// A process that ends without closing (a crash, SIGKILL) leaves the record
// of its open, never a clean close's: the open took that one, and only a
// clean close writes another.
func TestACrashLeavesOnlyTheOpenRecord(t *testing.T) {
	v := writeCleanVolume(t)
	abandoned, err := Open(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer abandoned.Close()
	if !abandoned.OpenStats().Trusted {
		t.Fatalf("OpenStats = %+v, want trusted", abandoned.OpenStats())
	}
	seedShare(t, abandoned, "crashed", "alice")
	if rec := readRecord(t, v.dir); rec.Open == nil || rec.Size != 0 || rec.Volume != nil {
		t.Fatalf("record %+v while the database is open, want the open record alone", rec)
	}

	abandoned.StopWithoutClosing()
	db, err := Open(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if st := db.OpenStats(); st.Trusted || st.Volume != nil {
		t.Fatalf("OpenStats = %+v, want no clean close trusted", st)
	}
}

// Damage that reaches the file while the server is stopped, with the
// modification time kept, passes the record: the daily copy's check finds
// it, and the start after that checks and restores the older good copy.
func TestDamageWhileStoppedIsCaughtByTheDailyCheck(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	seedUser(t, db, "admin")
	for i := range 200 {
		seedShare(t, db, fmt.Sprintf("s%05d", i), "admin")
	}
	bdir := filepath.Join(dir, "backups")
	good, err := Backup(context.Background(), db, bdir, at)
	if err != nil {
		t.Fatal(err)
	}
	if recorded, err := db.CloseClean(nil); err != nil || !recorded {
		t.Fatalf("CloseClean = %v, %v", recorded, err)
	}
	v := cleanVolume{dir: dir}
	v.keepMtime(t, func() { corruptLastPage(t, v.file()) })

	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st := db.OpenStats(); !st.Trusted || st.Checked {
		t.Fatalf("OpenStats = %+v, want the damaged file trusted", st)
	}
	if _, err := Backup(context.Background(), db, bdir, at.Add(48*time.Hour)); !errors.Is(err, ErrCopyDamaged) {
		t.Fatalf("Backup = %v, want ErrCopyDamaged", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := db.OpenStats()
	if st.Trusted || !st.Checked || st.Recovered != good {
		t.Fatalf("OpenStats = %+v, want checked and restored from %s", st, good)
	}
	if rec, ok := ReadRecovered(dir); !ok || rec.Backup != good {
		t.Fatalf("%s = %+v, %v, want the restore from %s", RecoveredMarker, rec, ok, good)
	}
}

// Damage the trusted open itself meets is checked in the same open: the
// file is checked after all and the newest good copy restored.
func TestATrustedOpenThatMeetsCorruptionChecksAfterAll(t *testing.T) {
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
	if recorded, err := db.CloseClean(nil); err != nil || !recorded {
		t.Fatalf("CloseClean = %v, %v", recorded, err)
	}
	v := cleanVolume{dir: dir}
	v.keepMtime(t, func() { corruptSchemaTree(t, v.file()) })

	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := db.OpenStats()
	if st.Trusted || !st.Checked || st.Recovered != good || st.Distrust != distrustDamaged {
		t.Fatalf("OpenStats = %+v, want checked after all and restored from %s", st, good)
	}
	if !hasShare(t, db, "s1s1") {
		t.Fatal("the restored copy lacks the share")
	}
}

// A close that leaves the write-ahead log (a connection still open) writes
// no clean-close record: the open's own stays.
func TestACloseUnderAnOpenConnectionWritesNoRecord(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	seedUser(t, db, "admin")
	other, err := OpenAsIs(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if recorded, err := db.CloseClean(nil); err != nil || recorded {
		t.Fatalf("CloseClean = %v, %v, want no record", recorded, err)
	}
	if rec := readRecord(t, dir); rec.Open == nil || rec.Size != 0 {
		t.Fatalf("record %+v beside an open connection, want the open record", rec)
	}
}

// RepairGeneration's list names every call repair makes, besides asking
// whether a repair is owed (owed, whose arguments are the same names) and
// the steps' timing (lap, time.Now, time.Since), and ensureSchema's serving
// branch for a database at SchemaVersion calls nothing but ensureAdditive
// (which a trusted open runs too), the run token's read and write and
// repair: a repair added in either owes the generation a raise, or a record an earlier build's
// close left would let the open skip it. The steps outside this package that
// a trusted boot skips (trustedBootSkips) are still called from the file the
// list names.
func TestTheRepairGenerationNamesEveryBootRepair(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "db.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	// callsIn lists the distinct calls under each node, in source order,
	// besides those of ignore, and the string arguments handed to owed.
	callsIn := func(nodes []ast.Stmt, ignore ...string) (calls, asked []string) {
		for _, stmt := range nodes {
			ast.Inspect(stmt, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				var name string
				switch fun := c.Fun.(type) {
				case *ast.Ident:
					name = fun.Name
				case *ast.SelectorExpr:
					if x, ok := fun.X.(*ast.Ident); ok {
						name = x.Name + "." + fun.Sel.Name
					}
				}
				if name == "owed" && len(c.Args) == 1 {
					if lit, ok := c.Args[0].(*ast.BasicLit); ok {
						if s := strings.Trim(lit.Value, `"`); !slices.Contains(asked, s) {
							asked = append(asked, s)
						}
					}
				}
				if !slices.Contains(ignore, name) && !slices.Contains(calls, name) {
					calls = append(calls, name)
				}
				return true
			})
		}
		return calls, asked
	}
	var branch *ast.CaseClause
	var repair *ast.FuncDecl
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok {
			return true
		}
		switch fn.Name.Name {
		case "repair":
			repair = fn
		case "ensureSchema":
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				cc, ok := n.(*ast.CaseClause)
				if !ok || len(cc.List) != 1 {
					return true
				}
				if b, ok := cc.List[0].(*ast.BinaryExpr); ok && b.Op == token.EQL {
					if x, ok := b.X.(*ast.Ident); ok && x.Name == "v" {
						if y, ok := b.Y.(*ast.Ident); ok && y.Name == "SchemaVersion" {
							branch = cc
						}
					}
				}
				return true
			})
		}
		return false
	})
	if branch == nil || repair == nil {
		t.Fatal("db.go has no ensureSchema case v == SchemaVersion, or no repair")
	}
	if calls, _ := callsIn(branch.Body, "ensureAdditive", "time.Now", "time.Since", "heldRun", "setMeta"); !slices.Equal(calls, []string{"db.repair"}) {
		t.Fatalf("ensureSchema's serving branch calls %s besides the additive step and the run token: a boot repair belongs in repair, under RepairGeneration",
			strings.Join(calls, ", "))
	}
	calls, asked := callsIn(repair.Body.List, "owed", "lap", "time.Now", "time.Since")
	var skips []string
	for _, s := range trustedBootSkips {
		skips = append(skips, s.call+" ("+s.file+")")
	}
	if !slices.Equal(calls, bootRepairs[:]) || !slices.Equal(asked, bootRepairs[:]) {
		t.Fatalf("repair calls %s and asks whether %s are owed, RepairGeneration %d lists %s: raise RepairGeneration and list it "+
			"(a trusted boot also skips %s, so a change to what it judges, the sealed-password scheme, raises it too)",
			strings.Join(calls, ", "), strings.Join(asked, ", "), RepairGeneration, strings.Join(bootRepairs[:], ", "), strings.Join(skips, ", "))
	}
	// Each step outside this package that a trusted boot skips is still
	// called where the list says.
	for _, s := range trustedBootSkips {
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "..", s.file), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		pkg, fn, _ := strings.Cut(s.call, ".")
		found := false
		ast.Inspect(f, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == fn {
					if x, ok := sel.X.(*ast.Ident); ok && x.Name == pkg {
						found = true
					}
				}
			}
			return !found
		})
		if !found {
			t.Fatalf("%s no longer calls %s, which RepairGeneration %d names as a step a trusted boot skips: "+
				"update trustedBootSkips, and raise RepairGeneration when the boot gains or changes a repair",
				s.file, s.call, RepairGeneration)
		}
	}
}

// The share store's part of the record reaches the next open only when the
// record is trusted, and once: the open takes the record.
func TestTheVolumeRecordRidesATrustedClose(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "alice")
	volume := json.RawMessage(`{"v":1,"stageShares":["abcdefghjk"]}`)
	if recorded, err := db.CloseClean(volume); err != nil || !recorded {
		t.Fatalf("CloseClean = %v, %v, want a record", recorded, err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st := db.OpenStats(); !st.Trusted || string(st.Volume) != string(volume) {
		t.Fatalf("OpenStats = %+v, want the record trusted with its volume", st)
	}
	mustUser(t, db, "bob")
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if st := db.OpenStats(); st.Trusted || st.Volume != nil {
		t.Fatalf("OpenStats = %+v, want no record and no volume after a close that wrote none", st)
	}
}

// A record the file no longer matches hands no volume on, whatever it says.
func TestAnUntrustedRecordHandsNoVolume(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "alice")
	if recorded, err := db.CloseClean(json.RawMessage(`{"v":1}`)); err != nil || !recorded {
		t.Fatalf("CloseClean = %v, %v, want a record", recorded, err)
	}
	other, err := OpenAsIs(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustUser(t, other, "bob")
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if st := db.OpenStats(); st.Trusted || st.Volume != nil {
		t.Fatalf("OpenStats = %+v, want the record distrusted and no volume", st)
	}
}
