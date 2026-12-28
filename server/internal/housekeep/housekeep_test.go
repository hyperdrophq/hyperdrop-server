package housekeep

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/sharefs"
	"hyperdrop/server/internal/shareid"

	_ "modernc.org/sqlite"
)

type fixture struct {
	dir string
	db  *metadb.DB
	fs  *sharefs.FS
	now time.Time
}

func setup(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	fs, err := sharefs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("alice", "pw", metadb.RoleUser, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	return &fixture{dir: dir, db: db, fs: fs, now: time.Now()}
}

func (x *fixture) pass(at time.Time) Result {
	return (&Pass{DB: x.db, FS: x.fs, Now: func() time.Time { return at }}).Run(context.Background())
}

func (x *fixture) share(t *testing.T, o metadb.CreateOptions) metadb.Share {
	t.Helper()
	o.Owner = "alice"
	if o.Name == "" {
		o.Name = "d"
	}
	d, err := x.db.CreateShare(o)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (x *fixture) upload(t *testing.T, id, rel, body string) {
	t.Helper()
	if _, err := x.fs.Write(id, rel, strings.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	c, err := x.fs.Commit(id, rel, int64(len(body)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.db.CommitFile(metadb.CommitInput{ShareID: id, Path: rel, Size: c.Size, SHA256: c.SHA256, Mime: c.Mime}); err != nil {
		t.Fatal(err)
	}
}

func (x *fixture) shareDir(id string) string { return filepath.Join(x.dir, "shares", id) }

func gone(t *testing.T, x *fixture, id string) {
	t.Helper()
	if _, err := x.db.Share(id); err == nil {
		t.Fatalf("%s rows still there", id)
	}
	if _, err := os.Stat(x.shareDir(id)); err == nil {
		t.Fatalf("%s directory still there", id)
	}
}

func TestExpiredSharesLoseRowsThenDirectory(t *testing.T) {
	x := setup(t)
	soon := x.now.Add(time.Hour)
	d := x.share(t, metadb.CreateOptions{ExpiresAt: &soon})
	x.upload(t, d.ID, "a", "bytes")
	keep := x.share(t, metadb.CreateOptions{})
	x.upload(t, keep.ID, "a", "bytes")
	res := x.pass(x.now)
	if res.Expired != 0 || res.ExpiredErr != nil {
		t.Fatalf("not yet: %+v", res)
	}
	res = x.pass(x.now.Add(2 * time.Hour))
	if res.Expired != 1 || res.ExpiredErr != nil {
		t.Fatalf("expired: %+v", res)
	}
	gone(t, x, d.ID)
	if _, err := x.db.Share(keep.ID); err != nil {
		t.Fatal("an unexpired share was removed")
	}
	if len(res.Lines()) != 1 || !strings.Contains(res.Lines()[0], "expired") {
		t.Fatalf("Lines = %v", res.Lines())
	}
}

// Every expired share the pass removes is its own deletion in the journal,
// and the owner's counters drop by exactly what the removed shares held.
func TestEachExpiredShareJournalsItsOwnDeletion(t *testing.T) {
	x := setup(t)
	soon := x.now.Add(time.Hour)
	expired := map[string]bool{}
	for range 3 {
		d := x.share(t, metadb.CreateOptions{ExpiresAt: &soon})
		x.upload(t, d.ID, "a", "bytes")
		expired[d.ID] = true
	}
	keep := x.share(t, metadb.CreateOptions{})
	x.upload(t, keep.ID, "a", "kept!!")
	cursor, err := x.db.Cursor()
	if err != nil {
		t.Fatal(err)
	}
	if res := x.pass(x.now.Add(2 * time.Hour)); res.Expired != 3 || res.ExpiredErr != nil {
		t.Fatalf("expired %d, %v, want 3", res.Expired, res.ExpiredErr)
	}
	b, err := x.db.Since(cursor, "alice", 100)
	if err != nil || b.Reset || b.More {
		t.Fatalf("since: %+v, %v", b, err)
	}
	if len(b.Changes) != 3 {
		t.Fatalf("changes %+v, want one per removed share", b.Changes)
	}
	for _, c := range b.Changes {
		if !c.Deleted || !expired[c.ShareID] {
			t.Fatalf("change %+v, want the deletion of an expired share", c)
		}
		delete(expired, c.ShareID)
	}
	u, err := x.db.Usage("alice")
	if err != nil || u.Shares != 1 || u.Committed != 1 || u.Bytes != int64(len("kept!!")) {
		t.Fatalf("usage %+v, %v, want only the kept share", u, err)
	}
}

func TestTheExpiryStepTimesItsRowsAndItsDirectories(t *testing.T) {
	x := setup(t)
	soon := x.now.Add(time.Hour)
	for range 2 {
		d := x.share(t, metadb.CreateOptions{ExpiresAt: &soon})
		x.upload(t, d.ID, "a", "bytes")
	}
	res := x.pass(x.now.Add(2 * time.Hour))
	if res.Expired != 2 || res.ExpiryRows <= 0 || res.ExpiryDirs <= 0 {
		t.Fatalf("expired %d, rows %v, directories %v", res.Expired, res.ExpiryRows, res.ExpiryDirs)
	}
	var names []string
	for _, s := range res.Steps {
		names = append(names, s.Name)
	}
	i := slices.Index(names, "expiry")
	if i < 0 || len(names) < i+3 || names[i+1] != "expiry-rows" || names[i+2] != "expiry-dirs" {
		t.Fatalf("steps = %v, want expiry-rows and expiry-dirs right after expiry", names)
	}
	if res.Steps[i+1].Took != res.ExpiryRows || res.Steps[i+2].Took != res.ExpiryDirs {
		t.Fatalf("steps %+v do not carry the durations %v and %v", res.Steps[i:i+3], res.ExpiryRows, res.ExpiryDirs)
	}
}

func TestDueScheduledChangesAreApplied(t *testing.T) {
	x := setup(t)
	d := x.share(t, metadb.CreateOptions{})
	x.upload(t, d.ID, "a", "b")
	if _, err := x.db.Schedule(d.ID, metadb.Scheduled{Kind: metadb.ScheduledPassword, ApplyAt: x.now.Add(time.Hour), PasswordHash: "h"}); err != nil {
		t.Fatal(err)
	}
	if res := x.pass(x.now); res.Due != 0 {
		t.Fatalf("not due: %+v", res)
	}
	res := x.pass(x.now.Add(2 * time.Hour))
	if res.Due != 1 || res.DueErr != nil {
		t.Fatalf("due: %+v", res)
	}
	got, _ := x.db.Share(d.ID)
	if !got.HasPassword() || len(got.Scheduled) != 0 {
		t.Fatalf("after apply: %+v", got)
	}
}

func TestStalledUploadsLoseTheirPartsAndRows(t *testing.T) {
	x := setup(t)
	window := sharefs.DefaultAbandonedUpload
	d := x.share(t, metadb.CreateOptions{Files: []metadb.PendingFile{{Path: "dead", Size: 4}, {Path: "live", Size: 4}, {Path: "never", Size: 4}}})
	if _, err := x.fs.WriteRange(d.ID, "dead", strings.NewReader("ab"), sharefs.Range{Start: 0, End: 2}, 4, "s", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := x.fs.WriteRange(d.ID, "live", strings.NewReader("abc"), sharefs.Range{Start: 0, End: 3}, 4, "s", nil); err != nil {
		t.Fatal(err)
	}
	sizeBefore, _ := x.fs.PartSize(d.ID, "dead")
	// The part's own age is what decides, so the dead one is backdated. The
	// two staged bodies have different lengths, so backdatePart tells them
	// apart by size.
	old := time.Now().Add(-2 * window)
	backdatePart(t, x, d.ID, "dead", old)
	later := x.now.Add(2 * window)
	res := x.pass(later)
	if res.StalledErr != nil || res.StalledParts != 1 || res.StalledRows != 1 {
		t.Fatalf("stalled: %+v (dead part and row gone, live and never kept)", res)
	}
	got, err := x.db.Share(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	kept := map[string]bool{}
	for _, f := range got.Files {
		kept[f.Path] = true
	}
	if len(kept) != 2 || !kept["live"] || !kept["never"] {
		t.Fatalf("rows after sweep: %+v", got.Files)
	}
	if size, _ := x.fs.PartSize(d.ID, "live"); size != 3 {
		t.Fatal("the live part was discarded")
	}
	if size, _ := x.fs.PartSize(d.ID, "dead"); size != 0 || sizeBefore != 2 {
		t.Fatal("the dead part survived")
	}
	if res.Empty != 0 {
		t.Fatal("a share with a live upload is not empty")
	}
}

// A pending row can name a file that already landed under files/: the
// commit renamed the part and the row write never happened. The sweep that
// gives up on the row removes that file with it.
func TestAStalledRowLosesTheFileItNames(t *testing.T) {
	x := setup(t)
	window := sharefs.DefaultAbandonedUpload
	d := x.share(t, metadb.CreateOptions{Files: []metadb.PendingFile{{Path: "stray", Size: 5}}})
	// A committed file keeps the share off the empty sweep, so what the
	// stalled sweep did to the pending row stays readable on disk.
	x.upload(t, d.ID, "kept", "bytes")
	if _, err := x.fs.Write(d.ID, "stray", strings.NewReader("bytes")); err != nil {
		t.Fatal(err)
	}
	if _, err := x.fs.Commit(d.ID, "stray", 5, nil); err != nil {
		t.Fatal(err)
	}
	res := x.pass(x.now.Add(2 * window))
	if res.StalledErr != nil || res.StalledRows != 1 || res.StalledParts != 0 {
		t.Fatalf("stalled: %+v (the row and its file go, no part was staged)", res)
	}
	if _, err := os.Stat(filepath.Join(x.shareDir(d.ID), "files", "stray")); err == nil {
		t.Fatal("the file the pending row named survived the sweep")
	}
	if _, err := os.Stat(filepath.Join(x.shareDir(d.ID), "files", "kept")); err != nil {
		t.Fatalf("the committed file was removed: %v", err)
	}
	got, err := x.db.Share(d.ID)
	if err != nil || len(got.Files) != 1 || got.Files[0].Path != "kept" {
		t.Fatalf("rows after sweep: %+v, %v", got.Files, err)
	}
}

// A manifest row nothing was ever uploaded into is not a stalled upload:
// no part was staged and no file stands for it, its slug may already be in
// a link a client is holding, and expiry and the empty sweep own it.
func TestAManifestRowWithNothingStagedKeepsItsRowAndSlug(t *testing.T) {
	x := setup(t)
	d := x.share(t, metadb.CreateOptions{Files: []metadb.PendingFile{{Path: "later", Size: 4}}})
	// A committed file keeps the share off the empty sweep, so the pending
	// row is the only thing a pass could take.
	x.upload(t, d.ID, "kept", "bytes")
	before, err := x.db.Share(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	slug := ""
	for _, f := range before.Files {
		if f.Path == "later" {
			slug = f.Slug
		}
	}
	if slug == "" {
		t.Fatal("the declared row has no slug")
	}
	res := x.pass(x.now.Add(4 * time.Hour))
	if res.StalledErr != nil || res.StalledRows != 0 || res.StalledParts != 0 {
		t.Fatalf("stalled: %+v (nothing was ever staged for the row)", res)
	}
	got, err := x.db.Share(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range got.Files {
		if f.Path == "later" {
			found = f.Slug == slug && f.Pending
		}
	}
	if !found {
		t.Fatalf("the declared row lost its place: %+v", got.Files)
	}
	// Past DeclaredLifetime with still nothing staged, the row is an upload
	// that never came, and goes: the share stops promising a file that no
	// byte backs, and the account's file limit gets the place back.
	res = x.pass(x.now.Add(DeclaredLifetime + time.Hour))
	if res.StalledErr != nil || res.StalledRows != 1 || res.StalledParts != 0 {
		t.Fatalf("stalled past the lifetime: %+v, want the one row swept", res)
	}
	got, err = x.db.Share(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range got.Files {
		if f.Path == "later" {
			t.Fatalf("the declared row survived its lifetime: %+v", f)
		}
	}
	if len(got.Files) != 1 || got.Files[0].Path != "kept" {
		t.Fatalf("the committed file did not survive: %+v", got.Files)
	}
}

// A part no pending row leads to (its upload's row was withdrawn, or it is
// an overwrite of a committed file abandoned midway) is swept once nothing
// has written to it for the window, sidecars and all, where only the next
// boot would otherwise remove it. A fresh one is resume state and stays.
func TestAPartNoPendingRowLeadsToIsSweptPastTheWindow(t *testing.T) {
	x := setup(t)
	window := sharefs.DefaultAbandonedUpload
	d := x.share(t, metadb.CreateOptions{})
	x.upload(t, d.ID, "kept", "bytes")
	for rel, body := range map[string]string{"orphan": "ab", "kept": "abcd", "fresh": "abc"} {
		if _, err := x.fs.WriteRange(d.ID, rel, strings.NewReader(body), sharefs.Range{Start: 0, End: int64(len(body))}, 10, "session", nil); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * window)
	backdatePart(t, x, d.ID, "orphan", old)
	backdatePart(t, x, d.ID, "kept", old)
	res := x.pass(x.now)
	if res.StalledErr != nil || res.StalledParts != 2 || res.StalledRows != 0 {
		t.Fatalf("stalled: %+v (two rowless or committed-row parts, no pending row)", res)
	}
	for rel, want := range map[string]int64{"orphan": 0, "kept": 0, "fresh": 3} {
		if size, _ := x.fs.PartSize(d.ID, rel); size != want {
			t.Errorf("%s staged %d bytes after the sweep, want %d", rel, size, want)
		}
	}
	entries, err := os.ReadDir(filepath.Join(x.shareDir(d.ID), "parts"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), entries[0].Name()) {
			t.Errorf("%s survived its part (only the fresh part's files remain: %s)", e.Name(), entries[0].Name())
		}
	}
	if _, err := os.Stat(filepath.Join(x.shareDir(d.ID), "files", "kept")); err != nil {
		t.Fatalf("the committed file went with its abandoned overwrite: %v", err)
	}
}

// backdatePart sets rel's staged part mtime; the part's name is the hash of
// the relpath, which is the file layer's business, so the test finds it by
// asking the layer for rel's staged size and matching that size on disk.
func backdatePart(t *testing.T, x *fixture, id, rel string, to time.Time) {
	t.Helper()
	dir := filepath.Join(x.shareDir(id), "parts")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	want, err := x.fs.PartSize(id, rel)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".part") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if fi.Size() == want {
			if err := os.Chtimes(p, to, to); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatalf("no part for %s", rel)
}

func TestEmptySharesAreSweptAfterTheGraceUnlessSomethingKeepsThem(t *testing.T) {
	x := setup(t)
	empty := x.share(t, metadb.CreateOptions{Files: []metadb.PendingFile{{Path: "p", Size: 1}}})
	if _, err := x.fs.Write(empty.ID, "p", strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	inbox := x.share(t, metadb.CreateOptions{Inbox: true})
	full := x.share(t, metadb.CreateOptions{})
	x.upload(t, full.ID, "a", "b")
	uploading := x.share(t, metadb.CreateOptions{Files: []metadb.PendingFile{{Path: "u", Size: 4}}})
	if _, err := x.fs.WriteRange(uploading.ID, "u", strings.NewReader("ab"), sharefs.Range{Start: 0, End: 2}, 4, "s", nil); err != nil {
		t.Fatal(err)
	}
	folderFirst := x.share(t, metadb.CreateOptions{})
	if _, err := x.db.AddFolder(folderFirst.ID, "docs"); err != nil {
		t.Fatal(err)
	}
	if res := x.pass(x.now); res.Empty != 0 {
		t.Fatalf("inside the grace: %+v", res)
	}
	window := sharefs.DefaultAbandonedUpload
	backdatePart(t, x, empty.ID, "p", time.Now().Add(-2*window))
	res := x.pass(x.now.Add(2 * window))
	if res.EmptyErr != nil || res.Empty != 1 {
		t.Fatalf("empty sweep: %+v", res)
	}
	gone(t, x, empty.ID)
	for name, id := range map[string]string{"receive": inbox.ID, "full": full.ID, "uploading": uploading.ID, "folderFirst": folderFirst.ID} {
		if _, err := x.db.Share(id); err != nil {
			t.Fatalf("%s was swept", name)
		}
	}
}

func TestJournalRowsAgeOut(t *testing.T) {
	x := setup(t)
	d := x.share(t, metadb.CreateOptions{})
	x.upload(t, d.ID, "a", "b")
	time.Sleep(20 * time.Millisecond)
	// The create and the upload touch one share back to back, so the
	// journal holds the single row they coalesced into.
	res := x.pass(time.Now().Add(metadb.ChangesRetention + time.Hour))
	if res.Changes < 1 || res.ChangesErr != nil || res.OptimizeErr != nil {
		t.Fatalf("aging: %+v", res)
	}
	if b, _ := x.db.Since("0", "alice", 10); !b.Reset {
		t.Fatal("a cursor from before the prune must reset")
	}
}

// A pass whose backup runs apart copies nothing itself: RunBackup makes the
// daily copy, once a day, and reports it as its one step.
func TestABackupApartIsLeftToRunBackup(t *testing.T) {
	x := setup(t)
	p := &Pass{DB: x.db, FS: x.fs, DataDir: x.dir, BackupApart: true, Now: func() time.Time { return x.now }}
	res := p.Run(context.Background())
	for _, s := range res.Steps {
		if s.Name == "backup" {
			t.Fatalf("the pass ran the backup step: %+v", res.Steps)
		}
	}
	names, _ := filepath.Glob(filepath.Join(x.dir, "backups", "hyperdrop-*.db"))
	if res.BackedUp || len(names) != 0 {
		t.Fatalf("the pass backed up: %v, %v", res.BackedUp, names)
	}
	res = p.RunBackup(context.Background())
	if !res.BackedUp || res.BackupErr != nil || len(res.Steps) != 1 || res.Steps[0].Name != "backup" {
		t.Fatalf("RunBackup: %+v", res)
	}
	if res := p.RunBackup(context.Background()); res.BackedUp {
		t.Fatal("a second RunBackup the same day copied again")
	}
	names, _ = filepath.Glob(filepath.Join(x.dir, "backups", "hyperdrop-*.db"))
	if len(names) != 1 {
		t.Fatalf("backups: %v", names)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.Now = func() time.Time { return x.now.Add(25 * time.Hour) }
	if res := p.RunBackup(ctx); !res.Cancelled || res.BackedUp {
		t.Fatalf("a cancelled RunBackup: %+v", res)
	}
}

func TestAPassBacksUpTheDatabaseOncePerDay(t *testing.T) {
	x := setup(t)
	backups := filepath.Join(x.dir, "backups")
	p := &Pass{DB: x.db, FS: x.fs, DataDir: x.dir, Now: func() time.Time { return x.now }}
	if res := p.Run(context.Background()); !res.BackedUp || res.BackupErr != nil {
		t.Fatalf("first pass: %+v", res)
	}
	if res := p.Run(context.Background()); res.BackedUp {
		t.Fatal("a second pass the same day backed up again")
	}
	p.Now = func() time.Time { return x.now.Add(25 * time.Hour) }
	if res := p.Run(context.Background()); !res.BackedUp {
		t.Fatal("a pass a day later did not back up")
	}
	names, _ := filepath.Glob(filepath.Join(backups, "hyperdrop-*.db"))
	if len(names) != 2 {
		t.Fatalf("backups: %v", names)
	}
}

// A copy that failed its check is reported as the damage it shows, with
// where the owed check is recorded, rather than as a backup that failed.
func TestADamagedCopyIsLoggedAsDamage(t *testing.T) {
	res := Result{BackupErr: fmt.Errorf("%w: quick_check: page 7", metadb.ErrCopyDamaged)}
	lines := res.Lines()
	if len(lines) != 1 || !strings.Contains(lines[0], metadb.CheckOwedFile) || !strings.Contains(lines[0], "page 7") {
		t.Fatalf("Lines = %q", lines)
	}
}

func TestARecoveredMarkerIsRemovedAfterAWeek(t *testing.T) {
	x := setup(t)
	os.WriteFile(filepath.Join(x.dir, metadb.RecoveredMarker),
		[]byte(`{"at":"`+x.now.Add(-6*24*time.Hour).UTC().Format(time.RFC3339)+`","backup":"b","corrupt":"c"}`), 0o644)
	p := &Pass{DB: x.db, FS: x.fs, DataDir: x.dir, Now: func() time.Time { return x.now }}
	p.Run(context.Background())
	if _, ok := metadb.ReadRecovered(x.dir); !ok {
		t.Fatal("a six-day-old marker was removed")
	}
	p.Now = func() time.Time { return x.now.Add(2 * 24 * time.Hour) }
	p.Run(context.Background())
	if _, ok := metadb.ReadRecovered(x.dir); ok {
		t.Fatal("an eight-day-old marker survived")
	}
}

// A declared share whose sender is still making the bytes has no part and
// no file, so only its preparing reports say it is alive. The sweep asks
// Alive with the grace cutoff and keeps the share while the answer is yes.
func TestAFreshPreparingReportKeepsAnEmptyShare(t *testing.T) {
	x := setup(t)
	declared := x.share(t, metadb.CreateOptions{Files: []metadb.PendingFile{{Path: "a.mp4", Size: 10}}})
	at := x.now.Add(2 * EmptyGrace)
	var asked []time.Time
	alive := func(id string, since time.Time) bool {
		if id == declared.ID {
			asked = append(asked, since)
		}
		return true
	}
	res := (&Pass{DB: x.db, FS: x.fs, Now: func() time.Time { return at }, Alive: alive}).Run(context.Background())
	if res.EmptyErr != nil || res.Empty != 0 {
		t.Fatalf("a reported-on share was swept: %+v", res)
	}
	if len(asked) != 1 || !asked[0].Equal(at.Add(-EmptyGrace)) {
		t.Fatalf("Alive asked with %v, want the grace cutoff %v", asked, at.Add(-EmptyGrace))
	}
	dead := func(string, time.Time) bool { return false }
	res = (&Pass{DB: x.db, FS: x.fs, Now: func() time.Time { return at }, Alive: dead}).Run(context.Background())
	if res.EmptyErr != nil || res.Empty != 1 {
		t.Fatalf("a share nobody reports on survived: %+v", res)
	}
	gone(t, x, declared.ID)
}

func TestThePassPrunesExpiredWebSessions(t *testing.T) {
	x := setup(t)
	if _, err := x.db.MintWebSession("alice", "Web browser · Firefox on Linux", false, x.now); err != nil {
		t.Fatal(err)
	}
	if res := x.pass(x.now.Add(29 * time.Minute)); res.WebSessions != 0 || res.WebSessionsErr != nil {
		t.Fatalf("within the idle limit: %+v", res)
	}
	res := x.pass(x.now.Add(31 * time.Minute))
	if res.WebSessions != 1 || res.WebSessionsErr != nil {
		t.Fatalf("past the idle limit: %+v", res)
	}
	if !slices.ContainsFunc(res.Lines(), func(l string) bool { return strings.Contains(l, "web sessions") && strings.Contains(l, "1") }) {
		t.Fatalf("lines %q name no web session", res.Lines())
	}
}

func TestThePassPrunesEndedTokens(t *testing.T) {
	x := setup(t)
	p, err := x.db.CreateLoginProvider("oidc", 1<<30, x.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.db.SetProviderCredentials(p.ID, "client-1", "Example", "", []metadb.LoginTenant{{ID: "T1", Label: "Example"}},
		metadb.ProviderSecrets{ClientSecret: "s"}, "", x.now); err != nil {
		t.Fatal(err)
	}
	if _, err := x.db.SetProviderEnabled(p.ID, true, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := x.db.BindIdentity(metadb.Identity{ProviderID: p.ID, Subject: "U1", Username: "alice"}, false, nil, x.now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.db.MintProviderSignInAs(metadb.ProviderSignIn{Username: "alice", ProviderID: p.ID, Subject: "U1",
		Label: "Alice's iPhone", Limited: func(metadb.LoginProvider) bool { return true }}, x.now); err != nil {
		t.Fatal(err)
	}
	if _, err := x.db.MintToken("alice", "Alice's Mac"); err != nil {
		t.Fatal(err)
	}
	if res := x.pass(x.now.Add(metadb.LimitedDeviceFor - time.Minute)); res.EndedTokens != 0 || res.EndedTokensErr != nil {
		t.Fatalf("before the end: %+v", res)
	}
	res := x.pass(x.now.Add(metadb.LimitedDeviceFor + time.Second))
	if res.EndedTokens != 1 || res.EndedTokensErr != nil {
		t.Fatalf("past the end: %+v", res)
	}
	if !slices.ContainsFunc(res.Lines(), func(l string) bool { return strings.Contains(l, "ended sign-ins") && strings.Contains(l, "1") }) {
		t.Fatalf("lines %q name no ended sign-in", res.Lines())
	}
	if u, err := x.db.User("alice"); err != nil || len(u.Tokens) != 1 || u.Tokens[0].Label != "Alice's Mac" {
		t.Fatalf("alice after the pass: %+v, %v", u.Tokens, err)
	}
}

func TestThePassPrunesOldDeviceLinks(t *testing.T) {
	x := setup(t)
	if _, err := x.db.MintToken("alice", "desktop"); err != nil {
		t.Fatal(err)
	}
	alice, err := x.db.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.db.MintDeviceLink("alice", alice.Tokens[0].ID, "203.0.113.7", false, x.now); err != nil {
		t.Fatal(err)
	}
	if res := x.pass(x.now.Add(23 * time.Hour)); res.DeviceLinks != 0 || res.DeviceLinksErr != nil {
		t.Fatalf("within the day: %+v", res)
	}
	res := x.pass(x.now.Add(24*time.Hour + time.Minute))
	if res.DeviceLinks != 1 || res.DeviceLinksErr != nil {
		t.Fatalf("a day and a minute later: %+v", res)
	}
	named := false
	for _, l := range res.Lines() {
		if strings.Contains(l, "device links") && strings.Contains(l, "1") {
			named = true
		}
	}
	if !named {
		t.Fatalf("Lines = %v, want the device-link sweep named with its count", res.Lines())
	}
}

func TestThePassPrunesTheKeysOfDeletedFiles(t *testing.T) {
	x := setup(t)
	files := []metadb.PendingFile{{Path: "a.txt", Size: 1}, {Path: "b.txt", Size: 1}}
	sh := x.share(t, metadb.CreateOptions{Folder: true, Files: files})
	for _, f := range files {
		if _, err := x.db.CommitFile(metadb.CommitInput{ShareID: sh.ID, Path: f.Path, Size: 1, Mime: "text/plain"}); err != nil {
			t.Fatal(err)
		}
	}
	d, err := x.db.Share(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	var slugs []string
	for _, f := range d.Files {
		slugs = append(slugs, f.Slug)
	}
	keys, err := x.db.MintFileKeys(sh.ID, slugs, x.now)
	if err != nil || len(keys) != 2 {
		t.Fatalf("mint: %v, %v", keys, err)
	}
	if res := x.pass(x.now); res.FileLinks != 0 || res.FileLinksErr != nil {
		t.Fatalf("both files present: %+v", res)
	}
	if _, _, err := x.db.RemoveFiles(sh.ID, []string{"a.txt"}); err != nil {
		t.Fatal(err)
	}
	res := x.pass(x.now)
	if res.FileLinks != 1 || res.FileLinksErr != nil {
		t.Fatalf("after a delete: %+v", res)
	}
	if !slices.ContainsFunc(res.Lines(), func(l string) bool { return strings.Contains(l, "file links") && strings.Contains(l, "1") }) {
		t.Fatalf("Lines = %v, want the file-link sweep named with its count", res.Lines())
	}
	if left, err := x.db.FileKeys(sh.ID); err != nil || len(left) != 1 {
		t.Fatalf("keys left: %v, %v", left, err)
	}
}

func TestThePassPrunesOldSignInEvents(t *testing.T) {
	x := setup(t)
	if _, err := x.db.MintToken("alice", "phone"); err != nil {
		t.Fatal(err)
	}
	alice, err := x.db.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.db.MintDesktopSignIn("alice", alice.Tokens[0].ID, "Mac", "macos", "m", x.now); err != nil {
		t.Fatal(err)
	}
	if res := x.pass(x.now.Add(metadb.SignInEventsFor - time.Hour)); res.SignInEvents != 0 || res.SignInEventsErr != nil {
		t.Fatalf("within the 90 days: %+v", res)
	}
	res := x.pass(x.now.Add(metadb.SignInEventsFor + time.Minute))
	if res.SignInEvents != 1 || res.SignInEventsErr != nil {
		t.Fatalf("past the 90 days: %+v", res)
	}
	if !slices.ContainsFunc(res.Lines(), func(l string) bool { return strings.Contains(l, "sign-in records") && strings.Contains(l, "1") }) {
		t.Fatalf("lines %q name no sign-in record", res.Lines())
	}
}

func TestThePassPrunesOldShareEvents(t *testing.T) {
	x := setup(t)
	// An inbox, which the empty sweep leaves standing however old it is.
	sh := x.share(t, metadb.CreateOptions{Name: "in", Inbox: true})
	if err := x.db.RecordShareEvent(sh.ID, "alice", metadb.ShareEventUpload, "a.txt", x.now); err != nil {
		t.Fatal(err)
	}
	if res := x.pass(x.now.Add(metadb.ShareEventsRetention - time.Hour)); res.ShareEvents != 0 || res.ShareEventsErr != nil {
		t.Fatalf("within the 180 days: %+v", res)
	}
	res := x.pass(x.now.Add(metadb.ShareEventsRetention + time.Minute))
	if res.ShareEvents != 1 || res.ShareEventsErr != nil {
		t.Fatalf("past the 180 days: %+v", res)
	}
	if !slices.ContainsFunc(res.Lines(), func(l string) bool { return strings.Contains(l, "share history") && strings.Contains(l, "1") }) {
		t.Fatalf("lines %q name no share history", res.Lines())
	}
}

func TestThePassPrunesOldActivitySpans(t *testing.T) {
	x := setup(t)
	if _, err := x.db.MintToken("alice", "Mac"); err != nil {
		t.Fatal(err)
	}
	alice, err := x.db.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := x.db.RecordActivitySpan(alice.Tokens[0].ID, x.now.Add(-time.Minute), x.now); err != nil {
		t.Fatal(err)
	}
	if res := x.pass(x.now.Add(metadb.ActivitySpansFor - time.Hour)); res.ActivitySpans != 0 || res.ActivitySpansErr != nil {
		t.Fatalf("within the 30 days: %+v", res)
	}
	res := x.pass(x.now.Add(metadb.ActivitySpansFor + time.Minute))
	if res.ActivitySpans != 1 || res.ActivitySpansErr != nil {
		t.Fatalf("past the 30 days: %+v", res)
	}
	if !slices.ContainsFunc(res.Lines(), func(l string) bool { return strings.Contains(l, "activity spans") && strings.Contains(l, "1") }) {
		t.Fatalf("lines %q name no activity span", res.Lines())
	}
}

// A pass examines a bounded batch of pending rows and the next pass takes
// up after it: a row a pass keeps (a live upload) does not hide the rows
// behind it from every pass.
func TestTheStalledSweepPagesPastTheRowsItKeeps(t *testing.T) {
	defer func(n int) { stalledBatch = n }(stalledBatch)
	stalledBatch = 1
	x := setup(t)
	d := x.share(t, metadb.CreateOptions{Files: []metadb.PendingFile{{Path: "a-live", Size: 4}, {Path: "b-never", Size: 4}}})
	x.upload(t, d.ID, "kept", "bytes")
	if _, err := x.fs.WriteRange(d.ID, "a-live", strings.NewReader("abc"), sharefs.Range{Start: 0, End: 3}, 4, "s", nil); err != nil {
		t.Fatal(err)
	}
	at := x.now.Add(DeclaredLifetime + time.Hour)
	p := &Pass{DB: x.db, FS: x.fs, Now: func() time.Time { return at }}
	if res := p.Run(context.Background()); res.StalledErr != nil || res.StalledRows != 0 {
		t.Fatalf("first pass: %+v, want the live row kept and nothing else examined", res)
	}
	if res := p.Run(context.Background()); res.StalledErr != nil || res.StalledRows != 1 {
		t.Fatalf("second pass: %+v, want the never-uploaded row swept", res)
	}
	got, err := x.db.Share(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range got.Files {
		if f.Path == "b-never" {
			t.Fatal("the never-uploaded row survived the second pass")
		}
	}
}

func TestAQuietPassSaysNothingAboutTiming(t *testing.T) {
	f := setup(t)
	p := &Pass{DB: f.db, FS: f.fs, Now: func() time.Time { return f.now }}
	p.Run(context.Background())
	res := p.Run(context.Background())
	if res.First {
		t.Fatal("the second pass is marked first")
	}
	if got := res.Timing(); got != "" {
		t.Fatalf("Timing() = %q, want empty", got)
	}
	if lines := res.Lines(); len(lines) != 0 {
		t.Fatalf("Lines() = %q, want none", lines)
	}
}

func TestTheFirstPassAlwaysReportsItsTiming(t *testing.T) {
	f := setup(t)
	p := &Pass{DB: f.db, FS: f.fs, Now: func() time.Time { return f.now }}
	res := p.Run(context.Background())
	if !res.First {
		t.Fatal("the first pass is not marked first")
	}
	if got := res.Timing(); !strings.HasPrefix(got, "housekeeping first pass: ") {
		t.Fatalf("Timing() = %q", got)
	}
	names := []string{}
	for _, s := range res.Steps {
		names = append(names, s.Name)
	}
	want := []string{"reservations", "scheduled", "expiry", "expiry-rows", "expiry-dirs", "stalled", "publishes", "empty", "prunes", "places", "optimize"}
	if !slices.Equal(names, want) {
		t.Fatalf("steps = %v, want %v", names, want)
	}
}

func TestASlowPassNamesItsSteps(t *testing.T) {
	r := Result{Took: 3 * time.Second, Steps: []Step{
		{"expiry", 2500 * time.Millisecond},
		{"expiry-rows", 2 * time.Second},
		{"expiry-dirs", 450 * time.Millisecond},
		{"optimize", 4 * time.Millisecond},
		{"backup", 400 * time.Millisecond},
	}}
	const want = "housekeeping pass: 3s (expiry 2.5s, expiry-rows 2s, expiry-dirs 450ms, backup 400ms)"
	if got := r.Timing(); got != want {
		t.Fatalf("Timing() = %q, want %q", got, want)
	}
}

// expiredBatches sets the expiry batch to at most max shares, with a budget
// no test reaches, for the length of the test.
func expiredBatches(t *testing.T, max int) {
	t.Helper()
	n, b := metadb.ExpiredBatchMax, metadb.ExpiredBatchBudget
	t.Cleanup(func() { metadb.ExpiredBatchMax, metadb.ExpiredBatchBudget = n, b })
	metadb.ExpiredBatchMax, metadb.ExpiredBatchBudget = max, time.Hour
}

// wholeOrGone fails the test when a share holds its rows without its
// directory or its directory without its rows, and answers how many of ids
// are wholly gone.
func wholeOrGone(t *testing.T, x *fixture, ids []string) (gone int) {
	t.Helper()
	for _, id := range ids {
		_, rowErr := x.db.Share(id)
		_, dirErr := os.Stat(x.shareDir(id))
		switch {
		case rowErr != nil && dirErr != nil:
			gone++
		case rowErr == nil && dirErr == nil:
		default:
			t.Fatalf("%s: rows err %v, directory err %v, want both gone or both present", id, rowErr, dirErr)
		}
	}
	return gone
}

// The expiry sweep deletes a batch's rows in one transaction and only then
// removes that batch's directories, batch after batch, until every expired
// share is gone.
func TestExpiredSharesGoInBatchesRowsBeforeDirectories(t *testing.T) {
	x := setup(t)
	expiredBatches(t, 10)
	soon := x.now.Add(time.Hour)
	var ids []string
	for range 35 {
		d := x.share(t, metadb.CreateOptions{ExpiresAt: &soon})
		x.upload(t, d.ID, "a", "bytes")
		ids = append(ids, d.ID)
	}
	p := &Pass{DB: x.db, FS: x.fs, Now: func() time.Time { return x.now.Add(2 * time.Hour) }}
	var sizes []int
	p.beforeExpiredDirs = func(batch []string) {
		sizes = append(sizes, len(batch))
		for _, id := range batch {
			if _, err := x.db.Share(id); err == nil {
				t.Errorf("%s: rows still there before its directory goes", id)
			}
			if _, err := os.Stat(x.shareDir(id)); err != nil {
				t.Errorf("%s: directory gone before its batch's rows all went: %v", id, err)
			}
		}
	}
	r := p.Run(context.Background())
	if r.Expired != 35 || r.ExpiredErr != nil || r.Cancelled {
		t.Fatalf("expired %d, %v, cancelled %v; want 35", r.Expired, r.ExpiredErr, r.Cancelled)
	}
	if !slices.Equal(sizes, []int{10, 10, 10, 5}) {
		t.Fatalf("batches %v, want 10, 10, 10, 5", sizes)
	}
	if n := wholeOrGone(t, x, ids); n != 35 {
		t.Fatalf("%d shares gone, want 35", n)
	}
	if r.ExpiryRows <= 0 || r.ExpiryDirs <= 0 {
		t.Fatalf("rows %v, directories %v, want both timed", r.ExpiryRows, r.ExpiryDirs)
	}
}

// A share whose delete fails ends its batch there and rolls the batch back;
// the sweep then judges that batch's shares one transaction each, so the
// others still go, rows before directories, in the same pass, and only the
// failing share stays, whole, with its failure reported. The batch after it
// goes as usual.
func TestAFailingShareKeepsOnlyItselfFromItsBatch(t *testing.T) {
	x := setup(t)
	expiredBatches(t, 10)
	soon := x.now.Add(time.Hour)
	var ids []string
	for range 15 {
		d := x.share(t, metadb.CreateOptions{ExpiresAt: &soon})
		x.upload(t, d.ID, "a", "bytes")
		ids = append(ids, d.ID)
	}
	slices.Sort(ids)
	failing := ids[6]
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(x.dir, metadb.FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TRIGGER fail_one BEFORE DELETE ON shares WHEN OLD.id = '` + failing + `'
		BEGIN SELECT RAISE(ABORT, 'forced'); END`); err != nil {
		t.Fatal(err)
	}
	p := &Pass{DB: x.db, FS: x.fs, Now: func() time.Time { return x.now.Add(2 * time.Hour) }}
	var batches [][]string
	p.beforeExpiredDirs = func(batch []string) {
		batches = append(batches, slices.Clone(batch))
		if len(batches) > 1 {
			return
		}
		// The failed batch (the shares up to the failing one) removed
		// nothing before the one-by-one pass decided: every one of its
		// shares still has its directory.
		for _, id := range ids[:7] {
			if _, err := os.Stat(x.shareDir(id)); err != nil {
				t.Errorf("%s: directory gone before the failed batch was judged again: %v", id, err)
			}
		}
		for _, id := range batch {
			if _, err := x.db.Share(id); err == nil {
				t.Errorf("%s: rows still there before its directory goes", id)
			}
		}
	}
	r := p.Run(context.Background())
	if r.Expired != 14 || r.ExpiredErr == nil || !strings.Contains(r.ExpiredErr.Error(), failing) {
		t.Fatalf("expired %d, %v; want 14 and an error naming %s", r.Expired, r.ExpiredErr, failing)
	}
	if len(batches) != 2 || !slices.Equal(batches[0], ids[:6]) || !slices.Equal(batches[1], ids[7:]) {
		t.Fatalf("batches %v, want the six before %s, then the eight after it", batches, failing)
	}
	if n := wholeOrGone(t, x, ids); n != 14 {
		t.Fatalf("%d shares gone, want 14", n)
	}
	if _, err := x.db.Share(failing); err != nil {
		t.Fatalf("the failing share lost its rows: %v", err)
	}
}

// A context that ends once a batch's rows went still lets that batch's
// directories go before the sweep stops; the batches after it keep both.
func TestACancelledExpiryRemovesTheBatchWhoseRowsWent(t *testing.T) {
	x := setup(t)
	expiredBatches(t, 10)
	soon := x.now.Add(time.Hour)
	var ids []string
	for range 35 {
		d := x.share(t, metadb.CreateOptions{ExpiresAt: &soon})
		x.upload(t, d.ID, "a", "bytes")
		ids = append(ids, d.ID)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &Pass{DB: x.db, FS: x.fs, Now: func() time.Time { return x.now.Add(2 * time.Hour) }}
	var first []string
	p.beforeExpiredDirs = func(batch []string) {
		if first == nil {
			first = slices.Clone(batch)
		}
		cancel()
	}
	r := p.Run(ctx)
	if !r.Cancelled || r.Expired != 10 || len(first) != 10 {
		t.Fatalf("cancelled=%v expired=%d first batch %d, want true 10 10", r.Cancelled, r.Expired, len(first))
	}
	if n := wholeOrGone(t, x, ids); n != 10 {
		t.Fatalf("%d shares gone, want the first batch's 10", n)
	}
	if n := wholeOrGone(t, x, first); n != 10 {
		t.Fatalf("%d of the first batch gone, want all 10", n)
	}
}

// A share whose rows went loses its directory even when the context ends
// between the two; the shares after it keep both.
func TestACancelledExpiryNeverLeavesRowsWithoutRemovingTheDirectory(t *testing.T) {
	x := setup(t)
	expiredBatches(t, 1)
	soon := x.now.Add(time.Hour)
	var ids []string
	for range 3 {
		d := x.share(t, metadb.CreateOptions{ExpiresAt: &soon})
		x.upload(t, d.ID, "a", "bytes")
		ids = append(ids, d.ID)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &Pass{DB: x.db, FS: x.fs, Now: func() time.Time { return x.now.Add(2 * time.Hour) }}
	removed := 0
	p.beforeExpiredDirs = func(batch []string) {
		removed += len(batch)
		cancel()
	}
	r := p.Run(ctx)
	if !r.Cancelled || r.Expired != 1 || removed != 1 {
		t.Fatalf("cancelled=%v expired=%d removed=%d, want true 1 1", r.Cancelled, r.Expired, removed)
	}
	if n := wholeOrGone(t, x, ids); n != 1 {
		t.Fatalf("%d shares gone, want 1", n)
	}
	for _, s := range r.Steps {
		if s.Name == "stalled" || s.Name == "optimize" {
			t.Fatalf("step %q ran after the context ended: %+v", s.Name, r.Steps)
		}
	}
}

// The empty sweep keeps the same rule a share at a time: a share whose rows
// went loses its directory before the sweep stops.
func TestACancelledEmptySweepNeverLeavesRowsWithoutRemovingTheDirectory(t *testing.T) {
	x := setup(t)
	window := sharefs.DefaultAbandonedUpload
	var ids []string
	for range 3 {
		d := x.share(t, metadb.CreateOptions{Files: []metadb.PendingFile{{Path: "p", Size: 1}}})
		if _, err := x.fs.Write(d.ID, "p", strings.NewReader("x")); err != nil {
			t.Fatal(err)
		}
		backdatePart(t, x, d.ID, "p", time.Now().Add(-2*window))
		ids = append(ids, d.ID)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &Pass{DB: x.db, FS: x.fs, Now: func() time.Time { return x.now.Add(2 * window) }}
	removed := 0
	p.afterRows = func(string) {
		removed++
		cancel()
	}
	r := p.Run(ctx)
	if !r.Cancelled || r.Empty != 1 || removed != 1 {
		t.Fatalf("cancelled=%v empty=%d removed=%d, want true 1 1", r.Cancelled, r.Empty, removed)
	}
	if n := wholeOrGone(t, x, ids); n != 1 {
		t.Fatalf("%d shares gone, want 1", n)
	}
}

func TestAPassCancelledBeforeItStartsDoesNothing(t *testing.T) {
	x := setup(t)
	soon := x.now.Add(time.Hour)
	d := x.share(t, metadb.CreateOptions{ExpiresAt: &soon})
	x.upload(t, d.ID, "a", "bytes")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := &Pass{DB: x.db, FS: x.fs, DataDir: x.dir, Now: func() time.Time { return x.now.Add(2 * time.Hour) }}
	r := p.Run(ctx)
	if !r.Cancelled || len(r.Steps) != 0 || r.Expired != 0 || r.BackedUp {
		t.Fatalf("%+v, want Cancelled and no step run", r)
	}
	if _, err := x.db.Share(d.ID); err != nil {
		t.Fatalf("the expired share went: %v", err)
	}
	if metadb.NewestBackup(filepath.Join(x.dir, "backups")) != "" {
		t.Fatal("a cancelled pass wrote a backup")
	}
}

// The stalled sweep removes the row it gave up on under the same hold of
// the path's lock as the file, by the row's slug: an upload that declares
// and stages the path once the lock is free finds no row of the old upload
// and keeps the row and part it makes, slug and all. Both of the sweep's
// removals: a part gone quiet, and a row past its lifetime with nothing
// staged.
func TestAnUploadAfterTheStalledSweepKeepsItsRowAndPart(t *testing.T) {
	for _, lifetime := range []bool{false, true} {
		x := setup(t)
		d := x.share(t, metadb.CreateOptions{Files: []metadb.PendingFile{{Path: "p", Size: 4}}})
		x.upload(t, d.ID, "kept", "bytes")
		at := x.now.Add(DeclaredLifetime + time.Hour)
		if !lifetime {
			if _, err := x.fs.WriteRange(d.ID, "p", strings.NewReader("ab"), sharefs.Range{Start: 0, End: 2}, 4, "s", nil); err != nil {
				t.Fatal(err)
			}
			backdatePart(t, x, d.ID, "p", time.Now().Add(-2*sharefs.DefaultAbandonedUpload))
			at = x.now.Add(2 * sharefs.DefaultAbandonedUpload)
		}
		var slug string
		afterStalledRemoval = func(ref metadb.PendingRef) {
			afterStalledRemoval = nil
			if f, err := x.db.File(d.ID, "p"); err == nil {
				t.Errorf("lifetime %v: the stalled row %+v is still there once the lock is free", lifetime, f)
			}
			f, err := x.db.DeclareFile(d.ID, "p", 4)
			if err != nil {
				t.Fatal(err)
			}
			slug = f.Slug
			if _, err := x.fs.WriteRange(d.ID, "p", strings.NewReader("cd"), sharefs.Range{Start: 0, End: 2}, 4, "s2", nil); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() { afterStalledRemoval = nil })
		if res := x.pass(at); res.StalledErr != nil || res.StalledRows != 1 {
			t.Fatalf("lifetime %v: stalled %+v", lifetime, res)
		}
		if f, err := x.db.File(d.ID, "p"); err != nil || !f.Pending || f.Slug != slug {
			t.Fatalf("lifetime %v: the new upload's row: %+v, %v (slug %s)", lifetime, f, err, slug)
		}
		if n, _ := x.fs.PartSize(d.ID, "p"); n != 2 {
			t.Fatalf("lifetime %v: the new upload's part: %d bytes", lifetime, n)
		}
	}
}

// A pass hands its time to ForgetExpired, the api's sweep of what it holds
// in memory for company sign-ins, so that memory goes whether or not a
// request comes to sweep it.
func TestAPassForgetsExpiredSignInsInMemory(t *testing.T) {
	f := setup(t)
	var got []time.Time
	p := &Pass{DB: f.db, FS: f.fs, Now: func() time.Time { return f.now }, ForgetExpired: func(now time.Time) { got = append(got, now) }}
	p.Run(context.Background())
	if len(got) != 1 || !got[0].Equal(f.now) {
		t.Fatalf("ForgetExpired ran at %v, want once at the pass's time %v", got, f.now)
	}
}

// A share many people watched goes with one short write; its places follow in
// the pass, in transactions with room for other writes between them.
func aliceMade(t *testing.T, db *metadb.DB) time.Time {
	t.Helper()
	u, err := db.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	return u.CreatedAt
}

// A backlog of deleted shares does not keep the places past their age
// waiting: after two steps one of each has gone.
// putPlaces writes every place. A batch ends at its time budget, so a slow
// disk takes several.
func putPlaces(t *testing.T, db *metadb.DB, places []metadb.PlayPlace) {
	t.Helper()
	for left := places; len(left) > 0; {
		n, _, err := db.PutPlayPlaces(left)
		if err != nil {
			t.Fatal(err)
		}
		left = left[n:]
	}
}

func TestThePlacesSweepsTakeTurns(t *testing.T) {
	x := setup(t)
	keep, gone := x.share(t, metadb.CreateOptions{}), x.share(t, metadb.CreateOptions{})
	pause, batch := placesPause, metadb.PlacePruneMax
	placesPause, metadb.PlacePruneMax = 0, 1
	t.Cleanup(func() { placesPause, metadb.PlacePruneMax = pause, batch })
	var aged metadb.PlaceKey
	var places []metadb.PlayPlace
	for i, id := range []string{gone.ID, gone.ID, gone.ID, keep.ID} {
		p := metadb.PlayPlace{Account: aliceMade(t, x.db), PlaceKey: metadb.PlaceKey{Username: "alice", ShareID: id, Slug: shareid.NewSlug()}, AtMS: 1, SavedAt: x.now}
		if i == 3 {
			p.SavedAt, aged = x.now.Add(-metadb.PlacesFor-time.Hour), p.PlaceKey
		}
		places = append(places, p)
	}
	putPlaces(t, x.db, places)
	if err := x.db.DeleteShare(gone.ID); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	steps := 0
	afterPlacesStep = func() {
		if steps++; steps == 2 {
			stop()
		}
	}
	t.Cleanup(func() { afterPlacesStep = nil })
	if err := (&Pass{DB: x.db, FS: x.fs}).prunePlaces(ctx, x.now); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := x.db.PlayPlace(aged); ok {
		t.Fatal("the place past its age waits for the deleted share's")
	}
}

func TestThePassRemovesADeletedSharesPlaces(t *testing.T) {
	x := setup(t)
	d, keep := x.share(t, metadb.CreateOptions{}), x.share(t, metadb.CreateOptions{Name: "k", Inbox: true})
	var places []metadb.PlayPlace
	for range 2000 {
		places = append(places, metadb.PlayPlace{Account: aliceMade(t, x.db), PlaceKey: metadb.PlaceKey{Username: "alice", ShareID: d.ID, Slug: shareid.NewSlug()}, AtMS: 1, SavedAt: x.now})
	}
	stays := metadb.PlaceKey{Username: "alice", ShareID: keep.ID, Slug: shareid.NewSlug()}
	places = append(places, metadb.PlayPlace{Account: aliceMade(t, x.db), PlaceKey: stays, AtMS: 1, SavedAt: x.now})
	putPlaces(t, x.db, places)
	if err := x.db.DeleteShare(d.ID); err != nil {
		t.Fatal(err)
	}
	pause := placesPause
	placesPause = 10 * time.Millisecond
	t.Cleanup(func() { placesPause = pause })
	done := make(chan Result)
	go func() { done <- x.pass(x.now) }()
	wrote := 0
	var res Result
	for running := true; running; {
		select {
		case res = <-done:
			running = false
		default:
			if err := x.db.RecordShareEvent(keep.ID, "alice", metadb.ShareEventUpload, "a", x.now); err != nil {
				t.Fatal(err)
			}
			wrote++
		}
	}
	if res.PlacesErr != nil || wrote < 2 {
		t.Fatalf("PlacesErr %v, %d other writes got in", res.PlacesErr, wrote)
	}
	for _, p := range places[:2000] {
		if _, ok, _ := x.db.PlayPlace(p.PlaceKey); ok {
			t.Fatal("a deleted share's place is left")
		}
	}
	if _, ok, _ := x.db.PlayPlace(stays); !ok {
		t.Fatal("another share's place went with it")
	}
	if res := x.pass(x.now.Add(metadb.PlacesFor + time.Minute)); res.PlacesErr != nil {
		t.Fatal(res.PlacesErr)
	}
	if _, ok, _ := x.db.PlayPlace(stays); ok {
		t.Fatal("a place past its 180 days is left")
	}
}

// The sweep rests nine times as long as it wrote, and a pass past its limit
// leaves the rest to the next one.
func TestThePlacesSweepRestsAndEnds(t *testing.T) {
	for took, want := range map[time.Duration]time.Duration{time.Millisecond: 500 * time.Millisecond, 100 * time.Millisecond: 900 * time.Millisecond} {
		if got := placesWait(took); got != want {
			t.Errorf("after %v it waits %v, want %v", took, got, want)
		}
	}
	x := setup(t)
	d := x.share(t, metadb.CreateOptions{})
	var places []metadb.PlayPlace
	for range metadb.PlacePruneMax + 1 {
		places = append(places, metadb.PlayPlace{Account: aliceMade(t, x.db), PlaceKey: metadb.PlaceKey{Username: "alice", ShareID: d.ID, Slug: shareid.NewSlug()}, AtMS: 1, SavedAt: x.now})
	}
	putPlaces(t, x.db, places)
	if err := x.db.DeleteShare(d.ID); err != nil {
		t.Fatal(err)
	}
	limit := placesLimit
	placesLimit = 0
	t.Cleanup(func() { placesLimit = limit })
	for _, want := range []int{1, 0} {
		if res := x.pass(x.now); res.PlacesErr != nil {
			t.Fatal(res.PlacesErr)
		}
		left := 0
		for _, p := range places {
			if _, ok, _ := x.db.PlayPlace(p.PlaceKey); ok {
				left++
			}
		}
		if left != want {
			t.Fatalf("%d places left, want %d", left, want)
		}
	}
}

func TestAStoppedPassLeavesThePlacesToTheNext(t *testing.T) {
	x := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (&Pass{DB: x.db, FS: x.fs}).prunePlaces(ctx, x.now); err != nil {
		t.Fatal(err)
	}
}
