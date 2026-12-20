package main

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/metadb/olderrelease"
	"hyperdrop/server/internal/metadb/prevrelease"
	"hyperdrop/server/internal/sharefs"
)

// auditEntriesIn answers every entry of dir's audit log, oldest first,
// failing t when there is no file.
func auditEntriesIn(t *testing.T, dir string) []auditlog.Entry {
	t.Helper()
	s, err := auditlog.OpenExisting(dir)
	if err != nil {
		t.Fatalf("opening the audit log: %v", err)
	}
	defer s.Close()
	got, _, err := s.Query(auditlog.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	for i, j := 0, len(got)-1; i < j; i, j = i+1, j-1 {
		got[i], got[j] = got[j], got[i]
	}
	return got
}

func noAuditFile(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, auditlog.FileName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s in %s: %v, want none", auditlog.FileName, dir, err)
	}
}

func openTestVolume(t *testing.T, dir string) (*metadb.DB, *sharefs.FS) {
	t.Helper()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := sharefs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return db, store
}

// auditBoot is resolveBoot over a development server's environment with
// HYPERDROP_AUDIT_LOG set to v, or unset when set is false.
func auditBoot(t *testing.T, v string, set bool) bootConfig {
	t.Helper()
	env := map[string]string{"HYPERDROP_ALLOW_PRIVATE": "1"}
	if set {
		env["HYPERDROP_AUDIT_LOG"] = v
	}
	bc, err := resolveBoot(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	return bc
}

// servingVolume boots the serving volume at dir as main does
// (openServingVolume) with HYPERDROP_AUDIT_LOG set to v, or unset when set is
// false, and answers whether the audit log came up on, closing the volume
// before it returns.
func servingVolume(t *testing.T, dir, v string, set bool) bool {
	t.Helper()
	t.Setenv("HYPERDROP_ADMIN_USER", "owner")
	t.Setenv("HYPERDROP_ADMIN_PASSWORD", "pw")
	bc := auditBoot(t, v, set)
	bc.DataDir = dir
	vol, _, l := openServingVolume(bc)
	on := l.On()
	l.Close()
	if err := vol.DB.Close(); err != nil {
		t.Fatal(err)
	}
	return on
}

func TestInstallTimeChoice(t *testing.T) {
	for _, c := range []struct {
		v    string
		set  bool
		want bool
	}{
		{"", false, true},
		{"", true, true},
		{"  ", true, true},
		{"1", true, true},
		{"on", true, true},
		{"TRUE", true, true},
		{"0", true, false},
		{"off", true, false},
		{"false", true, false},
		{"Off", true, false},
	} {
		bc := auditBoot(t, c.v, c.set)
		if bc.AuditLog != c.want || bc.AuditLogErr != nil {
			t.Errorf("HYPERDROP_AUDIT_LOG %q (set %v) reads as %v, %v; want %v", c.v, c.set, bc.AuditLog, bc.AuditLogErr, c.want)
		}
	}
	if bc := auditBoot(t, "maybe", true); bc.AuditLogErr == nil || !strings.Contains(bc.AuditLogErr.Error(), `"maybe"`) {
		t.Fatalf("HYPERDROP_AUDIT_LOG=maybe reads with error %v; want one naming the value", bc.AuditLogErr)
	}
	// The automatic-update choice has the same default: unset is on.
	if bc := auditBoot(t, "", false); !bc.AutoUpdate || bc.AutoUpdateErr != nil {
		t.Fatalf("HYPERDROP_AUTO_UPDATE unset reads as %v, %v; want on", bc.AutoUpdate, bc.AutoUpdateErr)
	}

	// A new volume whose install chose nothing starts with the log on, in
	// the state an administrator's switch leaves: the stored moment, the
	// file, and the system's audit-on as its first entry.
	dir := t.TempDir()
	if !servingVolume(t, dir, "", false) {
		t.Fatal("a new volume with HYPERDROP_AUDIT_LOG unset started with the log off")
	}
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok, err := db.Setting("audit_log"); err != nil || !ok {
		t.Fatalf("the stored switch: %q, %v, %v; want the moment it was turned on", v, ok, err)
	} else if _, err := strconv.ParseInt(v, 10, 64); err != nil {
		t.Fatalf("the stored switch %q is not a moment: %v", v, err)
	}
	db.Close()
	got := auditEntriesIn(t, dir)
	if len(got) == 0 || got[0].Action != auditlog.ActAuditOn || got[0].ActorKind != auditlog.KindSystem {
		t.Fatalf("entries %+v, want audit-on by the system first", got)
	}

	// A new volume whose install chose on is the same.
	dir = t.TempDir()
	if !servingVolume(t, dir, "1", true) {
		t.Fatal("a new volume with HYPERDROP_AUDIT_LOG=1 started with the log off")
	}
	if got := auditEntriesIn(t, dir); len(got) == 0 || got[0].Action != auditlog.ActAuditOn || got[0].ActorKind != auditlog.KindSystem {
		t.Fatalf("entries %+v, want audit-on by the system first", got)
	}

	// A new volume whose install chose off stores nothing and has no file.
	for _, v := range []string{"0", "off", "false"} {
		dir := t.TempDir()
		if servingVolume(t, dir, v, true) {
			t.Fatalf("a new volume with HYPERDROP_AUDIT_LOG=%s started with the log on", v)
		}
		noAuditFile(t, dir)
		db, err := metadb.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if on, err := api.AuditLogOn(db); err != nil || on {
			t.Fatalf("HYPERDROP_AUDIT_LOG=%s stored the switch %v, %v", v, on, err)
		}
		db.Close()
	}
}

// A volume that already has an administrator is never reached by
// HYPERDROP_AUDIT_LOG: one that never turned the log on boots with it off,
// no switch stored and no file, whatever the variable says.
func TestAnExistingVolumeKeepsItsLogOff(t *testing.T) {
	for _, c := range []struct {
		name string
		v    string
		set  bool
	}{
		{"unset", "", false},
		{"empty", "", true},
		{"1", "1", true},
		{"on", "on", true},
	} {
		for _, w := range existingVolumeWriters {
			t.Run(c.name+" from "+w.name, func(t *testing.T) {
				dir := t.TempDir()
				w.create(t, dir, "first", "pw")
				existingVolumeKeepsItsLogOff(t, dir, c.v, c.set)
			})
		}
	}
}

// existingVolumeWriters make a volume with one administrator as a server
// of each release a box updates from would: the previous release (1.10.3),
// the release from before the audit log's tables (1.8.7) and this tree.
var existingVolumeWriters = []struct {
	name   string
	create func(t *testing.T, dir, admin, password string)
}{
	{"the previous release", func(t *testing.T, dir, admin, password string) {
		db, err := prevrelease.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.EnsureAdmin(admin, password); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}},
	{"server 1.8.7", func(t *testing.T, dir, admin, password string) {
		db, err := olderrelease.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.EnsureAdmin(admin, password); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}},
	{"this tree", func(t *testing.T, dir, admin, password string) {
		db, err := metadb.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.EnsureAdmin(admin, password); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}},
}

// existingVolumeKeepsItsLogOff boots the serving volume in dir twice with
// HYPERDROP_AUDIT_LOG as given and fails when either boot turns the log on,
// creates the audit file, stores a switch or touches the administrators.
func existingVolumeKeepsItsLogOff(t *testing.T, dir, v string, set bool) {
	t.Helper()
	for boot := 1; boot <= 2; boot++ {
		if servingVolume(t, dir, v, set) {
			t.Fatalf("boot %d turned the log on for a volume that already had an administrator", boot)
		}
		noAuditFile(t, dir)
	}
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, ok, err := db.Setting("audit_log"); err != nil || ok {
		t.Fatalf("a switch was stored on an existing volume: %v, %v", ok, err)
	}
	if names, err := db.AdminNames(); err != nil || len(names) != 1 || names[0] != "first" {
		t.Fatalf("administrators %v, %v; want only the existing one", names, err)
	}
}

// A volume whose administrator turned the log off keeps it off across a boot
// with the variable unset or on.
func TestAVolumeTurnedOffStaysOff(t *testing.T) {
	dir := t.TempDir()
	if !servingVolume(t, dir, "", false) {
		t.Fatal("a new volume with HYPERDROP_AUDIT_LOG unset started with the log off")
	}
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := api.SetAuditLogSwitch(db, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		v   string
		set bool
	}{{"", false}, {"1", true}} {
		if servingVolume(t, dir, c.v, c.set) {
			t.Fatalf("HYPERDROP_AUDIT_LOG %q (set %v) turned on a log its administrator turned off", c.v, c.set)
		}
	}
}

func TestTheOperatorCommand(t *testing.T) {
	empty := t.TempDir()
	exit := -1
	_, errOut := captureOutput(t, func() { exit, _ = operatorCommand(empty, []string{"audit-log", "status"}) })
	if exit != 1 || errOut == "" {
		t.Fatalf("no volume: exit %d, stderr %q; want 1", exit, errOut)
	}
	if entries, err := os.ReadDir(empty); err != nil || len(entries) != 0 {
		t.Fatalf("the command created %v in an empty directory (%v)", entries, err)
	}

	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureAdmin("owner", "pw"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (int, string, string) {
		var exit int
		out, errOut := captureOutput(t, func() { exit, _ = operatorCommand(dir, append([]string{"audit-log"}, args...)) })
		return exit, out, errOut
	}
	if exit, out, errOut := run("status"); exit != 0 || out != "off\n" || errOut != "" {
		t.Fatalf("status: exit %d, stdout %q, stderr %q; want off", exit, out, errOut)
	}
	for _, args := range [][]string{nil, {"yes"}, {"on", "off"}} {
		if exit, _, errOut := run(args...); exit != 2 || !strings.Contains(errOut, "usage") {
			t.Errorf("%v: exit %d, stderr %q; want 2 with the usage", args, exit, errOut)
		}
	}
	// A server started while the switch is off follows the command at its
	// reread.
	db, store := openTestVolume(t, dir)
	defer db.Close()
	l := startAuditLog(dir, db, store, false)
	defer l.Close()
	dom, err := domain.Load(filepath.Join(t.TempDir(), "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	mux := api.NewServer(api.Backend{DB: db, FS: store}, version, dom, nil, api.Deployment{DataDir: dir, Audit: l})
	t.Cleanup(mux.Drain)
	if exit, out, errOut := run("on"); exit != 0 || out != "on\n" || errOut != "" {
		t.Fatalf("on: exit %d, stdout %q, stderr %q", exit, out, errOut)
	}
	noAuditFile(t, dir)
	if l.On() {
		t.Fatal("the command reached the running log; it stores the switch only")
	}
	if exit, out, _ := run("status"); exit != 0 || out != "on\n" {
		t.Fatalf("status after on: exit %d, stdout %q", exit, out)
	}
	mux.RereadAuditLog()
	if !l.On() {
		t.Fatal("the reread left the log off")
	}
	got := auditEntriesIn(t, dir)
	if len(got) != 1 || got[0].Action != auditlog.ActAuditOn || got[0].ActorKind != auditlog.KindOperator {
		t.Fatalf("entries after on and a reread: %+v, want audit-on by the operator", got)
	}
	if exit, out, _ := run("off"); exit != 0 || out != "off\n" {
		t.Fatalf("off: exit %d, stdout %q", exit, out)
	}
	if !l.On() {
		t.Fatal("the command reached the running log; it stores the switch only")
	}
	mux.RereadAuditLog()
	if l.On() {
		t.Fatal("the reread left the log on")
	}
	got = auditEntriesIn(t, dir)
	if last := got[len(got)-1]; last.Action != auditlog.ActAuditOff || last.ActorKind != auditlog.KindOperator {
		t.Fatalf("last entry %+v, want audit-off by the operator", last)
	}
	mux.RereadAuditLog()
	if n := len(auditEntriesIn(t, dir)); n != len(got) {
		t.Fatalf("a reread with nothing to follow wrote %d entries", n-len(got))
	}
}

// The log stays open until the volume closes, after the listeners' graceful
// shutdown, so a request that finishes after Drain still has its entry
// written.
func TestTheLogIsClosedAfterShutdown(t *testing.T) {
	dir := t.TempDir()
	db, store := openTestVolume(t, dir)
	if err := api.SetAuditLogSwitch(db, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	l := startAuditLog(dir, db, store, false)
	up := upkeep{bg: new(sync.WaitGroup), audit: l}

	drained := make(chan struct{})
	entered := make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-drained
		l.Append(auditlog.Entry{ActorKind: auditlog.KindUser, Actor: "late", Action: auditlog.ActShareCreated})
		w.WriteHeader(http.StatusNoContent)
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		serveUntilShutdown(ctx, func() { close(drained) }, serverRun{srv, func() error { return srv.Serve(ln) }})
	}()
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String() + "/")
		if err == nil {
			resp.Body.Close()
		}
	}()
	<-entered
	cancel()
	<-served
	closeVolume(api.Backend{DB: db, FS: store}, up)
	found := false
	for _, e := range auditEntriesIn(t, dir) {
		found = found || e.Actor == "late"
	}
	if !found {
		t.Fatal("the entry of a request that finished after Drain was not written")
	}
}

// closeVolume gives up on a log whose file does not answer, rather than
// holding the shutdown.
func TestClosingTheLogIsBounded(t *testing.T) {
	was := auditCloseLimit
	auditCloseLimit = 50 * time.Millisecond
	t.Cleanup(func() { auditCloseLimit = was })
	release := make(chan struct{})
	defer close(release)
	start := time.Now()
	closeAuditLog(func() { <-release })
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("closing a stalled log took %s", took)
	}
}
