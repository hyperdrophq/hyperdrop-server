package main

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/metadb"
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
// HYPERDROP_AUDIT_LOG set to v.
func auditBoot(t *testing.T, v string) bootConfig {
	t.Helper()
	env := map[string]string{"HYPERDROP_ALLOW_PRIVATE": "1", "HYPERDROP_AUDIT_LOG": v}
	bc, err := resolveBoot(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	return bc
}

func TestInstallTimeChoice(t *testing.T) {
	bc := auditBoot(t, "1")
	if !bc.AuditLog || bc.AuditLogErr != nil {
		t.Fatalf("HYPERDROP_AUDIT_LOG=1 reads as %v, %v", bc.AuditLog, bc.AuditLogErr)
	}
	if bc := auditBoot(t, ""); bc.AuditLog || bc.AuditLogErr != nil {
		t.Fatalf("HYPERDROP_AUDIT_LOG unset reads as %v, %v", bc.AuditLog, bc.AuditLogErr)
	}
	if bc := auditBoot(t, "maybe"); bc.AuditLogErr == nil {
		t.Fatal("HYPERDROP_AUDIT_LOG=maybe read without an error")
	}

	t.Setenv("HYPERDROP_ADMIN_USER", "owner")
	t.Setenv("HYPERDROP_ADMIN_PASSWORD", "pw")
	dir := t.TempDir()
	db, store := openTestVolume(t, dir)
	defer db.Close()
	seeded, err := seedAdmin(db, false, bc.AuditLog)
	if err != nil || !seeded {
		t.Fatalf("seedAdmin on a new volume = %v, %v; want seeded", seeded, err)
	}
	l := startAuditLog(dir, db, store, seeded)
	if !l.On() {
		t.Fatal("the install's choice left the log off")
	}
	l.Close()
	got := auditEntriesIn(t, dir)
	if len(got) == 0 || got[0].Action != auditlog.ActAuditOn || got[0].ActorKind != auditlog.KindSystem {
		t.Fatalf("entries %+v, want audit-on by the system first", got)
	}

	// A volume that already has an administrator keeps its switch.
	dir = t.TempDir()
	db2, store2 := openTestVolume(t, dir)
	defer db2.Close()
	if err := db2.EnsureAdmin("owner", "pw"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HYPERDROP_ADMIN_PASSWORD", "pw")
	seeded, err = seedAdmin(db2, false, true)
	if err != nil || seeded {
		t.Fatalf("seedAdmin on a volume with an administrator = %v, %v; want not seeded", seeded, err)
	}
	if on, err := api.AuditLogOn(db2); err != nil || on {
		t.Fatalf("the variable turned the switch on an existing volume: %v, %v", on, err)
	}
	l = startAuditLog(dir, db2, store2, seeded)
	if l.On() {
		t.Error("the log is on for an existing volume the variable cannot reach")
	}
	l.Close()
	noAuditFile(t, dir)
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
