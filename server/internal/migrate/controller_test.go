package migrate_test

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"hyperdrop/server/internal/migrate"
	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
)

// sourceServer builds a populated source store plus its users manager.
func sourceServer(t *testing.T) (*store.Store, *users.Manager) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	um, err := users.Load(filepath.Join(dir, "users"))
	if err != nil {
		t.Fatal(err)
	}
	if err := um.EnsureAdmin("source-admin-password"); err != nil {
		t.Fatal(err)
	}
	return st, um
}

func addShare(t *testing.T, st *store.Store, name string, body []byte) string {
	t.Helper()
	sh, err := st.CreateShare(store.CreateOptions{Name: name, Owner: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddFile(sh.ID, "f.bin", bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatal(err)
	}
	return sh.ID
}

func TestControllerCopiesEverything(t *testing.T) {
	src, um := sourceServer(t)
	// Two shares over ONE blob, so the run also proves dedup survives the move.
	payload := bytes.Repeat([]byte("m"), 2048)
	addShare(t, src, "one", payload)
	addShare(t, src, "two", payload)

	url, adminToken := destination(t)
	c := migrate.NewClient(url, adminToken)
	ct := migrate.NewController(src, um, c, filepath.Join(t.TempDir(), "migration.json"), testVersion)
	if err := ct.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	got, err := c.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want, err := src.ShareFingerprints()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("destination has %d shares, source has %d", len(got), len(want))
	}
	st := ct.Snapshot()
	if st.Phase != migrate.PhaseCopied {
		t.Fatalf("phase after Run = %q, want %q", st.Phase, migrate.PhaseCopied)
	}
	// A converged copy must NOT read as still-running, or a second delta pass
	// and the cutover are both refused as "already migrating" — which is
	// exactly what a live two-server run hit.
	if st.Active() {
		t.Fatal("a converged copy still reports as Active")
	}
	if st.BytesDone == 0 || st.BytesTotal == 0 {
		t.Fatalf("progress never advanced: %+v", st)
	}
}

func TestControllerIsIdempotent(t *testing.T) {
	src, um := sourceServer(t)
	addShare(t, src, "one", []byte("data"))

	url, adminToken := destination(t)
	statePath := filepath.Join(t.TempDir(), "migration.json")
	for i := 0; i < 2; i++ {
		ct := migrate.NewController(src, um, migrate.NewClient(url, adminToken), statePath, testVersion)
		if err := ct.Run(context.Background()); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
	}

	// Re-use the PERSISTED session token: the destination's own admin token
	// died with the users import, so the handshake is a one-time affair.
	fps := destFingerprints(t, url, statePath)
	if len(fps) != 1 {
		t.Fatalf("second run duplicated shares: %v", fps)
	}
}

// The privacy case, end to end: a share deleted on the source between passes
// must be deleted on the destination, not left with working links.
func TestControllerPropagatesADeleteBetweenPasses(t *testing.T) {
	src, um := sourceServer(t)
	keep := addShare(t, src, "keep", []byte("x"))
	drop := addShare(t, src, "drop", []byte("y"))

	url, adminToken := destination(t)
	statePath := filepath.Join(t.TempDir(), "migration.json")
	if err := migrate.NewController(src, um, migrate.NewClient(url, adminToken), statePath, testVersion).
		Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := src.Delete(drop); err != nil {
		t.Fatal(err)
	}
	if err := migrate.NewController(src, um, migrate.NewClient(url, adminToken), statePath, testVersion).
		Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	fps := destFingerprints(t, url, statePath)
	if _, resurrected := fps[drop]; resurrected {
		t.Fatal("a share deleted on the source is still live on the destination")
	}
	if _, ok := fps[keep]; !ok {
		t.Fatal("the surviving share was deleted")
	}
}

func TestCancelStopsTheRun(t *testing.T) {
	src, um := sourceServer(t)
	for i := 0; i < 5; i++ {
		addShare(t, src, "s", []byte{byte(i)})
	}
	url, adminToken := destination(t)
	ct := migrate.NewController(src, um, migrate.NewClient(url, adminToken),
		filepath.Join(t.TempDir(), "migration.json"), testVersion)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled: Run must give up, not copy five shares
	if err := ct.Run(ctx); err == nil {
		t.Fatal("Run on a cancelled context returned nil")
	}
	if got := ct.Snapshot().Phase; got != migrate.PhaseCancelled {
		t.Fatalf("phase = %q, want %q", got, migrate.PhaseCancelled)
	}
}

// Cutover freezes the source before it does anything else, and that freeze is
// persisted — a crash mid-cutover must not come back writable.
func TestCutoverFreezesAndPersists(t *testing.T) {
	src, um := sourceServer(t)
	addShare(t, src, "one", []byte("data"))

	url, adminToken := destination(t)
	statePath := filepath.Join(t.TempDir(), "migration.json")
	ct := migrate.NewController(src, um, migrate.NewClient(url, adminToken), statePath, testVersion)
	if err := ct.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := ct.Cutover(context.Background(), "", nil); err != nil {
		t.Fatalf("Cutover: %v", err)
	}
	if !src.ReadOnly() {
		t.Fatal("the source is still accepting writes after cutover")
	}
	if ct.Snapshot().Phase != migrate.PhaseDone {
		t.Fatalf("phase = %q, want done", ct.Snapshot().Phase)
	}
	reloaded, err := migrate.LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.ReadOnly {
		t.Fatal("read-only was not persisted — a crashed source would accept writes")
	}
}

// destFingerprints reads the destination's state using the session token the
// migration persisted, which is the only credential that still works once the
// users import has replaced the destination's accounts.
func destFingerprints(t *testing.T, url, statePath string) map[string]store.Fingerprint {
	t.Helper()
	st, err := migrate.LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.DestToken == "" {
		t.Fatal("no session token was persisted — a resumed migration could not authenticate")
	}
	c := migrate.NewClient(url, st.DestToken)
	fps, err := c.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return fps
}

// The handshake works exactly ONCE per destination: the seed replaces the
// destination's accounts with the source's, which permanently kills the admin
// token the handshake is authenticated with. A resumed migration therefore has
// to present the persisted session token — if it ever went back to the
// handshake, every resume would 401 and the migration could never finish.
func TestResumeCannotRelyOnTheDestinationAdminToken(t *testing.T) {
	src, um := sourceServer(t)
	addShare(t, src, "one", []byte("data"))

	url, adminToken := destination(t)
	statePath := filepath.Join(t.TempDir(), "migration.json")
	if err := migrate.NewController(src, um, migrate.NewClient(url, adminToken), statePath, testVersion).
		Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	// The destination's original admin token is now dead — prove it.
	dead := migrate.NewClient(url, adminToken)
	if err := dead.OpenSession(context.Background(), src.ServerID(), testVersion, 1, 0, 0); err == nil {
		t.Fatal("the destination's pre-import admin token still opens a session")
	}

	// A resumed run must nevertheless succeed, via the persisted session token.
	if err := migrate.NewController(src, um, migrate.NewClient(url, adminToken), statePath, testVersion).
		Run(context.Background()); err != nil {
		t.Fatalf("resume failed — it fell back to the dead admin token: %v", err)
	}
}

// Convergence is not decoration: onePass must actually report "nothing left to
// do", or Run burns every pass in its cap and Cutover freezes the source for
// far longer than it needs to. A live 14-share migration did 140 share-copies
// before fingerprints compared content instead of file timestamps.
func TestSecondRunCopiesNothing(t *testing.T) {
	src, um := sourceServer(t)
	for i := 0; i < 3; i++ {
		addShare(t, src, "s", []byte{byte(i), 0x42})
	}
	url, adminToken := destination(t)
	statePath := filepath.Join(t.TempDir(), "migration.json")

	first := migrate.NewController(src, um, migrate.NewClient(url, adminToken), statePath, testVersion)
	if err := first.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	copiedFirst := first.Snapshot().FilesDone

	second := migrate.NewController(src, um, migrate.NewClient(url, adminToken), statePath, testVersion)
	if err := second.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := second.Snapshot().FilesDone; got != 0 {
		t.Fatalf("an unchanged source re-copied %d share(s) on the second run "+
			"(first run copied %d) — the delta never converges", got, copiedFirst)
	}
}
