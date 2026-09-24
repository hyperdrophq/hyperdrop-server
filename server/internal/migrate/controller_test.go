package migrate_test

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/migrate"
	"hyperdrop/server/internal/sharefs"
)

// testSource is the migration Source over one server's rows and bytes, the
// same pair the API wires into its own controller.
type testSource struct {
	db *metadb.DB
	fs *sharefs.FS
}

func (s testSource) Fingerprints() (map[string]metadb.Fingerprint, error) {
	return s.db.Fingerprints()
}
func (s testSource) Export(id string) (metadb.ShareRecord, error) { return s.db.Export(id) }
func (s testSource) ExportUsers() ([]metadb.UserRecord, error)    { return s.db.ExportUsers() }

func (s testSource) OpenFile(id, rel string) (io.ReadCloser, int64, error) {
	f, fi, err := s.fs.Open(id, rel)
	if err != nil {
		return nil, 0, err
	}
	return f, fi.Size(), nil
}

func (s testSource) ThumbSlugs(id string) (map[string]bool, error) { return s.fs.ThumbSlugs(id) }
func (s testSource) Thumb(id, slug string) ([]byte, error)         { return s.fs.Thumb(id, slug) }
func (s testSource) Secret() []byte                                { return s.fs.Secret() }
func (s testSource) SetReadOnly(v bool)                            { s.fs.SetReadOnly(v) }
func (s testSource) ServerID() string                              { return s.fs.ServerID() }
func (s testSource) SchemaVersion() int                            { return metadb.SchemaVersion }
func (s testSource) Totals() (int, int64, error)                   { return s.db.Totals() }

// sourceServer builds a populated source volume with one admin on it.
func sourceServer(t *testing.T) testSource {
	t.Helper()
	db, fs := backend(t, t.TempDir())
	if err := db.EnsureAdmin("", "source-admin-password"); err != nil {
		t.Fatal(err)
	}
	return testSource{db: db, fs: fs}
}

func addShare(t *testing.T, src testSource, name string, body []byte) string {
	t.Helper()
	d, err := src.db.CreateShare(metadb.CreateOptions{Name: name, Owner: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.fs.Write(d.ID, "f.bin", bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	c, err := src.fs.Commit(d.ID, "f.bin", int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.db.CommitFile(metadb.CommitInput{ShareID: d.ID, Path: "f.bin",
		Size: c.Size, SHA256: c.SHA256, Mime: c.Mime}); err != nil {
		t.Fatal(err)
	}
	return d.ID
}

func TestControllerCopiesEverything(t *testing.T) {
	src := sourceServer(t)
	// Two shares over ONE blob, so the run also proves dedup survives the move.
	payload := bytes.Repeat([]byte("m"), 2048)
	addShare(t, src, "one", payload)
	addShare(t, src, "two", payload)

	url, adminToken, _ := destination(t)
	c := migrate.NewClient(url, adminToken)
	ct := migrate.NewController(src, c, filepath.Join(t.TempDir(), "migration.json"), testVersion)
	if err := ct.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	got, err := c.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want, err := src.Fingerprints()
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
	// and the cutover are both refused as "already migrating", which is
	// exactly what a live two-server run hits.
	if st.Active() {
		t.Fatal("a converged copy still reports as Active")
	}
	if st.BytesDone == 0 || st.BytesTotal == 0 {
		t.Fatalf("progress never advanced: %+v", st)
	}
}

func TestControllerIsIdempotent(t *testing.T) {
	src := sourceServer(t)
	addShare(t, src, "one", []byte("data"))

	url, adminToken, _ := destination(t)
	statePath := filepath.Join(t.TempDir(), "migration.json")
	for i := 0; i < 2; i++ {
		ct := migrate.NewController(src, migrate.NewClient(url, adminToken), statePath, testVersion)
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
	src := sourceServer(t)
	keep := addShare(t, src, "keep", []byte("x"))
	share := addShare(t, src, "share", []byte("y"))

	url, adminToken, _ := destination(t)
	statePath := filepath.Join(t.TempDir(), "migration.json")
	if err := migrate.NewController(src, migrate.NewClient(url, adminToken), statePath, testVersion).
		Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := src.db.DeleteShare(share); err != nil {
		t.Fatal(err)
	}
	if err := src.fs.RemoveShare(share); err != nil {
		t.Fatal(err)
	}
	if err := migrate.NewController(src, migrate.NewClient(url, adminToken), statePath, testVersion).
		Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	fps := destFingerprints(t, url, statePath)
	if _, resurrected := fps[share]; resurrected {
		t.Fatal("a share deleted on the source is still live on the destination")
	}
	if _, ok := fps[keep]; !ok {
		t.Fatal("the surviving share was deleted")
	}
}

func TestCancelStopsTheRun(t *testing.T) {
	src := sourceServer(t)
	for i := 0; i < 5; i++ {
		addShare(t, src, "s", []byte{byte(i)})
	}
	url, adminToken, _ := destination(t)
	ct := migrate.NewController(src, migrate.NewClient(url, adminToken),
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
// persisted: a crash mid-cutover must not come back writable.
func TestCutoverFreezesAndPersists(t *testing.T) {
	src := sourceServer(t)
	addShare(t, src, "one", []byte("data"))

	url, adminToken, _ := destination(t)
	statePath := filepath.Join(t.TempDir(), "migration.json")
	ct := migrate.NewController(src, migrate.NewClient(url, adminToken), statePath, testVersion)
	if err := ct.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := ct.Cutover(context.Background(), "", nil, ddns.State{}); err != nil {
		t.Fatalf("Cutover: %v", err)
	}
	if !src.fs.ReadOnly() {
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
		t.Fatal("read-only was not persisted: a crashed source would accept writes")
	}
}

// recordingTransport calls hit whenever a request's path contains on, then
// passes every request through to base unchanged.
type recordingTransport struct {
	base http.RoundTripper
	on   string
	hit  func()
}

func (r recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.Contains(req.URL.Path, r.on) {
		r.hit()
	}
	return r.base.RoundTrip(req)
}

// refusingTransport answers every request whose path contains on with a
// fixed 4xx response and passes everything else through: the shape a
// destination that refuses the handover on the merits takes, which the
// client's retry wrapper does not retry.
type refusingTransport struct {
	base   http.RoundTripper
	on     string
	status int
}

func (r refusingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.Contains(req.URL.Path, r.on) {
		return &http.Response{
			StatusCode: r.status,
			Body:       io.NopCloser(strings.NewReader(`{"error":"refused","code":"domain"}`)),
			Header:     make(http.Header),
			Request:    req,
		}, nil
	}
	return r.base.RoundTrip(req)
}

// BeforeHandover must run before Finalize is even attempted, and
// AfterHandover only once Finalize has answered: stopping this server's own
// heartbeat any later than BeforeHandover would leave a window where both
// this server and the destination post for the same name, and resuming it
// any earlier than AfterHandover would leave a window where neither does.
func TestCutoverCallsBeforeAndAfterHandoverInOrder(t *testing.T) {
	src := sourceServer(t)
	addShare(t, src, "one", []byte("data"))

	url, adminToken, _ := destination(t)
	c := migrate.NewClient(url, adminToken)
	var seq atomic.Int32
	var beforeAt, finalizeAt, afterAt int32
	c.HTTP = &http.Client{Transport: recordingTransport{
		base: http.DefaultTransport, on: "/api/migrate/finalize",
		hit: func() { finalizeAt = seq.Add(1) },
	}}

	ct := migrate.NewController(src, c, filepath.Join(t.TempDir(), "migration.json"), testVersion)
	if err := ct.Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	ct.BeforeHandover = func() { beforeAt = seq.Add(1) }
	var gotErr error
	sawErrSet := false
	ct.AfterHandover = func(err error) { afterAt = seq.Add(1); gotErr = err; sawErrSet = true }

	free := ddns.State{Name: "alice", Token: "tok-123"}
	if err := ct.Cutover(context.Background(), "", nil, free); err != nil {
		t.Fatalf("Cutover: %v", err)
	}
	if !sawErrSet {
		t.Fatal("AfterHandover never ran")
	}
	if gotErr != nil {
		t.Fatalf("AfterHandover got a non-nil error for a successful finalize: %v", gotErr)
	}
	if !(beforeAt < finalizeAt && finalizeAt < afterAt) {
		t.Fatalf("hooks fired out of order: before=%d finalize=%d after=%d",
			beforeAt, finalizeAt, afterAt)
	}
}

// A destination that refuses the handover must still leave AfterHandover a
// non-nil error, which is what the caller uses to decide the name stays with
// this server rather than being silently dropped.
func TestFailedFinalizeStillCallsAfterHandoverWithTheError(t *testing.T) {
	src := sourceServer(t)
	addShare(t, src, "one", []byte("data"))

	url, adminToken, _ := destination(t)
	c := migrate.NewClient(url, adminToken)
	c.HTTP = &http.Client{Transport: refusingTransport{
		base: http.DefaultTransport, on: "/api/migrate/finalize", status: http.StatusConflict}}

	ct := migrate.NewController(src, c, filepath.Join(t.TempDir(), "migration.json"), testVersion)
	if err := ct.Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	before, after := false, false
	var gotErr error
	ct.BeforeHandover = func() { before = true }
	ct.AfterHandover = func(err error) { after = true; gotErr = err }

	free := ddns.State{Name: "alice", Token: "tok-123"}
	if err := ct.Cutover(context.Background(), "", nil, free); err == nil {
		t.Fatal("Cutover succeeded despite the destination refusing finalize")
	}
	if !before {
		t.Fatal("BeforeHandover did not fire")
	}
	if !after {
		t.Fatal("AfterHandover did not fire on a failed finalize")
	}
	if gotErr == nil {
		t.Fatal("AfterHandover got a nil error for a failed finalize")
	}
}

// destFingerprints reads the destination's state using the session token the
// migration persisted, which is the only credential that still works once the
// users import has replaced the destination's accounts.
func destFingerprints(t *testing.T, url, statePath string) map[string]metadb.Fingerprint {
	t.Helper()
	st, err := migrate.LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.DestToken == "" {
		t.Fatal("no session token was persisted: a resumed migration could not authenticate")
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
// to present the persisted session token: if it ever went back to the
// handshake, every resume would 401 and the migration could never finish.
func TestResumeCannotRelyOnTheDestinationAdminToken(t *testing.T) {
	src := sourceServer(t)
	addShare(t, src, "one", []byte("data"))

	url, adminToken, schema := destination(t)
	statePath := filepath.Join(t.TempDir(), "migration.json")
	if err := migrate.NewController(src, migrate.NewClient(url, adminToken), statePath, testVersion).
		Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	// The destination's original admin token is dead by now, so prove it.
	dead := migrate.NewClient(url, adminToken)
	if err := dead.OpenSession(context.Background(), src.ServerID(), testVersion, schema, 0, 0); err == nil {
		t.Fatal("the destination's pre-import admin token still opens a session")
	}

	// A resumed run must nevertheless succeed, via the persisted session token.
	if err := migrate.NewController(src, migrate.NewClient(url, adminToken), statePath, testVersion).
		Run(context.Background()); err != nil {
		t.Fatalf("resume failed: it fell back to the dead admin token: %v", err)
	}
}

// Convergence is not decoration: after one run the planner must find NOTHING
// left to do, or Run burns every pass in its cap and Cutover freezes the source
// far longer than it needs to. A live 14-share migration did 140 share-copies
// before fingerprints compared content instead of file timestamps.
//
// Asserted against the planner rather than a progress counter: FilesDone now
// means "shares reconciled", which reads N-of-N whether this pass copied them
// or found them already there: true, but useless for telling the two apart.
func TestSecondRunCopiesNothing(t *testing.T) {
	src := sourceServer(t)
	for i := 0; i < 3; i++ {
		addShare(t, src, "s", []byte{byte(i), 0x42})
	}
	url, adminToken, _ := destination(t)
	statePath := filepath.Join(t.TempDir(), "migration.json")

	if err := migrate.NewController(src, migrate.NewClient(url, adminToken), statePath, testVersion).
		Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	srcFps, err := src.Fingerprints()
	if err != nil {
		t.Fatal(err)
	}
	st, err := migrate.LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	destFps, err := migrate.NewClient(url, st.DestToken).State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if actions := migrate.PlanShares(srcFps, destFps); len(actions) != 0 {
		t.Fatalf("an unchanged source still plans %d action(s): the delta never "+
			"converges and every pass re-copies everything: %+v", len(actions), actions)
	}
}

// Progress must reach its own total, and identical content across shares is
// exactly where a meter slips.
//
// bytesTotal sums committed FILE sizes, so content shared by two shares counts
// twice; a meter counting what is TRANSFERRED counts it once. A local run of
// 4 shares over one piece of content would then finish at 300 KB of 1.2 MB,
// 25%, and only look right when the content happened to be distinct.
func TestProgressReachesTotalWithDedup(t *testing.T) {
	src := sourceServer(t)
	shared := bytes.Repeat([]byte("identical"), 512)
	for i := 0; i < 4; i++ {
		addShare(t, src, "dup", shared)
	}

	url, adminToken, _ := destination(t)
	ct := migrate.NewController(src, migrate.NewClient(url, adminToken),
		filepath.Join(t.TempDir(), "migration.json"), testVersion)
	if err := ct.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := ct.Snapshot()
	if st.BytesTotal == 0 {
		t.Fatal("no total to measure against")
	}
	if st.BytesDone != st.BytesTotal {
		t.Fatalf("finished at %d of %d bytes (%d%%): the meter cannot reach its own "+
			"total when two shares hold the same content", st.BytesDone, st.BytesTotal,
			st.BytesDone*100/st.BytesTotal)
	}
	if st.FilesDone != st.FilesTotal || st.FilesTotal != 4 {
		t.Fatalf("shares %d of %d, want 4 of 4", st.FilesDone, st.FilesTotal)
	}
}

// A converged re-run has nothing to do, and must say so as "all of them done",
// not "none done". Accumulating across passes is what produces "140 of 14".
func TestConvergedRunReportsEverythingDone(t *testing.T) {
	src := sourceServer(t)
	for i := 0; i < 3; i++ {
		addShare(t, src, "s", []byte{byte(i), 0x7f})
	}
	url, adminToken, _ := destination(t)
	statePath := filepath.Join(t.TempDir(), "migration.json")

	if err := migrate.NewController(src, migrate.NewClient(url, adminToken), statePath, testVersion).
		Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	second := migrate.NewController(src, migrate.NewClient(url, adminToken), statePath, testVersion)
	if err := second.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := second.Snapshot()
	if st.FilesDone != 3 || st.FilesTotal != 3 {
		t.Fatalf("converged run reports %d of %d shares, want 3 of 3", st.FilesDone, st.FilesTotal)
	}
	if st.BytesDone != st.BytesTotal {
		t.Fatalf("converged run reports %d of %d bytes", st.BytesDone, st.BytesTotal)
	}
}

// Progress must never exceed its total, whatever order passes land in.
func TestProgressNeverExceedsTotal(t *testing.T) {
	src := sourceServer(t)
	addShare(t, src, "a", []byte("aaaa"))
	addShare(t, src, "b", []byte("bbbb"))
	url, adminToken, _ := destination(t)
	statePath := filepath.Join(t.TempDir(), "migration.json")
	for i := 0; i < 3; i++ {
		ct := migrate.NewController(src, migrate.NewClient(url, adminToken), statePath, testVersion)
		if err := ct.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		st := ct.Snapshot()
		if st.BytesDone > st.BytesTotal || st.FilesDone > st.FilesTotal {
			t.Fatalf("run %d overshot: %d/%d bytes, %d/%d shares",
				i, st.BytesDone, st.BytesTotal, st.FilesDone, st.FilesTotal)
		}
	}
}

// flakyTransport fails the first `fail` requests whose path contains `on`,
// then behaves normally: a destination that blinks, not one that is gone.
type flakyTransport struct {
	base http.RoundTripper
	on   string
	fail int
	mu   sync.Mutex
}

func (f *flakyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	if strings.Contains(r.URL.Path, f.on) && f.fail > 0 {
		f.fail--
		f.mu.Unlock()
		return nil, fmt.Errorf("simulated network failure")
	}
	f.mu.Unlock()
	return f.base.RoundTrip(r)
}

// A blip on the SHARE-RECORD PUT must stall and retry, exactly like a blip on a
// blob upload, not abort the migration.
//
// PutShare was the one call in copyShare that skipped the retry wrapper, so a
// dropped connection there ended the whole run. The happy path cannot see it;
// it took interrupting a live copy to surface it, and this pins it cheaply.
func TestTransientShareImportFailureRetries(t *testing.T) {
	src := sourceServer(t)
	addShare(t, src, "one", []byte("share record retry"))

	url, adminToken, _ := destination(t)
	c := migrate.NewClient(url, adminToken)
	c.HTTP = &http.Client{Transport: &flakyTransport{
		base: http.DefaultTransport, on: "/api/migrate/shares/", fail: 2}}

	ct := migrate.NewController(src, c, filepath.Join(t.TempDir(), "migration.json"), testVersion)
	migrate.SetRetryWait(ct, 10*time.Millisecond)

	if err := ct.Run(context.Background()); err != nil {
		t.Fatalf("a transient failure on the share import aborted the migration: %v", err)
	}
	if st := ct.Snapshot(); st.Phase != migrate.PhaseCopied {
		t.Fatalf("phase = %q, want %q", st.Phase, migrate.PhaseCopied)
	}
}

// cuttingTransport lets the first `cut` blob PUTs deliver a prefix and then
// die, exactly as a killed destination does: bytes land and are staged, the
// connection drops mid-body.
type cuttingTransport struct {
	base  http.RoundTripper
	after int64
	cut   int
	mu    sync.Mutex
}

func (f *cuttingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	cutting := strings.Contains(r.URL.Path, "/api/migrate/blobs/") && r.Method == "PUT" && f.cut > 0
	if cutting {
		f.cut--
	}
	f.mu.Unlock()
	if cutting && r.Body != nil {
		// Deliver a prefix, then break the stream.
		r.Body = io.NopCloser(io.MultiReader(
			io.LimitReader(r.Body, f.after), errReader{}))
	}
	return f.base.RoundTrip(r)
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, fmt.Errorf("connection cut mid-blob") }

// A blob interrupted MID-UPLOAD must resume from what the destination staged.
//
// The destination keeps a partial on purpose, which is what makes resume
// possible, so an attempt that restarts at offset 0 gets 409 "offset
// mismatch". That is a 4xx, which the retry wrapper treated as a refusal on the
// merits, so the migration died permanently at exactly the moment resume is
// supposed to save it. Only killing a destination mid-blob reveals this.
func TestBlobResumesFromTheDestinationsOffset(t *testing.T) {
	src := sourceServer(t)
	payload := bytes.Repeat([]byte("resume me "), 300_000) // ~3 MB, worth cutting
	addShare(t, src, "big", payload)

	url, adminToken, _ := destination(t)
	c := migrate.NewClient(url, adminToken)
	c.HTTP = &http.Client{Transport: &cuttingTransport{
		base: http.DefaultTransport, after: 1 << 20, cut: 1}}

	ct := migrate.NewController(src, c, filepath.Join(t.TempDir(), "migration.json"), testVersion)
	migrate.SetRetryWait(ct, 10*time.Millisecond)

	if err := ct.Run(context.Background()); err != nil {
		t.Fatalf("a blob cut mid-upload did not resume: %v", err)
	}
	if st := ct.Snapshot(); st.Phase != migrate.PhaseCopied {
		t.Fatalf("phase = %q, want %q", st.Phase, migrate.PhaseCopied)
	}
}

// Accounts must be re-pushed at cutover, not only seeded at the start.
//
// The delta pass compares SHARES; users are copied once. So a token minted, a
// password changed or a user added while the copy ran never reached the
// destination, and the owner finds their own token rejected the moment the
// domain moved. 
func TestCutoverResyncsAccounts(t *testing.T) {
	src := sourceServer(t)
	addShare(t, src, "one", []byte("data"))

	url, adminToken, _ := destination(t)
	statePath := filepath.Join(t.TempDir(), "migration.json")
	ct := migrate.NewController(src, migrate.NewClient(url, adminToken), statePath, testVersion)
	if err := ct.Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	// A credential minted AFTER the seed, exactly what a login or a setup
	// re-run does mid-migration.
	late, err := src.db.MintToken(metadb.DefaultAdminName, "minted-after-the-seed")
	if err != nil {
		t.Fatal(err)
	}

	if err := ct.Cutover(context.Background(), "", nil, ddns.State{}); err != nil {
		t.Fatalf("Cutover: %v", err)
	}

	// The late token must authenticate against the destination.
	req, err := http.NewRequest("GET", url+"/api/shares", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+late)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("a token minted after the seed got %d from the destination: every "+
			"credential change made during the copy is lost", resp.StatusCode)
	}
}

// aTile is a real, decodable JPEG: the server refuses anything else under
// thumbs/.
func aTile(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 8, 6))
	img.Set(0, 0, color.RGBA{R: 10, G: 20, B: 30, A: 255})
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, nil); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A migrated gallery must arrive with its pictures. The tiles are not file
// entries, so they ride their own request after the record, and this asserts
// the source actually offers them.
func TestMigrationCopiesAShareSidecars(t *testing.T) {
	src := sourceServer(t)
	d, err := src.db.CreateShare(metadb.CreateOptions{
		Name: "Trip", Owner: "admin", Media: true,
		Files: []metadb.PendingFile{{Path: "a.jpg", Size: 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// A tile has to name a file the share holds and be a decodable JPEG, so
	// the share is created with one and the tile is a real picture.
	tile := aTile(t)
	if err := src.fs.SetThumb(d.ID, d.Files[0].Slug, tile); err != nil {
		t.Fatal(err)
	}

	held, err := src.ThumbSlugs(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(held) != 1 || !held[d.Files[0].Slug] {
		t.Fatalf("ThumbSlugs = %v, want the one tile", held)
	}
	got, err := src.Thumb(d.ID, d.Files[0].Slug)
	if err != nil {
		t.Fatalf("Thumb: %v", err)
	}
	if !bytes.Equal(got, tile) {
		t.Fatalf("tile = %d bytes, want %d", len(got), len(tile))
	}
	// And the pair satisfies the controller's Source, which is what keeps
	// the two from drifting.
	var _ migrate.Source = src
}
