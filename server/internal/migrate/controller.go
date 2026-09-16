package migrate

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"time"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/store"
	"hyperdrop/server/internal/users"
)

// Source is the slice of *store.Store the controller needs — an interface so
// the controller can be reasoned about (and faked) without a whole server.
type Source interface {
	DropFingerprints() (map[string]store.Fingerprint, error)
	DropStates() (map[string]store.DropState, error)
	Get(id string) (store.Drop, error)
	FilePath(id, relPath string) (string, error)
	// SidecarNames and OpenSidecar carry a drop's DERIVED files: its poster,
	// and a gallery's tiles and dates. None is a file entry, so none rides
	// the blob stream, and a migration without them lands a gallery with an
	// empty grid.
	SidecarNames(id string) ([]string, error)
	OpenSidecar(id, name string) (io.ReadCloser, int64, error)
	Secret() []byte
	SetReadOnly(bool)
	ServerID() string
	SchemaVersion() (int, error)
	Usage() (store.DiskUsage, error)
}

const (
	// hashBatch bounds one /blobs/missing probe: large enough that a big drop
	// costs few round trips, small enough to stay inside the body cap.
	hashBatch = 1000
	// stallRetry is how long to wait before re-trying an unreachable
	// destination. Deliberately unbounded in count — abandoning a half-copied
	// migration because a VPS rebooted would be the worse outcome.
	stallRetry = 15 * time.Second
	// maxDeltaPasses bounds convergence. Each pass copies what changed during
	// the previous one, so it shrinks fast; this only stops a pathological
	// source written to faster than it can be read.
	maxDeltaPasses = 10
)

// Controller drives one migration from the source side.
type Controller struct {
	src       Source
	um        *users.Manager
	c         *Client
	statePath string
	version   string

	mu     sync.Mutex
	state  State
	cancel context.CancelFunc
	// retryWait is the stall backoff; overridden in tests so a stalled run
	// does not take a quarter of a minute per attempt.
	retryWait time.Duration

	// baseDone is the reconciled byte total — drops the destination is
	// confirmed to hold. inFlight is what has been pushed for the drop
	// currently being copied. Reported progress is the sum, so a single huge
	// drop still moves the bar while the final figure stays exact.
	baseDone int64
	inFlight int64

	// BeforeHandover and AfterHandover bracket the Finalize attempt. Both
	// nil-safe. BeforeHandover runs immediately before Finalize is sent, and
	// stops this server's own heartbeat for a free name; AfterHandover runs
	// with whatever Finalize returned, and resumes that heartbeat when it is
	// non-nil.
	//
	// The order (stop before attempting, resume only on failure) is what
	// keeps exactly one server ever heartbeating for a name: stopping only
	// once Finalize has SUCCEEDED would leave a window, between the
	// destination's own first heartbeat and this call returning, in which
	// both sides post for the same name. A window where NEITHER side posts
	// is tolerable, since a name survives sixty days of silence, so the
	// source yields the name before it is confirmed the destination has it.
	BeforeHandover func()
	AfterHandover  func(err error)
}

func NewController(src Source, um *users.Manager, c *Client, statePath, version string) *Controller {
	st, _ := LoadState(statePath)
	return &Controller{src: src, um: um, c: c, statePath: statePath, version: version,
		state: st, retryWait: stallRetry}
}

// Snapshot returns the current state — what GET /api/migrate serves.
func (ct *Controller) Snapshot() State {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	return ct.state
}

func (ct *Controller) set(mutate func(*State)) {
	ct.mu.Lock()
	mutate(&ct.state)
	snapshot := ct.state
	ct.mu.Unlock()
	if err := SaveState(ct.statePath, snapshot); err != nil {
		log.Printf("migrate: saving state: %v", err)
	}
}

// Cancel stops a running migration. Nothing on the source is altered by it —
// the source is never mutated except for its read-only flag, which this clears.
func (ct *Controller) Cancel() {
	ct.mu.Lock()
	cancel := ct.cancel
	ct.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	ct.src.SetReadOnly(false)
	ct.set(func(s *State) { s.Phase = PhaseCancelled; s.ReadOnly = false })
}

// Rollback leaves read-only. The caller points DNS back at the source FIRST —
// lifting the freeze while the world is still being sent elsewhere would accept
// writes nobody can reach.
func (ct *Controller) Rollback() {
	ct.src.SetReadOnly(false)
	ct.set(func(s *State) { s.Phase = PhaseCancelled; s.ReadOnly = false })
}

// Run performs the seed, the bulk copy and delta passes until the two sides
// agree. It does NOT cut over — that is a separate, user-confirmed step.
func (ct *Controller) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	ct.mu.Lock()
	ct.cancel = cancel
	ct.mu.Unlock()
	defer cancel()

	du, err := ct.src.Usage()
	if err != nil {
		return ct.fail(err)
	}
	fps, err := ct.src.DropFingerprints()
	if err != nil {
		return ct.fail(err)
	}
	ct.set(func(s *State) {
		s.Phase = PhasePreflight
		s.BytesTotal, s.FilesTotal = du.HyperdropBytes, int64(len(fps))
		s.BytesDone, s.FilesDone = 0, 0
		s.StartedAt, s.Err, s.StalledErr = time.Now(), "", ""
	})
	if err := ctx.Err(); err != nil {
		ct.set(func(s *State) { s.Phase = PhaseCancelled })
		return err
	}

	if err := ct.ensureSession(ctx, du.HyperdropBytes, int64(len(fps))); err != nil {
		return ct.fail(err)
	}

	// Seed: identity first, then accounts. Both are tiny and both must land
	// before any drop, so the destination is already "this server" by the time
	// the first link could resolve against it.
	ct.set(func(s *State) { s.Phase = PhaseSeed })
	if err := ct.retrying(ctx, func() error { return ct.c.PutIdentity(ctx, ct.src.Secret()) }); err != nil {
		return ct.fail(err)
	}
	list, err := ct.um.List()
	if err != nil {
		return ct.fail(err)
	}
	if err := ct.retrying(ctx, func() error { return ct.c.PutUsers(ctx, list) }); err != nil {
		return ct.fail(err)
	}

	ct.set(func(s *State) { s.Phase = PhaseBulk })
	for pass := 0; pass < maxDeltaPasses; pass++ {
		n, err := ct.onePass(ctx)
		if err != nil {
			return ct.fail(err)
		}
		if n == 0 {
			break
		}
		ct.set(func(s *State) { s.Phase = PhaseDelta })
	}
	ct.set(func(s *State) { s.Phase = PhaseCopied; s.CurrentDrop = "" })
	return nil
}

// ensureSession gets the controller an authenticated session, preferring one
// already open.
//
// This has to prefer the stored token, and the reason is not an optimisation.
// The handshake is authenticated with the DESTINATION's admin token — and the
// seed replaces the destination's accounts with the source's, which kills that
// token permanently. So the handshake works exactly once per destination: any
// resumed or re-run migration must present the session token it was given the
// first time. That token is persisted in migration.json for this purpose, and
// the destination keeps the session open until finalize.
func (ct *Controller) ensureSession(ctx context.Context, bytesExpected, dropsExpected int64) error {
	schema, err := ct.src.SchemaVersion()
	if err != nil {
		return fmt.Errorf("reading source schema: %w", err)
	}
	admin := ct.c.Token
	if tok := ct.Snapshot().DestToken; tok != "" {
		ct.c.Token = tok
		if _, err := ct.c.State(ctx); err == nil {
			return nil // the stored session is still live
		}
		ct.c.Token = admin // stale session; fall back to the handshake
	}
	if err := ct.retrying(ctx, func() error {
		return ct.c.OpenSession(ctx, ct.src.ServerID(), ct.version, schema, bytesExpected, dropsExpected)
	}); err != nil {
		return err
	}
	ct.set(func(s *State) { s.DestToken = ct.c.Token; s.DestBaseURL = ct.c.BaseURL })
	return nil
}

// Cutover freezes the source, runs a final delta, and hands the domain and its
// certificate to the destination.
//
// Read-only comes FIRST and is persisted before anything else: from here on the
// source must not accept a write it cannot forward, and a crash in the middle
// must not bring it back writable while DNS points elsewhere.
func (ct *Controller) Cutover(ctx context.Context, domain string, certs map[string][]byte, free ddns.State) error {
	ct.src.SetReadOnly(true)
	ct.set(func(s *State) { s.Phase = PhaseCutover; s.ReadOnly = true })

	// A cutover can be driven by a controller rehydrated after a restart, so it
	// cannot assume Run left a live session on this instance.
	if err := ct.ensureSession(ctx, 0, 0); err != nil {
		return ct.fail(err)
	}

	for pass := 0; pass < maxDeltaPasses; pass++ {
		n, err := ct.onePass(ctx)
		if err != nil {
			return ct.fail(err)
		}
		if n == 0 {
			break
		}
	}

	// Re-push the accounts. They are seeded once at the start, and the delta
	// pass only ever compares DROPS — so every credential change made while the
	// copy ran (a login on another device, a password change, a new user, a
	// re-run of setup minting a fresh token) would be silently left behind, and
	// the owner would find their own token rejected the moment the domain moved.
	// Cheap enough to do unconditionally: one PUT of a small JSON.
	list, err := ct.um.List()
	if err != nil {
		return ct.fail(err)
	}
	if err := ct.retrying(ctx, func() error { return ct.c.PutUsers(ctx, list) }); err != nil {
		return ct.fail(err)
	}

	if ct.BeforeHandover != nil {
		ct.BeforeHandover()
	}
	finalizeErr := ct.retrying(ctx, func() error { return ct.c.Finalize(ctx, domain, certs, free) })
	if ct.AfterHandover != nil {
		ct.AfterHandover(finalizeErr)
	}
	if finalizeErr != nil {
		return ct.fail(finalizeErr)
	}
	ct.set(func(s *State) { s.Phase = PhaseDone; s.CurrentDrop = "" })
	return nil
}

// onePass copies everything the destination is missing or holds stale, and
// deletes what the source no longer has. Returns how many actions it took, so
// the caller can loop until the two sides agree.
func (ct *Controller) onePass(ctx context.Context) (int, error) {
	srcStates, err := ct.src.DropStates()
	if err != nil {
		return 0, err
	}
	srcFps := make(map[string]store.Fingerprint, len(srcStates))
	for id, st := range srcStates {
		srcFps[id] = st.Fingerprint
	}
	var destFps map[string]store.Fingerprint
	if err := ct.retrying(ctx, func() error {
		var e error
		destFps, e = ct.c.State(ctx)
		return e
	}); err != nil {
		return 0, err
	}

	actions := PlanDrops(srcFps, destFps)

	// Progress is measured against what is RECONCILED, not against what has
	// been pushed: every drop the destination already matches counts as done
	// before this pass sends anything. Without that, a converged re-run would
	// report 0 of N and a deduped migration could never reach 100%.
	copying := make(map[string]bool, len(actions))
	for _, a := range actions {
		if !a.Delete {
			copying[a.DropID] = true
		}
	}
	var doneBytes, doneCount int64
	for id, st := range srcStates {
		if !copying[id] {
			doneBytes += st.Bytes
			doneCount++
		}
	}
	ct.mu.Lock()
	ct.baseDone, ct.inFlight = doneBytes, 0
	ct.mu.Unlock()
	ct.set(func(s *State) {
		s.BytesDone, s.FilesDone = doneBytes, doneCount
		s.BytesTotal, s.FilesTotal = totalBytes(srcStates), int64(len(srcStates))
	})

	for _, a := range actions {
		if err := ctx.Err(); err != nil {
			ct.set(func(s *State) { s.Phase = PhaseCancelled })
			return 0, err
		}
		ct.set(func(s *State) { s.CurrentDrop = a.DropID })
		if a.Delete {
			// A drop deleted on the source during the copy must not survive
			// here: its links would still resolve. Privacy, not tidiness.
			if err := ct.retrying(ctx, func() error { return ct.c.DeleteDrop(ctx, a.DropID) }); err != nil {
				return 0, err
			}
			continue
		}
		if err := ct.copyDrop(ctx, a.DropID); err != nil {
			return 0, err
		}
		// Fold this drop's weight into the reconciled total and drop the
		// provisional in-flight figure, so the two can never drift.
		ct.mu.Lock()
		ct.baseDone += srcStates[a.DropID].Bytes
		ct.inFlight = 0
		done := ct.baseDone
		ct.mu.Unlock()
		ct.set(func(s *State) { s.BytesDone = done; s.FilesDone++ })
	}
	return len(actions), nil
}

// totalBytes is the denominator: committed bytes across every drop, the same
// basis as DiskUsage.HyperdropBytes.
func totalBytes(states map[string]store.DropState) int64 {
	var n int64
	for _, st := range states {
		n += st.Bytes
	}
	return n
}

// copyDrop uploads whatever blobs the destination lacks, then the record.
func (ct *Controller) copyDrop(ctx context.Context, id string) error {
	sh, err := ct.src.Get(id)
	if errors.Is(err, store.ErrNotFound) {
		return nil // deleted between the plan and now; the next pass tidies up
	}
	if err != nil {
		return err
	}

	var hashes []string
	for _, f := range sh.Files {
		if !f.Pending && f.SHA256 != "" {
			hashes = append(hashes, f.SHA256)
		}
	}
	for start := 0; start < len(hashes); start += hashBatch {
		end := min(start+hashBatch, len(hashes))
		var missing []string
		if err := ct.retrying(ctx, func() error {
			var e error
			missing, e = ct.c.MissingBlobs(ctx, hashes[start:end])
			return e
		}); err != nil {
			return err
		}
		for _, hash := range missing {
			if err := ct.sendBlob(ctx, sh, hash); err != nil {
				return err
			}
		}
	}

	// Through retrying, like every other call to the destination. Calling
	// PutDrop directly made a transient network failure here ABORT the whole
	// migration instead of stalling it — the one call that skipped the retry
	// wrapper, and the exact opposite of what the rest of this file promises.
	// Only interrupting a copy mid-flight reveals it; the happy path never does.
	putDrop := func() ([]string, error) {
		var missing []string
		err := ct.retrying(ctx, func() error {
			var e error
			missing, e = ct.c.PutDrop(ctx, sh)
			return e
		})
		return missing, err
	}

	// A 409 naming blobs means one arrived between the probe and now (or a pass
	// raced); send those and retry once.
	missing, err := putDrop()
	if err != nil {
		return err
	}
	if len(missing) == 0 {
		return nil
	}
	for _, hash := range missing {
		if err := ct.sendBlob(ctx, sh, hash); err != nil {
			return err
		}
	}
	if missing, err = putDrop(); err != nil {
		return err
	}
	if len(missing) > 0 {
		return fmt.Errorf("drop %s: destination still missing %d blob(s) after upload", id, len(missing))
	}
	return ct.sendSidecars(ctx, id)
}

// sendSidecars copies a drop's derived files once its record has landed: the
// poster, and a gallery's tiles and dates.
//
// Best effort, unlike everything above it. A migrated drop whose tiles did
// not make it renders its gallery from the originals, which is slower and
// entirely correct, and failing a cutover over a thumbnail would be the wrong
// trade. What it cannot do it logs.
func (ct *Controller) sendSidecars(ctx context.Context, id string) error {
	names, err := ct.src.SidecarNames(id)
	if err != nil || len(names) == 0 {
		return nil
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	flush := func() error {
		if err := tw.Close(); err != nil {
			return err
		}
		if buf.Len() == 0 {
			return nil
		}
		err := ct.retrying(ctx, func() error {
			return ct.c.PutSidecars(ctx, id, bytes.NewReader(buf.Bytes()))
		})
		buf.Reset()
		tw = tar.NewWriter(&buf)
		return err
	}
	entries := 0
	for _, name := range names {
		src, size, err := ct.src.OpenSidecar(id, name)
		if err != nil {
			continue
		}
		if entries >= sidecarsPerRequest || int64(buf.Len())+size > sidecarBytesPerRequest {
			if err := flush(); err != nil {
				src.Close()
				log.Printf("migrate: drop %s: sidecars: %v", id, err)
				return nil
			}
			entries = 0
		}
		if err := tw.WriteHeader(&tar.Header{
			Name: name, Mode: 0o644, Size: size, Typeflag: tar.TypeReg,
		}); err == nil {
			_, err = io.CopyN(tw, src, size)
		}
		src.Close()
		if err != nil {
			log.Printf("migrate: drop %s: sidecar %s: %v", id, name, err)
			return nil
		}
		entries++
	}
	if err := flush(); err != nil {
		log.Printf("migrate: drop %s: sidecars: %v", id, err)
	}
	return nil
}

// Bounds on one sidecar request, matching the destination's.
const (
	sidecarsPerRequest     = 2000
	sidecarBytesPerRequest = 256 << 20
)

// sendBlob streams one blob's bytes from the source's own file for it.
func (ct *Controller) sendBlob(ctx context.Context, sh store.Drop, hash string) error {
	var relPath string
	var size int64
	for _, f := range sh.Files {
		if f.SHA256 == hash && !f.Pending {
			relPath, size = f.Path, f.Size
			break
		}
	}
	if relPath == "" {
		return fmt.Errorf("drop %s: no file for hash %s", sh.ID, hash)
	}
	path, err := ct.src.FilePath(sh.ID, relPath)
	if err != nil {
		return err
	}

	// offset survives across attempts. A destination killed mid-blob KEEPS what
	// it staged — that is what makes resume possible — so restarting from 0
	// earns a 409 offset mismatch forever. The 409 carries the offset the
	// destination actually holds, so the next attempt seeks there and continues.
	var offset int64
	return ct.retrying(ctx, func() error {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		if offset > 0 {
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				return err
			}
		}
		if err := ct.c.PutBlob(ctx, hash, f, offset, size); err != nil {
			var ae *APIError
			if errors.As(err, &ae) && ae.Code == "offset" {
				// Resync and let retrying come round again.
				offset = ae.Offset
			}
			return err
		}
		// Provisional: a big drop should visibly advance the bar while it
		// copies. onePass replaces this with the reconciled figure the moment
		// the drop lands, so the two never drift.
		ct.mu.Lock()
		ct.inFlight += size
		done := ct.baseDone + ct.inFlight
		ct.mu.Unlock()
		ct.set(func(s *State) { s.BytesDone = done })
		return nil
	})
}

// retrying runs fn until it succeeds, the context is cancelled, or it fails
// with something a retry cannot fix.
//
// An unreachable destination is a STALL, not a failure: it is reported and
// retried indefinitely, because abandoning a half-copied migration because a
// VPS rebooted would be worse. Corruption and refusals-on-the-merits are the
// exception — retrying those only hides them.
func (ct *Controller) retrying(ctx context.Context, fn func() error) error {
	for attempt := 0; ; attempt++ {
		err := fn()
		if err == nil {
			if attempt > 0 {
				ct.set(func(s *State) { s.StalledErr = "" })
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var ae *APIError
		if errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 && ae.Status != 429 &&
			ae.Code != "offset" {
			// Refused on the merits; retrying will not help. An offset 409 is
			// the exception: it is a RESYNC — the destination telling us where
			// its staged bytes end — and the caller has already adjusted.
			return err
		}
		ct.set(func(s *State) { s.StalledErr = err.Error() })
		log.Printf("migrate: stalled (attempt %d): %v", attempt+1, err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(ct.retryWait):
		}
	}
}

func (ct *Controller) fail(err error) error {
	if errors.Is(err, context.Canceled) {
		ct.set(func(s *State) { s.Phase = PhaseCancelled })
		return err
	}
	ct.set(func(s *State) { s.Phase = PhaseFailed; s.Err = err.Error() })
	return err
}
