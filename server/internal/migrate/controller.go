package migrate

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"sort"
	"sync"
	"time"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/sharefs"
)

// Source is the half of a server the controller reads: an interface, so the
// controller can be reasoned about (and stood up) without a whole server.
type Source interface {
	Fingerprints() (map[string]metadb.Fingerprint, error)
	Export(id string) (metadb.ShareRecord, error)
	ExportUsers() ([]metadb.UserRecord, error)
	OpenFile(id, rel string) (io.ReadCloser, int64, error)
	// ThumbSlugs and Thumb carry a share's gallery tiles. A tile is not a
	// file entry, so none of them rides the blob stream, and a migration
	// without them lands a gallery with an empty grid.
	ThumbSlugs(id string) (map[string]bool, error)
	Thumb(id, slug string) ([]byte, error)
	Secret() []byte
	SetReadOnly(bool)
	ServerID() string
	SchemaVersion() int
	Totals() (shares int, bytes int64, err error)
}

const (
	// hashBatch bounds one /blobs/missing probe: large enough that a big share
	// costs few round trips, small enough to stay inside the body cap.
	hashBatch = 1000
	// stallRetry is how long to wait before re-trying an unreachable
	// destination. Deliberately unbounded in count: abandoning a half-copied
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
	c         *Client
	statePath string
	version   string

	mu     sync.Mutex
	state  State
	cancel context.CancelFunc
	// retryWait is the stall backoff; overridden in tests so a stalled run
	// does not take a quarter of a minute per attempt.
	retryWait time.Duration

	// baseDone is the reconciled byte total, the shares the destination is
	// confirmed to hold. inFlight is what has been pushed for the share
	// currently being copied. Reported progress is the sum, so a single huge
	// share still moves the bar while the final figure stays exact.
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

func NewController(src Source, c *Client, statePath, version string) *Controller {
	st, _ := LoadState(statePath)
	return &Controller{src: src, c: c, statePath: statePath, version: version,
		state: st, retryWait: stallRetry}
}

// Snapshot returns the current state, which is what GET /api/migrate serves.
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

// Cancel stops a running migration. Nothing on the source is altered by it:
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

// Rollback leaves read-only. The caller points DNS back at the source FIRST:
// lifting the freeze while the world is still being sent elsewhere would accept
// writes nobody can reach.
func (ct *Controller) Rollback() {
	ct.src.SetReadOnly(false)
	ct.set(func(s *State) { s.Phase = PhaseCancelled; s.ReadOnly = false })
}

// Run performs the seed, the bulk copy and delta passes until the two sides
// agree. It does NOT cut over: that is a separate, user-confirmed step.
func (ct *Controller) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	ct.mu.Lock()
	ct.cancel = cancel
	ct.mu.Unlock()
	defer cancel()

	shares, bytes, err := ct.src.Totals()
	if err != nil {
		return ct.fail(err)
	}
	ct.set(func(s *State) {
		s.Phase = PhasePreflight
		s.BytesTotal, s.FilesTotal = bytes, int64(shares)
		s.BytesDone, s.FilesDone = 0, 0
		s.StartedAt, s.Err, s.StalledErr = time.Now(), "", ""
	})
	if err := ctx.Err(); err != nil {
		ct.set(func(s *State) { s.Phase = PhaseCancelled })
		return err
	}

	if err := ct.ensureSession(ctx, bytes, int64(shares)); err != nil {
		return ct.fail(err)
	}

	// Seed: identity first, then accounts. Both are tiny and both must land
	// before any share, so the destination is already "this server" by the time
	// the first link could resolve against it.
	ct.set(func(s *State) { s.Phase = PhaseSeed })
	if err := ct.retrying(ctx, func() error { return ct.c.PutIdentity(ctx, ct.src.Secret()) }); err != nil {
		return ct.fail(err)
	}
	list, err := ct.src.ExportUsers()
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
	ct.set(func(s *State) { s.Phase = PhaseCopied; s.CurrentShare = "" })
	return nil
}

// ensureSession gets the controller an authenticated session, preferring one
// already open.
//
// This has to prefer the stored token, and the reason is not an optimisation.
// The handshake is authenticated with the DESTINATION's admin token, and the
// seed replaces the destination's accounts with the source's, which kills that
// token permanently. So the handshake works exactly once per destination: any
// resumed or re-run migration must present the session token it was given the
// first time. That token is persisted in migration.json for this purpose, and
// the destination keeps the session open until finalize.
func (ct *Controller) ensureSession(ctx context.Context, bytesExpected, sharesExpected int64) error {
	schema := ct.src.SchemaVersion()
	admin := ct.c.Token
	if tok := ct.Snapshot().DestToken; tok != "" {
		ct.c.Token = tok
		if _, err := ct.c.State(ctx); err == nil {
			return nil // the stored session is still live
		}
		ct.c.Token = admin // stale session; fall back to the handshake
	}
	if err := ct.retrying(ctx, func() error {
		return ct.c.OpenSession(ctx, ct.src.ServerID(), ct.version, schema, bytesExpected, sharesExpected)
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
	// pass only ever compares SHARES, so every credential change made while the
	// copy ran (a login on another device, a password change, a new user, a
	// re-run of setup minting a fresh token) would be silently left behind, and
	// the owner would find their own token rejected the moment the domain moved.
	// Cheap enough to do unconditionally: one PUT of a small JSON.
	list, err := ct.src.ExportUsers()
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
	ct.set(func(s *State) { s.Phase = PhaseDone; s.CurrentShare = "" })
	return nil
}

// onePass copies everything the destination is missing or holds stale, and
// deletes what the source does not have. Returns how many actions it took, so
// the caller can loop until the two sides agree.
func (ct *Controller) onePass(ctx context.Context) (int, error) {
	totalShares, totalBytes, err := ct.src.Totals()
	if err != nil {
		return 0, err
	}
	srcFps, err := ct.src.Fingerprints()
	if err != nil {
		return 0, err
	}
	var destFps map[string]metadb.Fingerprint
	if err := ct.retrying(ctx, func() error {
		var e error
		destFps, e = ct.c.State(ctx)
		return e
	}); err != nil {
		return 0, err
	}

	actions := PlanShares(srcFps, destFps)

	// Progress is measured against what is RECONCILED, not against what has
	// been pushed: every share the destination already matches counts as done
	// before this pass sends anything. Without that, a converged re-run would
	// report 0 of N and a deduped migration could never reach 100%.
	//
	// One record read per share to copy settles what this pass owes, which is
	// what the reconciled figure is the complement of. A share deleted between
	// the plan and now simply has no weight.
	sizes := make(map[string]int64, len(actions))
	var owed int64
	for _, a := range actions {
		if a.Delete {
			continue
		}
		rec, err := ct.src.Export(a.ShareID)
		if errors.Is(err, metadb.ErrNotFound) {
			continue
		}
		if err != nil {
			return 0, err
		}
		sizes[a.ShareID] = recordBytes(rec)
		owed += sizes[a.ShareID]
	}
	doneBytes := max(totalBytes-owed, 0)
	doneCount := int64(max(totalShares-len(sizes), 0))
	ct.mu.Lock()
	ct.baseDone, ct.inFlight = doneBytes, 0
	ct.mu.Unlock()
	ct.set(func(s *State) {
		s.BytesDone, s.FilesDone = doneBytes, doneCount
		s.BytesTotal, s.FilesTotal = totalBytes, int64(totalShares)
	})

	for _, a := range actions {
		if err := ctx.Err(); err != nil {
			ct.set(func(s *State) { s.Phase = PhaseCancelled })
			return 0, err
		}
		ct.set(func(s *State) { s.CurrentShare = a.ShareID })
		if a.Delete {
			// A share deleted on the source during the copy must not survive
			// here: its links would still resolve. Privacy, not tidiness.
			if err := ct.retrying(ctx, func() error { return ct.c.DeleteShare(ctx, a.ShareID) }); err != nil {
				return 0, err
			}
			continue
		}
		if err := ct.copyShare(ctx, a.ShareID); err != nil {
			return 0, err
		}
		// Fold this share's weight into the reconciled total and drop the
		// provisional in-flight figure, so the two can never drift.
		ct.mu.Lock()
		ct.baseDone += sizes[a.ShareID]
		ct.inFlight = 0
		done := ct.baseDone
		ct.mu.Unlock()
		ct.set(func(s *State) { s.BytesDone = done; s.FilesDone++ })
	}
	return len(actions), nil
}

// recordBytes is one share's weight in the meter: its committed file sizes,
// the same basis the database's own byte counters use.
func recordBytes(rec metadb.ShareRecord) int64 {
	var n int64
	for _, f := range rec.Files {
		n += f.Size
	}
	return n
}

// copyShare uploads whatever content the destination lacks, then the record.
func (ct *Controller) copyShare(ctx context.Context, id string) error {
	rec, err := ct.src.Export(id)
	if errors.Is(err, metadb.ErrNotFound) {
		return nil // deleted between the plan and now; the next pass tidies up
	}
	if err != nil {
		return err
	}

	var hashes []string
	for _, f := range rec.Files {
		if f.SHA256 != "" {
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
			if err := ct.sendBlob(ctx, rec, hash); err != nil {
				return err
			}
		}
	}

	// Through retrying, like every other call to the destination. Calling
	// PutShare directly made a transient network failure here ABORT the whole
	// migration instead of stalling it: the one call that skipped the retry
	// wrapper, and the exact opposite of what the rest of this file promises.
	// Only interrupting a copy mid-flight reveals it; the happy path never does.
	putShare := func() ([]string, error) {
		var missing []string
		err := ct.retrying(ctx, func() error {
			var e error
			missing, e = ct.c.PutShare(ctx, rec)
			return e
		})
		return missing, err
	}

	// A 409 naming hashes means one arrived between the probe and now (or a
	// pass raced); send those and retry once.
	missing, err := putShare()
	if err != nil {
		return err
	}
	if len(missing) == 0 {
		return ct.sendSidecars(ctx, id)
	}
	for _, hash := range missing {
		if err := ct.sendBlob(ctx, rec, hash); err != nil {
			return err
		}
	}
	if missing, err = putShare(); err != nil {
		return err
	}
	if len(missing) > 0 {
		return fmt.Errorf("share %s: destination still missing %d hash(es) after upload", id, len(missing))
	}
	return ct.sendSidecars(ctx, id)
}

// sendSidecars copies a share's gallery tiles once its record has landed.
//
// Best effort, unlike everything above it. A migrated share whose tiles did
// not make it renders its gallery from the originals, which is slower and
// entirely correct, and failing a cutover over a thumbnail would be the wrong
// trade. What it cannot do it logs.
func (ct *Controller) sendSidecars(ctx context.Context, id string) error {
	held, err := ct.src.ThumbSlugs(id)
	if err != nil || len(held) == 0 {
		return nil
	}
	slugs := make([]string, 0, len(held))
	for slug := range held {
		slugs = append(slugs, slug)
	}
	sort.Strings(slugs)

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
	for _, slug := range slugs {
		data, err := ct.src.Thumb(id, slug)
		if err != nil {
			continue
		}
		if entries >= sidecarsPerRequest || int64(buf.Len()+len(data)) > sidecarBytesPerRequest {
			if err := flush(); err != nil {
				log.Printf("migrate: share %s: sidecars: %v", id, err)
				return nil
			}
			entries = 0
		}
		if err := tw.WriteHeader(&tar.Header{
			Name: sharefs.ThumbSidecarName(slug), Mode: 0o644,
			Size: int64(len(data)), Typeflag: tar.TypeReg,
		}); err == nil {
			_, err = tw.Write(data)
		}
		if err != nil {
			log.Printf("migrate: share %s: tile %s: %v", id, slug, err)
			return nil
		}
		entries++
	}
	if err := flush(); err != nil {
		log.Printf("migrate: share %s: sidecars: %v", id, err)
	}
	return nil
}

// Bounds on one sidecar request, matching the destination's.
const (
	sidecarsPerRequest     = 2000
	sidecarBytesPerRequest = 256 << 20
)

// sendBlob streams one hash's bytes from the first file of the record that
// names it.
func (ct *Controller) sendBlob(ctx context.Context, rec metadb.ShareRecord, hash string) error {
	var rel string
	var size int64
	for _, f := range rec.Files {
		if f.SHA256 == hash {
			rel, size = f.Path, f.Size
			break
		}
	}
	if rel == "" {
		return fmt.Errorf("share %s: no file for hash %s", rec.ID, hash)
	}

	// offset survives across attempts. A destination killed mid-transfer KEEPS
	// what it staged, which is what makes resume possible, so restarting from
	// 0 earns a 409 offset mismatch forever. The 409 carries the offset the
	// destination actually holds, so the next attempt seeks there and continues.
	var offset int64
	return ct.retrying(ctx, func() error {
		rc, _, err := ct.src.OpenFile(rec.ID, rel)
		if err != nil {
			return err
		}
		defer rc.Close()
		if offset > 0 {
			if err := skip(rc, offset); err != nil {
				return err
			}
		}
		if err := ct.c.PutBlob(ctx, hash, rc, offset, size); err != nil {
			var ae *APIError
			if errors.As(err, &ae) && ae.Code == "offset" {
				// Resync and let retrying come round again.
				offset = ae.Offset
			}
			return err
		}
		// Provisional: a big share should visibly advance the bar while it
		// copies. onePass replaces this with the reconciled figure the moment
		// the share lands, so the two never drift.
		ct.mu.Lock()
		ct.inFlight += size
		done := ct.baseDone + ct.inFlight
		ct.mu.Unlock()
		ct.set(func(s *State) { s.BytesDone = done })
		return nil
	})
}

// skip advances a resumed transfer to the offset the destination holds,
// seeking when the source's reader can and reading past it when it cannot.
func skip(r io.Reader, offset int64) error {
	if s, ok := r.(io.Seeker); ok {
		_, err := s.Seek(offset, io.SeekStart)
		return err
	}
	_, err := io.CopyN(io.Discard, r, offset)
	return err
}

// retrying runs fn until it succeeds, the context is cancelled, or it fails
// with something a retry cannot fix.
//
// An unreachable destination is a STALL, not a failure: it is reported and
// retried indefinitely, because abandoning a half-copied migration because a
// VPS rebooted would be worse. Corruption and refusals-on-the-merits are the
// exception: retrying those only hides them.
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
			// the exception: it is a RESYNC, the destination telling us where
			// its staged bytes end, and the caller has already adjusted.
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
