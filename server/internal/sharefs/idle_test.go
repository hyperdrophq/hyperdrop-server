package sharefs

import (
	"errors"
	"sync"
	"testing"

	"hyperdrop/server/internal/shareid"
)

// mustIdle takes the share's idle hold and fails the test unless it is given.
func mustIdle(t *testing.T, f *FS, id string) func() {
	t.Helper()
	release, ok := f.HoldIdle(id)
	if !ok {
		t.Fatalf("share %s is not idle", id)
	}
	return release
}

// notIdle fails the test unless the share's idle hold is refused.
func notIdle(t *testing.T, f *FS, id, why string) {
	t.Helper()
	if release, ok := f.HoldIdle(id); ok {
		release()
		t.Fatalf("share %s is idle with %s", id, why)
	}
}

// A ranged part charged to its owner, a write still landing, an open publish
// and a live reservation with budget left each keep a share from being idle;
// once each is gone the share is idle again. Another share is never affected.
func TestHoldIdleRefusesWhileAPartIsCharged(t *testing.T) {
	f := openTest(t)
	f.DiskSpace = fixedDisk(1<<40, 1<<41)
	const other = "abcdefghjm"

	mustIdle(t, f, testID)()
	if err := f.ChargePart(testID, "half.bin", "alice", 100); err != nil {
		t.Fatal(err)
	}
	notIdle(t, f, testID, "a charged part")
	mustIdle(t, f, other)()
	f.releasePartCharge(testID, "half.bin")
	mustIdle(t, f, testID)()

	hold, err := f.AdmitWrite(testID, "alice", 10)
	if err != nil {
		t.Fatal(err)
	}
	notIdle(t, f, testID, "a write landing")
	hold.Release()
	mustIdle(t, f, testID)()

	// A write the disk cannot be asked about still counts while it lands.
	f.DiskSpace = func(string) (int64, int64, error) { return 0, 0, errors.New("probe failed") }
	hold, err = f.AdmitWrite(testID, "alice", 10)
	if err != nil {
		t.Fatal(err)
	}
	notIdle(t, f, testID, "a write the probe could not measure")
	hold.Release()
	mustIdle(t, f, testID)()
	f.DiskSpace = fixedDisk(1<<40, 1<<41)

	pid := shareid.NewPublishID()
	if err := f.OpenStage(testID, pid, "alice", "alice"); err != nil {
		t.Fatal(err)
	}
	notIdle(t, f, testID, "an open publish")
	if err := f.RemoveStage(testID, pid); err != nil {
		t.Fatal(err)
	}
	mustIdle(t, f, testID)()

	if err := f.Reserve(testID, "alice", 50); err != nil {
		t.Fatal(err)
	}
	notIdle(t, f, testID, "a reservation with budget left")
	hold, err = f.AdmitWrite(testID, "alice", 50)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hold.Reader(zeros{}).Read(make([]byte, 50)); err != nil {
		t.Fatal(err)
	}
	hold.Release()
	// The reservation is spent: what remains of it promises nothing.
	mustIdle(t, f, testID)()

	// One hold at a time: a second asks while the first is held.
	release := mustIdle(t, f, testID)
	notIdle(t, f, testID, "another idle hold")
	release()
	mustIdle(t, f, testID)()
}

// While a share's idle hold is held every way into it that charges an
// account or stages bytes is refused ErrShareBusy, a stranger's upload
// included, and other shares are not; after the release they pass again.
func TestWritesWaitWhileHeld(t *testing.T) {
	f := openTest(t)
	f.DiskSpace = fixedDisk(1<<40, 1<<41)
	const other = "abcdefghjm"
	release := mustIdle(t, f, testID)

	busy := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrShareBusy) {
			t.Fatalf("%s while held: %v, want ErrShareBusy", what, err)
		}
	}
	h, err := f.AdmitWrite(testID, "alice", 10)
	busy("AdmitWrite", err)
	h.Release()
	h, err = f.AdmitAnonymousWrite(testID, 10)
	busy("AdmitAnonymousWrite", err)
	h.Release()
	busy("Reserve", f.Reserve(testID, "alice", 10))
	pid := shareid.NewPublishID()
	busy("OpenStage", f.OpenStage(testID, pid, "alice", "alice"))
	if f.StageExists(testID, pid) {
		t.Fatal("a refused publish left its stage")
	}
	busy("ChargePart", f.ChargePart(testID, "a.bin", "alice", 10))
	if f.PartCharge(testID, "a.bin") != 0 {
		t.Fatal("a refused charge was recorded")
	}

	h, err = f.AdmitWrite(other, "alice", 10)
	if err != nil {
		t.Fatalf("another share while held: %v", err)
	}
	h.Release()

	release()
	h, err = f.AdmitWrite(testID, "alice", 10)
	if err != nil {
		t.Fatalf("AdmitWrite after the release: %v", err)
	}
	h.Release()
	if err := f.ChargePart(testID, "a.bin", "alice", 10); err != nil {
		t.Fatalf("ChargePart after the release: %v", err)
	}
}

// Once a share's new owner is noted, a write, publish, charge or
// reservation made in another account's name is refused ErrShareBusy, so a
// request that read the share before the change asks again; the new owner's
// pass, and a recount keeps the tiles with the noted owner whatever owner it
// is handed.
func TestAWriteInTheFormerOwnersNameIsRefused(t *testing.T) {
	f := openTest(t)
	f.DiskSpace = fixedDisk(1<<40, 1<<41)
	release := mustIdle(t, f, testID)
	f.NoteOwner(testID, "bob")
	release()

	h, err := f.AdmitWrite(testID, "alice", 10)
	if !errors.Is(err, ErrShareBusy) {
		t.Fatalf("a write in the former owner's name: %v", err)
	}
	h.Release()
	if err := f.ChargePart(testID, "a.bin", "alice", 10); !errors.Is(err, ErrShareBusy) {
		t.Fatalf("a charge in the former owner's name: %v", err)
	}
	if err := f.OpenStage(testID, shareid.NewPublishID(), "alice", "alice"); !errors.Is(err, ErrShareBusy) {
		t.Fatalf("a publish in the former owner's name: %v", err)
	}
	if err := f.Reserve(testID, "alice", 10); !errors.Is(err, ErrShareBusy) {
		t.Fatalf("a reservation in the former owner's name: %v", err)
	}
	h, err = f.AdmitWrite(testID, "bob", 10)
	if err != nil {
		t.Fatalf("a write in the new owner's name: %v", err)
	}
	h.Release()

	pic := jpegBytes(t)
	if err := f.SetPoster(testID, "bob", "", pic); err != nil {
		t.Fatal(err)
	}
	f.RecountSidecars(testID, "alice")
	if f.SidecarBytes("alice") != 0 || f.SidecarBytes("bob") != int64(len(pic)) {
		t.Fatalf("after a recount handed the former owner: alice %d, bob %d", f.SidecarBytes("alice"), f.SidecarBytes("bob"))
	}

	// A removed share forgets its noted owner.
	if err := f.RemoveShare(testID); err != nil {
		t.Fatal(err)
	}
	h, err = f.AdmitWrite(testID, "alice", 10)
	if err != nil {
		t.Fatalf("a new write once the share is gone: %v", err)
	}
	h.Release()
}

// zeros reads as many zero bytes as asked.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// A refused idle hold marks nothing: while one write lands, writes, charges
// and publishes racing any number of refused holds all pass.
func TestARefusedHoldRefusesNobody(t *testing.T) {
	f := openTest(t)
	f.DiskSpace = fixedDisk(1<<40, 1<<41)
	landing, err := f.AdmitWrite(testID, "alice", 10)
	if err != nil {
		t.Fatal(err)
	}
	defer landing.Release()
	var wg sync.WaitGroup
	errs := make(chan error, 400)
	for range 4 {
		wg.Go(func() {
			for range 200 {
				if release, ok := f.HoldIdle(testID); ok {
					release()
					errs <- errors.New("an idle hold was given while a write landed")
				}
			}
		})
	}
	for i := range 4 {
		wg.Go(func() {
			for range 100 {
				h, err := f.AdmitWrite(testID, "alice", 10)
				if err != nil {
					errs <- err
					return
				}
				h.Release()
				if err := f.ChargePart(testID, "part.bin", "alice", int64(i)); err != nil {
					errs <- err
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	pid := shareid.NewPublishID()
	if err := f.OpenStage(testID, pid, "alice", "alice"); err != nil {
		t.Fatalf("a publish after refused holds: %v", err)
	}
}
