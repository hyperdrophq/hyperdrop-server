package sharefs

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

const (
	mib int64 = 1 << 20
	gib int64 = 1 << 30
)

// setWindow shrinks writeWindow for one test.
func setWindow(t *testing.T, w int64) {
	t.Helper()
	restore := writeWindow
	t.Cleanup(func() { writeWindow = restore })
	writeWindow = w
}

// held reads a hold's current window under the lock the reader writes it
// under.
func held(h *WriteHold) (window, left int64) {
	h.f.resMu.Lock()
	defer h.f.resMu.Unlock()
	return h.held, h.left
}

// promised is what every upload holds against a share that holds nothing.
func promised(f *FS) int64 {
	f.resMu.Lock()
	defer f.resMu.Unlock()
	return f.promisedLocked("")
}

// age moves a reservation's last refresh back by d.
func age(f *FS, id string, d time.Duration) {
	f.resMu.Lock()
	r := f.reservations[id]
	r.lastActivity = r.lastActivity.Add(-d)
	f.reservations[id] = r
	f.resMu.Unlock()
}

func TestAHoldPromisesAtMostTheWindow(t *testing.T) {
	f := openTest(t)
	f.DiskSpace = fixedDisk(11*gib, 100*gib) // 10 GiB usable above the flat 1 GiB
	f.ReservePercent = FlatReserve
	h, err := f.AdmitWrite("abcdefghjk", 9*gib)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release()
	if w, left := held(h); w != writeWindow || left != 9*gib {
		t.Fatalf("held %d with %d left, want the %d window of 9 GiB", w, left, writeWindow)
	}
	if p := promised(f); p != writeWindow {
		t.Fatalf("promised %d, want one window", p)
	}
	small, err := f.AdmitWrite("abcdefghjm", 10)
	if err != nil {
		t.Fatal(err)
	}
	defer small.Release()
	if w, _ := held(small); w != 10 {
		t.Fatalf("a write below the window holds its size: %d", w)
	}
}

// Two writes of 9 GiB in progress on a disk with 10 GiB usable leave room
// for a third: each promises one window, not what it has left.
func TestTwoLargeWritesInProgressDoNotBlockAThird(t *testing.T) {
	f := openTest(t)
	f.DiskSpace = fixedDisk(11*gib, 100*gib)
	f.ReservePercent = FlatReserve
	for _, id := range []string{"abcdefghjk", "abcdefghjm"} {
		h, err := f.AdmitWrite(id, 9*gib)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		defer h.Release()
	}
	if err := admit(f, "abcdefghjn", 100*mib); err != nil {
		t.Fatalf("a 100 MiB write beside two dripping 9 GiB ones: %v", err)
	}
	if err := f.Reserve("abcdefghjn", 100*mib); err != nil {
		t.Fatalf("a 100 MiB reservation beside them: %v", err)
	}
}

// The whole write must still fit the disk as it stands: only what it holds
// against others is a window.
func TestAWriteLargerThanUsableSpaceIsRefusedAtAdmission(t *testing.T) {
	f := openTest(t)
	f.DiskSpace = fixedDisk(11*gib, 100*gib)
	f.ReservePercent = FlatReserve
	if err := admit(f, "abcdefghjk", 10*gib+1); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("one byte past usable: %v", err)
	}
	if err := admit(f, "abcdefghjk", 10*gib); err != nil {
		t.Fatalf("exactly usable: %v", err)
	}
	h, err := f.AdmitWrite("abcdefghjk", 9*gib)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release()
	if err := admit(f, "abcdefghjm", 10*gib-writeWindow+1); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("past usable less the other write's window: %v", err)
	}
}

func TestTheReaderAdmitsTheNextWindowAsBytesLand(t *testing.T) {
	setWindow(t, 10)
	f := openTest(t)
	f.DiskSpace = fixedDisk(150, 1000) // 50 usable above the reserve of 100
	f.ReservePercent = 10
	h, err := f.AdmitWrite("abcdefghjk", 25)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release()
	r := h.Reader(strings.NewReader(strings.Repeat("x", 25)))
	buf := make([]byte, 64)
	n, err := r.Read(buf)
	if err != nil || n != 10 {
		t.Fatalf("a read stops at the window: %d %v", n, err)
	}
	if w, left := held(h); w != 0 || left != 15 {
		t.Fatalf("after one window: held %d, left %d", w, left)
	}
	if n, err := r.Read(buf); err != nil || n != 10 {
		t.Fatalf("the second window: %d %v", n, err)
	}
	if n, err := r.Read(buf); err != nil || n != 5 {
		t.Fatalf("the last window is what is left: %d %v", n, err)
	}
	if w, left := held(h); w != 0 || left != 0 {
		t.Fatalf("landed: held %d, left %d", w, left)
	}
	if n, err := r.Read(buf); n != 0 || err != io.EOF {
		t.Fatalf("past the end: %d %v", n, err)
	}
}

func TestARefusedWindowFailsTheRead(t *testing.T) {
	setWindow(t, 10)
	f := openTest(t)
	f.DiskSpace = fixedDisk(150, 1000)
	f.ReservePercent = 10
	h, err := f.AdmitWrite("abcdefghjk", 40)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release()
	r := h.Reader(strings.NewReader(strings.Repeat("x", 40)))
	if _, err := io.ReadFull(r, make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	// The window is spent, so another share may now reserve all but it.
	if err := f.Reserve("abcdefghjm", 45); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Read(make([]byte, 10)); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("a window past what is left: %v", err)
	}
	f.ReleaseReservation("abcdefghjm")
	if n, err := r.Read(make([]byte, 10)); err != nil || n != 10 {
		t.Fatalf("once the space is back: %d %v", n, err)
	}
	f.DiskSpace = func(string) (int64, int64, error) { return 0, 0, errors.New("probe failed") }
	if n, err := r.Read(make([]byte, 10)); err != nil || n != 10 {
		t.Fatalf("a failing probe never blocks: %d %v", n, err)
	}
}

// A write from a stranger runs through Write as any other does: the refused
// window fails it and its part goes.
func TestARefusedWindowFailsTheWrite(t *testing.T) {
	setWindow(t, 10)
	f := openTest(t)
	f.DiskSpace = fixedDisk(150, 1000)
	f.ReservePercent = 10
	h, err := f.AdmitWrite(testID, 30)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release()
	body := &chunkReader{chunks: []string{strings.Repeat("x", 10), strings.Repeat("x", 10), strings.Repeat("x", 10)}}
	// The disk fills from elsewhere while the first window lands.
	gate := &hookReader{r: body, after: 10, hook: func() { f.DiskSpace = fixedDisk(105, 1000) }}
	if _, err := f.Write(testID, "w", h.Reader(gate)); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("Write = %v, want ErrNoSpace", err)
	}
	if n, err := f.PartSize(testID, "w"); err != nil || n != 0 {
		t.Fatalf("the part stayed: %d %v", n, err)
	}
}

// hookReader runs hook once after bytes have passed through it.
type hookReader struct {
	r     io.Reader
	after int
	seen  int
	hook  func()
}

func (h *hookReader) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	h.seen += n
	if h.hook != nil && h.seen >= h.after {
		h.hook()
		h.hook = nil
	}
	return n, err
}

// A reservation lives while its share's uploads land reservationProgress
// bytes per reservationIdle; a slower one is swept and stops counting.
func TestAReservationIsEarnedByProgress(t *testing.T) {
	restore := reservationProgress
	t.Cleanup(func() { reservationProgress = restore })
	reservationProgress = 100
	f := openTest(t)
	f.DiskSpace = fixedDisk(1150, 10000) // 150 usable above the reserve of 1000
	f.ReservePercent = 10
	for _, tc := range []struct {
		name  string
		body  int
		alive bool
	}{
		{"below the rate", 99, false},
		{"at the rate", 100, true},
	} {
		if err := f.Reserve(testID, 100); err != nil {
			t.Fatal(err)
		}
		age(f, testID, 10*time.Minute)
		if _, err := f.Write(testID, "w", strings.NewReader(strings.Repeat("x", tc.body))); err != nil {
			t.Fatal(err)
		}
		age(f, testID, 6*time.Minute)
		err := f.Reserve("abcdefghjm", 100)
		if tc.alive && !errors.Is(err, ErrNoSpace) {
			t.Fatalf("%s: the reservation stopped counting: %v", tc.name, err)
		}
		if !tc.alive && err != nil {
			t.Fatalf("%s: an unearned reservation still counts: %v", tc.name, err)
		}
		f.ReleaseReservation("abcdefghjm")
		swept := f.SweepReservations()
		if want := map[bool]int{true: 0, false: 1}[tc.alive]; swept != want {
			t.Fatalf("%s: swept %d, want %d", tc.name, swept, want)
		}
		f.ReleaseReservation(testID)
	}
	// A commit alone earns nothing: consuming the hold leaves its life where
	// the landed bytes put it.
	if err := f.Reserve(testID, 100); err != nil {
		t.Fatal(err)
	}
	age(f, testID, 16*time.Minute)
	f.ConsumeReservation(testID, 1)
	if n := f.SweepReservations(); n != 1 {
		t.Fatalf("a consumed byte kept the reservation: swept %d", n)
	}
}

// Strangers' windows together promise at most half the usable space, so the
// owner's own writes and reservations keep the other half, and the system
// reserve is never promised.
func TestAnonymousWritesHoldAtMostHalfTheUsableSpace(t *testing.T) {
	f := openTest(t)
	f.DiskSpace = fixedDisk(2*gib, 100*gib) // 1 GiB usable above the flat 1 GiB
	f.ReservePercent = FlatReserve
	var anon []*WriteHold
	for i := 0; i < int(gib/2/writeWindow); i++ {
		h, err := f.AdmitAnonymousWrite("abcdefghjk", 100*mib)
		if err != nil {
			t.Fatalf("anonymous write %d: %v", i, err)
		}
		defer h.Release()
		anon = append(anon, h)
	}
	if h, err := f.AdmitAnonymousWrite("abcdefghjm", 100*mib); !errors.Is(err, ErrNoSpace) {
		h.Release()
		t.Fatalf("a window past half the usable space: %v", err)
	}
	owner, err := f.AdmitWrite("abcdefghjn", gib/2)
	if err != nil {
		t.Fatalf("the owner's write of half the usable space: %v", err)
	}
	defer owner.Release()
	room := gib - gib/2 - writeWindow
	if err := f.Reserve("abcdefghjp", room+1); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("a reservation into the system reserve: %v", err)
	}
	if err := f.Reserve("abcdefghjp", room); err != nil {
		t.Fatalf("a reservation of what is left: %v", err)
	}
	if p := promised(f); p != gib {
		t.Fatalf("promised %d, want exactly the usable space", p)
	}
	f.ReleaseReservation("abcdefghjp")

	// A spent anonymous window is admitted again only within the half.
	r := anon[0].Reader(strings.NewReader(strings.Repeat("x", int(100*mib))))
	if _, err := io.CopyN(io.Discard, r, writeWindow); err != nil {
		t.Fatal(err)
	}
	late, err := f.AdmitAnonymousWrite("abcdefghjm", writeWindow)
	if err != nil {
		t.Fatalf("the spent window's room: %v", err)
	}
	defer late.Release()
	if _, err := r.Read(make([]byte, 1)); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("the next anonymous window past the half: %v", err)
	}
	late.Release()
	if n, err := r.Read(make([]byte, 1)); err != nil || n != 1 {
		t.Fatalf("once the half has room: %d %v", n, err)
	}
	if err := admit(f, "abcdefghjq", room); err != nil {
		t.Fatalf("a signed-in write is not held to the anonymous half: %v", err)
	}
}
