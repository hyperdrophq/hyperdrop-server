package jobs

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"
)

// launches records every window Windows asks for, with the token the
// job's record held at that moment.
type launches struct {
	mu     sync.Mutex
	tokens []string
	err    error
}

func (l *launches) launch(configDir, id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return l.err
	}
	r, err := ReadRecord(configDir, id)
	if err != nil {
		return err
	}
	l.tokens = append(l.tokens, r.Token)
	return nil
}

func (l *launches) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.tokens)
}

// The first Show serves the page and launches a window on its first
// token; a window launched but not yet connected is left alone; one that
// connected and closed gets a new window on a fresh token; reopen always
// launches on a fresh token; an ended job is ErrJobEnded.
func TestWindowsLaunchesOncePerWindowAndReopensAClosedOne(t *testing.T) {
	m, _, dir := newManager(t)
	j := startJob(t, m, KindInstall, target, Params{}, "", passwordThenHold)
	waitFor(t, j, "password wait", waiting(WaitPassword))
	l := &launches{}
	w := &Windows{Launch: l.launch}

	if err := w.Show(j, false); err != nil {
		t.Fatalf("Show: %v", err)
	}
	if l.count() != 1 {
		t.Fatalf("launches = %d, want 1", l.count())
	}
	if err := w.Show(j, false); err != nil || l.count() != 1 {
		t.Fatalf("a window still loading was launched again: %v, %d", err, l.count())
	}

	r, err := ReadRecord(dir, j.ID())
	if err != nil {
		t.Fatal(err)
	}
	base, c, _ := pageSession(t, r.URL())
	next, closeIt := events(t, base, c)
	next()
	waitFor(t, j, "window open", func(s State) bool { return s.Window == "open" })
	if err := w.Show(j, false); err != nil || l.count() != 1 {
		t.Fatalf("an open window was launched again: %v, %d", err, l.count())
	}
	closeIt()
	waitFor(t, j, "window closed", func(s State) bool { return s.Window == "closed" })
	if err := w.Show(j, false); err != nil || l.count() != 2 {
		t.Fatalf("a closed window was not relaunched: %v, %d", err, l.count())
	}
	if l.tokens[0] == l.tokens[1] {
		t.Fatal("the relaunch reused the spent token")
	}

	if err := w.Show(j, true); err != nil || l.count() != 3 || l.tokens[2] == l.tokens[1] {
		t.Fatalf("reopen: %v, %v", err, l.tokens)
	}

	j.Cancel()
	ended(t, j)
	if err := w.Show(j, false); !errors.Is(err, ErrJobEnded) {
		t.Fatalf("Show of an ended job = %v, want ErrJobEnded", err)
	}
}

func TestWindowsAnswersTheLaunchError(t *testing.T) {
	m, _, _ := newManager(t)
	j := startJob(t, m, KindInstall, target, Params{}, "", passwordThenHold)
	waitFor(t, j, "password wait", waiting(WaitPassword))
	boom := errors.New("no display")
	w := &Windows{Launch: (&launches{err: boom}).launch}
	if err := w.Show(j, false); !errors.Is(err, boom) {
		t.Fatalf("Show = %v, want the launch error", err)
	}
}

// Wait returns once every job the Manager started has ended, their
// records removed and their locks released, and reports false when one
// is still running at the timeout.
func TestManagerWaitWaitsForEveryJobToEnd(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	m := NewManager(ctx, dir, newFakeClock())
	if !m.Wait(time.Second) {
		t.Fatal("a Manager with no jobs did not answer at once")
	}
	j, err := m.start(KindInstall, target, Params{}, "", passwordThenHold)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, j, "password wait", waiting(WaitPassword))
	if _, err := j.Serve(); err != nil {
		t.Fatal(err)
	}
	if m.Wait(20 * time.Millisecond) {
		t.Fatal("Wait answered true while a job was waiting")
	}
	cancel()
	if !m.Wait(2 * time.Second) {
		t.Fatal("Wait timed out after the context ended")
	}
	if s := j.State(); s.Status != StatusCancelled {
		t.Fatalf("final %+v", s)
	}
	if _, err := os.Stat(recordPath(dir, j.ID())); !os.IsNotExist(err) {
		t.Fatalf("the record outlived the job: %v", err)
	}
	fresh := NewManager(context.Background(), dir, newFakeClock())
	again, err := fresh.start(KindInstall, target, Params{}, "", func(context.Context, *Job) error { return nil })
	if err != nil {
		t.Fatalf("the lock outlived the job: %v", err)
	}
	ended(t, again)
}

// A job whose page has ended but whose end State does not report yet (the
// moment between its run finishing and publish) is ErrJobEnded too, never
// a launch failure.
func TestWindowsCallsAJobWhosePageEndedEnded(t *testing.T) {
	m, _, _ := newManager(t)
	j := startJob(t, m, KindInstall, target, Params{}, "", passwordThenHold)
	waitFor(t, j, "password wait", waiting(WaitPassword))
	j.mu.Lock()
	j.pageEnded = true
	j.mu.Unlock()
	w := &Windows{Launch: (&launches{}).launch}
	if err := w.Show(j, false); !errors.Is(err, ErrJobEnded) {
		t.Fatalf("Show = %v, want ErrJobEnded", err)
	}
}
