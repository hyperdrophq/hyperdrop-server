package provision

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// cancelBound is how soon a cancelled run must return.
const cancelBound = 2 * time.Second

// blockingSession wraps a fakeVPS session: commands containing blockOn and
// uploads (when blockUpload) hang until the session is closed.
type blockingSession struct {
	*vpsSession
	blockOn     string
	blockUpload bool
	closeOnce   sync.Once
	closed      chan struct{}
	started     chan struct{}
	startOnce   sync.Once
}

func (s *blockingSession) hang() error {
	s.startOnce.Do(func() { close(s.started) })
	<-s.closed
	return errors.New("session closed")
}

func (s *blockingSession) Upload(data []byte, p string) error {
	if s.blockUpload && strings.HasSuffix(p, ".gz.new") {
		return s.hang()
	}
	return s.vpsSession.Upload(data, p)
}

func (s *blockingSession) Execute(cmd string, onLine func(string)) (int, error) {
	if s.blockOn != "" && strings.Contains(cmd, s.blockOn) {
		return -1, s.hang()
	}
	return s.vpsSession.Execute(cmd, onLine)
}

func (s *blockingSession) Close() { s.closeOnce.Do(func() { close(s.closed) }) }

type blockingDialer struct {
	v           *fakeVPS
	blockOn     string
	blockUpload bool
	started     chan struct{}
}

func (d blockingDialer) Connect(host string, port int, user string, auth Auth) (Session, error) {
	s, err := vpsDialer{d.v}.Connect(host, port, user, auth)
	if err != nil {
		return nil, err
	}
	return &blockingSession{vpsSession: s.(*vpsSession), blockOn: d.blockOn, blockUpload: d.blockUpload,
		closed: make(chan struct{}), started: d.started}, nil
}

// provisionUntilCancelled runs p, cancels once started fires (or after a
// short pause when started is nil) and answers the error and how long the
// run took to return after the cancel.
func provisionUntilCancelled(t *testing.T, p *Provisioner, started chan struct{}) (error, time.Duration) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.Ctx = ctx
	done := make(chan error, 1)
	go func() {
		done <- p.Provision(Request{Host: "203.0.113.9", User: "root", Auth: Auth{Password: "pw"}}, func(Event) {})
	}()
	if started != nil {
		select {
		case <-started:
		case <-time.After(cancelBound):
			t.Fatal("the run never reached the blocking step")
		}
	} else {
		time.Sleep(50 * time.Millisecond)
	}
	at := time.Now()
	cancel()
	select {
	case err := <-done:
		return err, time.Since(at)
	case <-time.After(cancelBound):
		t.Fatal("Provision did not return after its context was cancelled")
		return nil, 0
	}
}

func TestACancelledProvisionStopsSleepingBetweenPolls(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, log: []string{"HYPERDROP-STEP:1:preflight"}}
	p := newProv(v)
	p.Sleep = nil
	p.PollInterval = time.Hour
	err, took := provisionUntilCancelled(t, p, nil)
	if !errors.Is(err, context.Canceled) || took > cancelBound {
		t.Fatalf("err %v after %v", err, took)
	}
	if v.polls == 0 {
		t.Fatal("the run never polled, so it was not cancelled in the sleep")
	}
}

func TestACancelledProvisionAbandonsAPollThatHangs(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}}
	p := newProv(v)
	started := make(chan struct{})
	p.Dialer = blockingDialer{v: v, blockOn: "HYPERDROP-POLL", started: started}
	err, _ := provisionUntilCancelled(t, p, started)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
}

func TestACancelledProvisionAbandonsTheUpload(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}}
	p := newProv(v)
	started := make(chan struct{})
	p.Dialer = blockingDialer{v: v, blockUpload: true, started: started}
	err, _ := provisionUntilCancelled(t, p, started)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	for _, c := range v.execs {
		if strings.Contains(c, "nohup") {
			t.Fatal("the launcher ran after the upload was cancelled")
		}
	}
}

func TestACancelledProvisionStopsReconnecting(t *testing.T) {
	// The first poll drops, and every redial fails: the run sits in the
	// reconnect ladder's real backoff until the cancel.
	v := &fakeVPS{uploads: map[string][]byte{}, failPolls: map[int]bool{1: true}, okDials: 1, dialErrs: 1000}
	p := newProv(v)
	p.Sleep = nil
	err, took := provisionUntilCancelled(t, p, nil)
	if !errors.Is(err, context.Canceled) || took > cancelBound {
		t.Fatalf("err %v after %v", err, took)
	}
}

func TestACancelledUninstallReturnsPromptly(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}}
	started := make(chan struct{})
	d := blockingDialer{v: v, blockOn: "hyperdrop-uninstall.sh", started: started}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Uninstall(d, UninstallOptions{Ctx: ctx, Host: "h", Port: 22, User: "root", Auth: Auth{Password: "p"}})
	}()
	select {
	case <-started:
	case <-time.After(cancelBound):
		t.Fatal("the uninstall never ran its script")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v", err)
		}
	case <-time.After(cancelBound):
		t.Fatal("Uninstall did not return after its context was cancelled")
	}
}

func TestACancelledUninstallDoesNotConnect(t *testing.T) {
	s := &resetSession{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := Uninstall(resetDialer{s}, UninstallOptions{Ctx: ctx, Host: "h", Port: 22, User: "root", Auth: Auth{Password: "p"}})
	if !errors.Is(err, context.Canceled) || len(s.execs) != 0 || len(s.uploads) != 0 {
		t.Fatalf("err %v execs %v", err, s.execs)
	}
}

// A reset cancelled after the service stopped still starts it again before
// returning, so a closed window never leaves the box down.
func TestACancelledResetStartsTheServiceAgain(t *testing.T) {
	s := happyResetSession()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var steps []string
	_, err := Reset2FA(resetDialer{s}, Reset2FAOptions{Ctx: ctx, Host: "h", Port: 22, User: "root", Auth: Auth{Password: "p"}, Account: "alice",
		OnStep: func(l string) {
			steps = append(steps, l)
			if l == "stop" {
				cancel()
			}
		}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	stop, start := -1, -1
	for i, c := range s.execs {
		if strings.Contains(c, "systemctl stop") {
			stop = i
		}
		if strings.Contains(c, "systemctl start") {
			start = i
		}
	}
	if stop < 0 || start < stop {
		t.Fatalf("stop at %d, start at %d: %v", stop, start, s.execs)
	}
	for _, c := range s.execs {
		if strings.Contains(c, "reset2fa ") {
			t.Fatalf("the factor was cleared after the cancel: %v", s.execs)
		}
	}
}

// A reset cancelled while the verify step's poll is in flight abandons that
// poll rather than wait for it: the poll's own write to its result must
// touch nothing the returning goroutine also reads, or the two race.
func TestACancelledResetAbandonsAVerifyThatHangs(t *testing.T) {
	s := happyResetSession()
	started := make(chan struct{})
	s.blockOn, s.started, s.closed = "is-active", started, make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := Reset2FA(resetDialer{s}, Reset2FAOptions{Ctx: ctx, Host: "h", Port: 22, User: "root", Auth: Auth{Password: "p"}, Account: "alice"})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(cancelBound):
		t.Fatal("the reset never reached the verify poll")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v", err)
		}
	case <-time.After(cancelBound):
		t.Fatal("Reset2FA did not return after its context was cancelled")
	}
}

// A cancel while the arch probe hangs closes the session and returns at once.
func TestACancelledProvisionAbandonsTheArchProbe(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}}
	p := newProv(v)
	started := make(chan struct{})
	p.Dialer = blockingDialer{v: v, blockOn: "uname -m", started: started}
	err, _ := provisionUntilCancelled(t, p, started)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
}

// A cancel while the staging directory is being prepared closes the session
// and returns at once, before anything is uploaded.
func TestACancelledProvisionAbandonsTheStagingDirectory(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}}
	p := newProv(v)
	started := make(chan struct{})
	p.Dialer = blockingDialer{v: v, blockOn: "UNSAFE", started: started}
	err, _ := provisionUntilCancelled(t, p, started)
	if !errors.Is(err, context.Canceled) || len(v.uploadOrder) != 0 {
		t.Fatalf("err %v, uploads %v", err, v.uploadOrder)
	}
}

// withPreflightTimeout shortens the preflight and dial deadlines for the
// rest of the test.
func withPreflightTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	prevPre, prevConn := preflightTimeout, connectTimeout
	preflightTimeout, connectTimeout = d, d
	t.Cleanup(func() { preflightTimeout, connectTimeout = prevPre, prevConn })
}

// A preflight command that never answers ends the run at its deadline, with
// no cancel, and says which question went unanswered.
func TestAPreflightThatNeverAnswersTimesOut(t *testing.T) {
	withPreflightTimeout(t, 50*time.Millisecond)
	for _, block := range []string{"uname -m", "UNSAFE"} {
		t.Run(block, func(t *testing.T) {
			v := &fakeVPS{uploads: map[string][]byte{}}
			p := newProv(v)
			p.Dialer = blockingDialer{v: v, blockOn: block, started: make(chan struct{})}
			done := make(chan error, 1)
			go func() {
				done <- p.Provision(Request{Host: "203.0.113.9", User: "root", Auth: Auth{Password: "pw"}}, func(Event) {})
			}()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "did not answer") {
					t.Fatalf("err %v", err)
				}
			case <-time.After(cancelBound):
				t.Fatal("a preflight that never answers held the run")
			}
		})
	}
}

// hangingDialer never finishes a dial until released.
type hangingDialer struct{ release chan struct{} }

func (d hangingDialer) Connect(string, int, string, Auth) (Session, error) {
	<-d.release
	return nil, errors.New("released")
}

// A dial that never completes ends at its deadline.
func TestADialThatNeverCompletesTimesOut(t *testing.T) {
	withPreflightTimeout(t, 50*time.Millisecond)
	d := hangingDialer{release: make(chan struct{})}
	defer close(d.release)
	done := make(chan error, 1)
	go func() {
		_, err := ConnectContext(context.Background(), d, "203.0.113.9", 22, "root", Auth{Password: "pw"})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "did not answer") {
			t.Fatalf("err %v", err)
		}
	case <-time.After(cancelBound):
		t.Fatal("a dial that never completes held the caller")
	}
}

// A reset cancelled while its first check hangs, before anything on the box
// changed, closes the session and returns at once.
func TestACancelledResetAbandonsItsFirstCheck(t *testing.T) {
	s := happyResetSession()
	started := make(chan struct{})
	s.blockOn, s.started, s.closed = "command -v systemctl", started, make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := Reset2FA(resetDialer{s}, Reset2FAOptions{Ctx: ctx, Host: "h", Port: 22, User: "root", Auth: Auth{Password: "p"}, Account: "alice"})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(cancelBound):
		t.Fatal("the reset never reached its first check")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v", err)
		}
	case <-time.After(cancelBound):
		t.Fatal("Reset2FA did not return after its context was cancelled")
	}
}
