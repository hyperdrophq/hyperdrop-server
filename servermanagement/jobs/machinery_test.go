package jobs

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"hyperdrop/servermanagement/flow"
)

// Start runs the runner the Manager holds for the kind.
func TestStartRunsTheRunnerSetForTheKind(t *testing.T) {
	m, _, _ := newManager(t)
	ran := make(chan Kind, 1)
	m.SetRunners(map[Kind]RunFunc{KindRemove: func(ctx context.Context, j *Job) error {
		ran <- j.Kind()
		return nil
	}})
	j, err := m.Start(KindRemove, target, Params{}, "agent")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if s := ended(t, j); s.Status != StatusDone {
		t.Fatalf("final %+v", s)
	}
	if k := <-ran; k != KindRemove {
		t.Fatalf("ran %q", k)
	}
	// A known kind with no runner is refused, as an unknown kind is.
	if _, err := m.Start(KindInstall, target, Params{}, ""); err == nil {
		t.Fatal("started a kind with no runner")
	}
	if _, err := m.Start("reboot", target, Params{}, ""); err == nil {
		t.Fatal("started an unknown kind")
	}
}

func TestStartAfterTheManagersContextEndedIsShuttingDown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	m := NewManager(ctx, t.TempDir(), newFakeClock())
	m.SetRunners(map[Kind]RunFunc{KindInstall: func(context.Context, *Job) error { return nil }})
	cancel()
	_, err := m.Start(KindInstall, target, Params{}, "")
	refused(t, err, "shutting-down")
}

// A runner that panics fails its own job with code internal; the lock is
// released and another job keeps running.
func TestARunnerPanicFailsOnlyItsJob(t *testing.T) {
	m, _, _ := newManager(t)
	other, err := m.start(KindRemove, flow.ConnectForm{Host: "other.example.com"}, Params{}, "", func(ctx context.Context, j *Job) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		panic("the password is hunter2")
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	s := ended(t, j)
	if s.Status != StatusFailed || s.Error == nil || s.Error.Code != "internal" {
		t.Fatalf("final %+v", s)
	}
	noSecretIn(t, j, "hunter2")
	if st := other.State(); st.Status != StatusRunning {
		t.Fatalf("the other job: %+v", st)
	}
	again, err := m.start(KindInstall, target, Params{}, "", func(context.Context, *Job) error { return nil })
	if err != nil {
		t.Fatalf("the lock outlived the panicking job: %v", err)
	}
	ended(t, again)
	other.Cancel()
	ended(t, other)
}

// A poll that sees a job's final status can start the next job on the same
// target at once: the final status is published after the lock is released
// and the record removed.
func TestAPollThatSeesTheEndCanStartTheNextJob(t *testing.T) {
	m, _, dir := newManager(t)
	for i := 0; i < 50; i++ {
		served := make(chan struct{})
		j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, _ *Job) error {
			return proceed(ctx, served)
		})
		if err != nil {
			t.Fatalf("round %d: Start: %v", i, err)
		}
		if _, err := j.Serve(); err != nil {
			t.Fatalf("Serve: %v", err)
		}
		close(served)
		waitFor(t, j, "done", func(s State) bool { return s.Status == StatusDone })
		if _, err := os.Stat(recordPath(dir, j.ID())); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("round %d: the record outlived the published end: %v", i, err)
		}
		next, err := m.start(KindRemove, target, Params{}, "", func(context.Context, *Job) error { return nil })
		if err != nil {
			t.Fatalf("round %d: a poll saw done but the target was still held: %v", i, err)
		}
		ended(t, next)
	}
}

// A reply that arrives together with the wait's timeout wins.
func TestAReplyRacingTheTimeoutWins(t *testing.T) {
	for i := 0; i < 20; i++ {
		m, clock, _ := newManager(t)
		got := make(chan bool, 1)
		j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
			approved, err := j.WaitApproval("https://names.example/approve", time.Time{})
			got <- approved
			return err
		})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		waitFor(t, j, "approval", waiting(WaitApproval))
		j.mu.Lock()
		clock.Advance(approvalWait)
		time.Sleep(time.Millisecond)
		j.act(flow.Input{Action: ActApproved})
		j.mu.Unlock()
		if !<-got {
			t.Fatalf("round %d: the timeout beat a reply that had arrived", i)
		}
		ended(t, j)
	}
}

// Answering an admin-exists question with cancel, by the agent or on the
// page, ends the job cancelled rather than failed, whatever the runner
// returns for the refusal that follows.
func TestAnAnsweredCancelEndsTheJobCancelled(t *testing.T) {
	for _, how := range []string{"agent", "page"} {
		t.Run(how, func(t *testing.T) {
			m, _, _ := newManager(t)
			j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
				a, err := j.WaitQuestion(flow.Question{Kind: "admin-exists", Admins: []string{"admin"}})
				if err != nil {
					return err
				}
				if a != "cancel" {
					t.Errorf("answer %q", a)
				}
				return &flow.CodedError{Code: "admin-exists", Message: "the box keeps its admin"}
			})
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			waitFor(t, j, "question", waiting(WaitQuestion))
			if how == "agent" {
				if err := j.Answer("cancel"); err != nil {
					t.Fatal(err)
				}
			} else {
				j.Act(flow.Input{Action: ActAnswerCancel})
			}
			if s := ended(t, j); s.Status != StatusCancelled || s.Error != nil {
				t.Fatalf("final %+v", s)
			}
		})
	}
}

// A runner returning ErrCancelled ends its job cancelled.
func TestARunnerReturningErrCancelledEndsCancelled(t *testing.T) {
	m, _, _ := newManager(t)
	j, err := m.start(KindInstall, target, Params{}, "", func(context.Context, *Job) error { return ErrCancelled })
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if s := ended(t, j); s.Status != StatusCancelled || s.Error != nil {
		t.Fatalf("final %+v", s)
	}
}

func TestWaitConfirmRefusesAnEmptyHost(t *testing.T) {
	m, _, _ := newManager(t)
	werr := make(chan error, 1)
	j, err := m.start(KindRemove, target, Params{}, "", func(ctx context.Context, j *Job) error {
		err := j.WaitConfirm("  ")
		werr <- err
		return err
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	select {
	case err := <-werr:
		refused(t, err, "bad-target")
	case <-time.After(2 * time.Second):
		t.Fatalf("an empty host was awaited; state %+v", j.State())
	}
	ended(t, j)
}

// The credentials of an installed server are revealed even when the job was
// cancelled before the reveal (during the claim, say): a cancel must not
// lose an admin password nobody has seen. A cancel during the reveal still
// ends it.
func TestTheCredentialsAreRevealedAfterAnEarlierCancel(t *testing.T) {
	m, _, _ := newManager(t)
	got := make(chan bool, 1)
	j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		<-ctx.Done()
		saved, err := j.WaitCredentials(creds)
		if err != nil {
			t.Errorf("WaitCredentials after a cancel: %v", err)
		}
		got <- saved
		return ctx.Err()
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	j.Cancel()
	waitFor(t, j, "credentials", waiting(WaitCredentials))
	if c := j.credentials(); c.Password != creds.Password {
		t.Fatalf("revealed %+v", c)
	}
	j.Act(flow.Input{Action: ActSaved, Values: map[string]string{"saved": "on"}})
	if !<-got {
		t.Fatal("not saved")
	}
	s := ended(t, j)
	if s.Status != StatusCancelled || s.Result["credentialsSaved"] != true {
		t.Fatalf("final %+v", s)
	}

	// A second Cancel, during the reveal, ends the wait.
	werr := make(chan error, 1)
	k, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		<-ctx.Done()
		_, err := j.WaitCredentials(creds)
		werr <- err
		return err
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	k.Cancel()
	waitFor(t, k, "credentials", waiting(WaitCredentials))
	k.Cancel()
	if err := <-werr; !errors.Is(err, ErrCancelled) {
		t.Fatalf("wait answered %v", err)
	}
	if c := k.credentials(); c != (Credentials{}) {
		t.Fatalf("credentials kept: %+v", c)
	}
	ended(t, k)
}

// The Manager's context ending (the process going away) ends a reveal too.
func TestTheManagersContextEndsAReveal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	m := NewManager(ctx, t.TempDir(), newFakeClock())
	werr := make(chan error, 1)
	j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		_, err := j.WaitCredentials(creds)
		werr <- err
		return err
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, j, "credentials", waiting(WaitCredentials))
	cancel()
	if err := <-werr; !errors.Is(err, ErrCancelled) {
		t.Fatalf("wait answered %v", err)
	}
	if s := ended(t, j); s.Status != StatusCancelled {
		t.Fatalf("final %+v", s)
	}
}

// While the credentials are revealed, the agent's cancel is refused without
// echoing anything: saving them is the person's alone. The page's Cancel and
// the Manager's context ending still end the reveal.
func TestTheAgentCannotCancelTheReveal(t *testing.T) {
	m, _, _ := newManager(t)
	werr := make(chan error, 1)
	j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		_, err := j.WaitCredentials(creds)
		werr <- err
		return err
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, j, "credentials", waiting(WaitCredentials))
	err = j.Answer("cancel")
	refused(t, err, "answer-refused")
	if err.Error() != "saving the credentials is the person's alone" {
		t.Fatalf("message %q", err.Error())
	}
	time.Sleep(20 * time.Millisecond)
	if s := j.State(); s.Status != StatusWaiting || s.Waiting != WaitCredentials {
		t.Fatalf("state after the agent's cancel %+v", s)
	}
	if c := j.credentials(); c.Password != creds.Password {
		t.Fatalf("revealed %+v", c)
	}
	if f, ok := field(j.Screen(), "saved"); !ok || f.Kind != flow.KindToggle {
		t.Fatalf("screen %+v", j.Screen())
	}
	sc := j.Screen()
	if len(sc.Reveal) == 0 || sc.Reveal[len(sc.Reveal)-1].Value != creds.Password {
		t.Fatalf("the page no longer reveals the password: %+v", sc.Reveal)
	}
	j.Act(flow.Input{Action: ActCancel})
	if err := <-werr; !errors.Is(err, ErrCancelled) {
		t.Fatalf("wait answered %v", err)
	}
	if s := ended(t, j); s.Status != StatusCancelled {
		t.Fatalf("final %+v", s)
	}
}

// OnWait hears every wait a job publishes, once each, after State reports
// it; the Manager's config directory is the one it was made with.
func TestOnWaitHearsEveryWait(t *testing.T) {
	m, _, dir := newManager(t)
	if m.ConfigDir() != dir {
		t.Fatalf("ConfigDir %q, want %q", m.ConfigDir(), dir)
	}
	heard := make(chan Waiting, 4)
	m.OnWait = func(j *Job) { heard <- j.State().Waiting }
	j, err := m.start(KindRemove, target, Params{}, "", func(ctx context.Context, j *Job) error {
		if err := j.WaitConfirm(target.Host); err != nil {
			return err
		}
		_, _, err := j.WaitPassword(false)
		return err
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if w := <-heard; w != WaitConfirm {
		t.Fatalf("first wait heard %q", w)
	}
	j.Act(flow.Input{Action: ActConfirm, Values: map[string]string{"confirmHost": target.Host}})
	if w := <-heard; w != WaitPassword {
		t.Fatalf("second wait heard %q", w)
	}
	j.Act(flow.Input{Action: ActPassword, Values: map[string]string{"password": "pw"}})
	ended(t, j)
	select {
	case w := <-heard:
		t.Fatalf("heard a wait nobody published: %q", w)
	default:
	}
}

// CheckParams refuses what a runner would refuse before a job is started
// for it: an install takes exactly one of a domain and a free name.
func TestCheckParamsRefusesAnInstallWithoutOneAddress(t *testing.T) {
	for _, p := range []Params{{}, {Domain: "d.example.com", FreeName: "myname"}, {FreeName: "x"}} {
		refused(t, p.Check(KindInstall), "bad-params")
	}
	for _, p := range []Params{{Domain: "d.example.com"}, {FreeName: "myname"}} {
		if err := p.Check(KindInstall); err != nil {
			t.Fatalf("%+v: %v", p, err)
		}
	}
	refused(t, Params{Account: "  "}.Check(KindResetTwoFactor), "bad-params")
	if err := (Params{Account: "admin"}).Check(KindResetTwoFactor); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if err := (Params{}).Check(KindRemove); err != nil {
		t.Fatalf("remove: %v", err)
	}
}
