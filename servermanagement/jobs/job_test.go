package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/servermanagement/flow"
)

// fakeClock is a Clock whose time moves only when a test advances it.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []fakeTimer
}

type fakeTimer struct {
	at time.Time
	ch chan time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	if d <= 0 {
		ch <- c.now
		return ch
	}
	c.timers = append(c.timers, fakeTimer{at: c.now.Add(d), ch: ch})
	return ch
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	kept := c.timers[:0]
	for _, t := range c.timers {
		if !t.at.After(c.now) {
			t.ch <- c.now
			continue
		}
		kept = append(kept, t)
	}
	c.timers = kept
}

var target = flow.ConnectForm{Host: "box.example.com", Port: 22, User: "root", Auth: "password"}

func newManager(t *testing.T) (*Manager, *fakeClock, string) {
	t.Helper()
	dir := t.TempDir()
	clock := newFakeClock()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return NewManager(ctx, dir, clock), clock, dir
}

// waitFor polls j until cond holds for its state, failing after a second.
func waitFor(t *testing.T, j *Job, what string, cond func(State) bool) State {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s := j.State()
		if cond(s) {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; state %+v", what, s)
		}
		time.Sleep(time.Millisecond)
	}
}

func waiting(w Waiting) func(State) bool {
	return func(s State) bool { return s.Status == "waiting" && s.Waiting == w }
}

func ended(t *testing.T, j *Job) State {
	t.Helper()
	select {
	case <-j.Done():
	case <-time.After(2 * time.Second):
		t.Fatalf("job did not end; state %+v", j.State())
	}
	return j.State()
}

// stateJSON is the job's state exactly as a tool result carries it.
func stateJSON(t *testing.T, j *Job) string {
	t.Helper()
	b, err := json.Marshal(j.State())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

func noSecretIn(t *testing.T, j *Job, secrets ...string) {
	t.Helper()
	js := stateJSON(t, j)
	for _, s := range secrets {
		if strings.Contains(js, s) {
			t.Fatalf("state carries the secret %q: %s", s, js)
		}
	}
}

func refused(t *testing.T, err error, code string) {
	t.Helper()
	var ce *flow.CodedError
	if !errors.As(err, &ce) || ce.Code != code {
		t.Fatalf("want a %s refusal, got %v", code, err)
	}
}

func TestAPasswordWaitHandsThePagesPasswordToTheRunnerAndNeverShowsIt(t *testing.T) {
	m, _, _ := newManager(t)
	got := make(chan string, 1)
	j, err := m.start(KindInstall, target, Params{Domain: "share.example.com"}, "claude-code 2.1", func(ctx context.Context, j *Job) error {
		pw, _, err := j.WaitPassword(false)
		if err != nil {
			return err
		}
		got <- pw
		j.SetStep("provision", "Installing HyperDrop", "done")
		j.SetResult("adminUser", "admin")
		j.SetNext("Paste the join code into HyperDrop Desktop.")
		return nil
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	s := waitFor(t, j, "password wait", waiting(WaitPassword))
	if s.Agent != "claude-code 2.1" || s.Host != target.Host || s.Kind != KindInstall || s.Window != "none" {
		t.Fatalf("state: %+v", s)
	}
	if s.Next == "" {
		t.Fatal("a waiting job names what the person does next")
	}
	aerr := j.Answer("sw0rdfish-SSH")
	refused(t, aerr, "answer-refused")
	if strings.Contains(aerr.Error(), "sw0rdfish-SSH") {
		t.Fatalf("the refusal repeats the answer: %v", aerr)
	}

	j.Act(flow.Input{Action: ActPassword, Values: map[string]string{"password": ""}})
	s = waitFor(t, j, "still waiting", waiting(WaitPassword))
	if j.Screen().Notice == "" {
		t.Fatal("an empty password is refused on the page")
	}

	j.Act(flow.Input{Action: ActPassword, Values: map[string]string{"password": "sw0rdfish-SSH"}})
	if pw := <-got; pw != "sw0rdfish-SSH" {
		t.Fatalf("runner got %q", pw)
	}
	s = ended(t, j)
	if s.Status != "done" || s.Result["adminUser"] != "admin" || len(s.Steps) != 1 || s.Steps[0].State != "done" {
		t.Fatalf("final state: %+v", s)
	}
	if s.Next != "Paste the join code into HyperDrop Desktop." {
		t.Fatalf("next: %q", s.Next)
	}
	noSecretIn(t, j, "sw0rdfish-SSH")
}

func TestAKeyPassphraseWaitNeedsThePassphrase(t *testing.T) {
	m, _, _ := newManager(t)
	got := make(chan string, 1)
	key := flow.ConnectForm{Host: "10.0.0.5", Port: 2222, User: "deploy", Auth: "key", KeyPath: "/k/id_ed25519"}
	j, err := m.start(KindResetTwoFactor, key, Params{Account: "admin"}, "", func(ctx context.Context, j *Job) error {
		_, pp, err := j.WaitPassword(true)
		got <- pp
		return err
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, j, "passphrase wait", waiting(WaitPassword))
	j.Act(flow.Input{Action: ActPassword, Values: map[string]string{"password": "x"}})
	waitFor(t, j, "still waiting", waiting(WaitPassword))
	j.Act(flow.Input{Action: ActPassword, Values: map[string]string{"keyPassphrase": "correct horse"}})
	if pp := <-got; pp != "correct horse" {
		t.Fatalf("passphrase: %q", pp)
	}
	if s := ended(t, j); s.Status != "done" {
		t.Fatalf("status %q", s.Status)
	}
	noSecretIn(t, j, "correct horse")
}

func TestARemovalWaitsOnTheHostTypedOnThePageAndAnAnswerCannotConfirm(t *testing.T) {
	m, _, _ := newManager(t)
	confirmed := make(chan struct{})
	j, err := m.start(KindRemove, target, Params{Purge: true}, "", func(ctx context.Context, j *Job) error {
		if err := j.WaitConfirm(target.Host); err != nil {
			return err
		}
		close(confirmed)
		return nil
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, j, "confirm wait", waiting(WaitConfirm))
	for _, a := range []string{"approved", "reset", "confirm", target.Host, "yes"} {
		if err := j.Answer(a); err == nil {
			t.Fatalf("Answer(%q) confirmed a removal", a)
		}
	}
	j.Act(flow.Input{Action: ActConfirm, Values: map[string]string{"confirmHost": "other.example.com"}})
	waitFor(t, j, "still waiting after a wrong host", waiting(WaitConfirm))
	if j.Screen().Notice == "" {
		t.Fatal("a wrong host is refused on the page")
	}
	// The host is compared exactly, as the command line's --confirm is:
	// another spelling of the same name is refused.
	j.Act(flow.Input{Action: ActConfirm, Values: map[string]string{"confirmHost": "BOX.example.com"}})
	waitFor(t, j, "still waiting after another spelling", waiting(WaitConfirm))
	if j.Screen().Notice == "" {
		t.Fatal("another spelling of the host is refused on the page")
	}
	select {
	case <-confirmed:
		t.Fatal("confirmed without the host")
	default:
	}
	j.Act(flow.Input{Action: ActConfirm, Values: map[string]string{"confirmHost": " box.example.com "}})
	<-confirmed
	if s := ended(t, j); s.Status != "done" {
		t.Fatalf("status %q", s.Status)
	}
}

// The admin-exists question shows on State, but only the page chooses a
// new admin password: the agent's reset and reset-keep-domain are refused,
// and its cancel ends the job as the page's does.
func TestTheAdminExistsQuestionIsThePersonsToAnswer(t *testing.T) {
	for _, tc := range []struct {
		answer string
		viaAct string
	}{
		{answer: "reset", viaAct: ActAnswerReset},
		{answer: "reset-keep-domain", viaAct: ActAnswerResetKeepDomain},
		{answer: "cancel", viaAct: ActAnswerCancel},
		{answer: "cancel"},
	} {
		t.Run(tc.answer+tc.viaAct, func(t *testing.T) {
			m, _, _ := newManager(t)
			got := make(chan flow.Answer, 1)
			q := flow.Question{Kind: "admin-exists", Admins: []string{"admin"}, CurrentDomain: "old.example.com", DomainChanging: true}
			j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
				a, err := j.WaitQuestion(q)
				got <- a
				return err
			})
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			s := waitFor(t, j, "question wait", waiting(WaitQuestion))
			if s.Question == nil || s.Question.Kind != "admin-exists" || s.Question.CurrentDomain != "old.example.com" {
				t.Fatalf("question: %+v", s.Question)
			}
			if !strings.Contains(s.Next, "Server Management window") {
				t.Fatalf("next %q", s.Next)
			}
			for _, a := range []string{"reset", "reset-keep-domain"} {
				err := j.Answer(a)
				refused(t, err, "answer-refused")
				if !strings.Contains(err.Error(), "the person chooses this in Server Management's window") {
					t.Fatalf("refusal %q", err)
				}
			}
			waitFor(t, j, "still waiting after the agent's answers", waiting(WaitQuestion))
			if tc.viaAct != "" {
				j.Act(flow.Input{Action: tc.viaAct})
			} else if err := j.Answer(tc.answer); err != nil {
				t.Fatalf("Answer: %v", err)
			}
			if a := <-got; string(a) != tc.answer {
				t.Fatalf("runner got %q", a)
			}
			if s := ended(t, j); s.Question != nil || s.Status != "done" {
				t.Fatalf("final: %+v", s)
			}
		})
	}
}

func TestATOTPQuestionIsTheWindowsAlone(t *testing.T) {
	m, _, _ := newManager(t)
	got := make(chan flow.Answer, 1)
	j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		a, err := j.WaitQuestion(flow.Question{Kind: "totp", Account: "admin"})
		got <- a
		return err
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	s := waitFor(t, j, "totp wait", waiting(WaitQuestion))
	if s.Question != nil {
		t.Fatalf("a totp question reaches the agent: %+v", s.Question)
	}
	for _, a := range []string{"reset", "reset-keep-domain", "approved", "code:123456", "123456"} {
		refused(t, j.Answer(a), "answer-refused")
	}
	j.Act(flow.Input{Action: ActAnswerCode, Values: map[string]string{"code": ""}})
	waitFor(t, j, "still waiting on an empty code", waiting(WaitQuestion))
	j.Act(flow.Input{Action: ActAnswerCode, Values: map[string]string{"code": " 482913 "}})
	if a := <-got; a != "code:482913" {
		t.Fatalf("runner got %q", a)
	}
	ended(t, j)
	noSecretIn(t, j, "482913")
}

func TestAnApprovalWaitStopsAtTheFirstDeadlineThoughTheLinkRenews(t *testing.T) {
	m, clock, _ := newManager(t)
	start := clock.Now()
	results := make(chan bool, 10)
	j, err := m.start(KindInstall, target, Params{FreeName: "mybox"}, "", func(ctx context.Context, j *Job) error {
		for i := 1; ; i++ {
			// A renewing link: each pending answer names a later expiry.
			approved, err := j.WaitApproval("https://names.example/approve/"+string(rune('0'+i)), clock.Now().Add(10*time.Minute))
			if err != nil {
				return err
			}
			results <- approved
			if !approved {
				j.SetResult("freeName", map[string]any{"fqdn": "mybox.hyperdrop.link", "claimed": false})
				return nil
			}
		}
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, j, "approval wait", waiting(WaitApproval))
	if err := j.Answer("approved"); err != nil {
		t.Fatalf("Answer approved: %v", err)
	}
	if !<-results {
		t.Fatal("the agent's approval did not reach the runner")
	}
	waitFor(t, j, "second approval wait", waiting(WaitApproval))
	clock.Advance(6 * time.Minute)
	j.Act(flow.Input{Action: ActApproved})
	if !<-results {
		t.Fatal("the page's approval did not reach the runner")
	}
	waitFor(t, j, "third approval wait", waiting(WaitApproval))
	// The link renewed to start+16m, but the first deadline was start+10m.
	clock.Advance(4 * time.Minute)
	if <-results {
		t.Fatal("the wait ended approved")
	}
	if clock.Now().Sub(start) != 10*time.Minute {
		t.Fatalf("stopped at %v", clock.Now().Sub(start))
	}
	if s := ended(t, j); s.Status != "done" {
		t.Fatalf("status %q", s.Status)
	}
}

func TestAnApprovalWaitWithNoExpiryLastsFifteenMinutes(t *testing.T) {
	m, clock, _ := newManager(t)
	result := make(chan bool, 1)
	j, err := m.start(KindInstall, target, Params{FreeName: "mybox"}, "", func(ctx context.Context, j *Job) error {
		approved, err := j.WaitApproval("https://names.example/approve/1", time.Time{})
		result <- approved
		return err
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, j, "approval wait", waiting(WaitApproval))
	clock.Advance(14*time.Minute + 59*time.Second)
	select {
	case <-result:
		t.Fatal("ended before 15 minutes")
	case <-time.After(20 * time.Millisecond):
	}
	clock.Advance(time.Second)
	if <-result {
		t.Fatal("ended approved")
	}
	ended(t, j)
}

var creds = Credentials{
	Server:    "https://share.example.com",
	AdminUser: "admin",
	Password:  "Adm1n-Pa55-Secret",
	JoinCode:  "HDJOIN-SECRET-CODE",
	JoinLink:  "hyperdrop://join?c=HDJOIN-SECRET-CODE",
}

func TestSavedCredentialsEndTheJobAndWipeThePassword(t *testing.T) {
	m, _, _ := newManager(t)
	saved := make(chan bool, 1)
	j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		ok, err := j.WaitCredentials(creds)
		saved <- ok
		return err
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, j, "credentials wait", waiting(WaitCredentials))
	if c := j.credentials(); c.Password != creds.Password || c.JoinCode != creds.JoinCode {
		t.Fatalf("the page cannot read the credentials: %+v", c)
	}
	noSecretIn(t, j, creds.Password, creds.JoinCode)
	refused(t, j.Answer("approved"), "answer-refused")
	j.Act(flow.Input{Action: ActSaved, Values: map[string]string{"saved": "on"}})
	if !<-saved {
		t.Fatal("saved did not reach the runner")
	}
	s := ended(t, j)
	if s.Status != "done" || s.Result["credentialsSaved"] != true {
		t.Fatalf("final: %+v", s)
	}
	if c := j.credentials(); c != (Credentials{}) {
		t.Fatalf("credentials kept after saving: %+v", c)
	}
	noSecretIn(t, j, creds.Password, creds.JoinCode)
}

// Credentials nobody saves stay revealed however long the person takes,
// until the page's Cancel drops them unsaved.
func TestCredentialsNobodySavesStayRevealedUntilCancelled(t *testing.T) {
	m, clock, _ := newManager(t)
	saved := make(chan bool, 1)
	j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		ok, err := j.WaitCredentials(creds)
		saved <- ok
		return err
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, j, "credentials wait", waiting(WaitCredentials))
	clock.Advance(24 * time.Hour)
	select {
	case <-saved:
		t.Fatal("the reveal ended by itself")
	case <-time.After(20 * time.Millisecond):
	}
	if c := j.credentials(); c.Password != creds.Password {
		t.Fatalf("credentials dropped while revealed: %+v", c)
	}
	j.Act(flow.Input{Action: ActCancel})
	if <-saved {
		t.Fatal("ended as saved")
	}
	if s := ended(t, j); s.Status != StatusCancelled {
		t.Fatalf("final: %+v", s)
	}
	if c := j.credentials(); c != (Credentials{}) {
		t.Fatalf("credentials kept after the cancel: %+v", c)
	}
}

func TestCancelEndsTheJobAtEveryWait(t *testing.T) {
	waits := map[Waiting]func(j *Job) error{
		WaitPassword: func(j *Job) error { _, _, err := j.WaitPassword(false); return err },
		WaitConfirm:  func(j *Job) error { return j.WaitConfirm(target.Host) },
		WaitQuestion: func(j *Job) error { _, err := j.WaitQuestion(flow.Question{Kind: "totp"}); return err },
		WaitApproval: func(j *Job) error { _, err := j.WaitApproval("https://n/a", time.Time{}); return err },
		WaitCredentials: func(j *Job) error {
			_, err := j.WaitCredentials(creds)
			return err
		},
	}
	for w, call := range waits {
		for _, how := range []string{"Cancel", "page", "agent"} {
			if w == WaitCredentials && how == "agent" {
				// The agent cannot end a reveal: TestTheAgentCannotCancelTheReveal.
				continue
			}
			t.Run(string(w)+"/"+how, func(t *testing.T) {
				m, _, _ := newManager(t)
				werr := make(chan error, 1)
				j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
					err := call(j)
					werr <- err
					return err
				})
				if err != nil {
					t.Fatalf("Start: %v", err)
				}
				waitFor(t, j, string(w), waiting(w))
				switch how {
				case "Cancel":
					j.Cancel()
				case "page":
					j.Act(flow.Input{Action: ActCancel})
				case "agent":
					if err := j.Answer("cancel"); err != nil {
						t.Fatalf("Answer cancel: %v", err)
					}
				}
				if err := <-werr; !errors.Is(err, ErrCancelled) {
					t.Fatalf("wait answered %v", err)
				}
				s := ended(t, j)
				if s.Status != "cancelled" || s.Waiting != "" || s.Error != nil {
					t.Fatalf("final: %+v", s)
				}
				if c := j.credentials(); c != (Credentials{}) {
					t.Fatalf("credentials kept after cancel: %+v", c)
				}
			})
		}
	}
}

func TestCancelDuringTheWorkCancelsItsContext(t *testing.T) {
	m, _, _ := newManager(t)
	j, err := m.start(KindRemove, target, Params{}, "", func(ctx context.Context, j *Job) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, j, "running", func(s State) bool { return s.Status == "running" })
	j.Cancel()
	if s := ended(t, j); s.Status != "cancelled" {
		t.Fatalf("status %q", s.Status)
	}
}

func TestAFailedRunCarriesItsCode(t *testing.T) {
	m, _, _ := newManager(t)
	j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		j.AddLog("connecting")
		return &flow.CodedError{Code: "ssh-auth", Message: "the server refused the password"}
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	s := ended(t, j)
	if s.Status != "failed" || s.Error == nil || s.Error.Code != "ssh-auth" || len(s.Log) != 1 {
		t.Fatalf("final: %+v", s)
	}

	j, err = m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		return errors.New("disk full")
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if s := ended(t, j); s.Status != "failed" || s.Error == nil || s.Error.Code != "failed" || s.Error.Message != "disk full" {
		t.Fatalf("final: %+v", s)
	}
}

func TestARunnerSetErrorFailsTheJobThoughItReturnsNil(t *testing.T) {
	m, _, _ := newManager(t)
	j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		j.SetError(&flow.CodedError{Code: "signin-failed", Message: "could not sign in"})
		return nil
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if s := ended(t, j); s.Status != "failed" || s.Error.Code != "signin-failed" {
		t.Fatalf("final: %+v", s)
	}
}

func TestTheLogKeepsTheLastFiftyLines(t *testing.T) {
	m, _, _ := newManager(t)
	j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		for i := 0; i < 120; i++ {
			j.AddLog("line " + string(rune('A'+i%26)))
		}
		j.AddLog("last")
		return nil
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	s := ended(t, j)
	if len(s.Log) != 50 || s.Log[49] != "last" {
		t.Fatalf("log: %d lines, last %q", len(s.Log), s.Log[len(s.Log)-1])
	}
}

func TestASecondStartOnTheSameTargetIsJobRunning(t *testing.T) {
	m, _, dir := newManager(t)
	release := make(chan struct{})
	first, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		<-release
		return nil
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "jobs", "box.example.com_22.lock")); err != nil {
		t.Fatalf("lock file: %v", err)
	}

	noop := func(ctx context.Context, j *Job) error { return nil }
	_, err = m.start(KindRemove, target, Params{}, "", noop)
	refused(t, err, "job-running")
	if !strings.Contains(err.Error(), first.State().ID) || !strings.Contains(err.Error(), target.Host) {
		t.Fatalf("message: %v", err)
	}

	// Another Server Management process holding the same config dir.
	other := NewManager(context.Background(), dir, newFakeClock())
	_, err = other.start(KindRemove, target, Params{}, "", noop)
	refused(t, err, "job-running")

	// Another port on the same host is another target.
	elsewhere := target
	elsewhere.Port = 2222
	j, err := m.start(KindRemove, elsewhere, Params{}, "", noop)
	if err != nil {
		t.Fatalf("Start on another port: %v", err)
	}
	ended(t, j)

	close(release)
	ended(t, first)
	j, err = other.start(KindRemove, target, Params{}, "", noop)
	if err != nil {
		t.Fatalf("Start after the first ended: %v", err)
	}
	ended(t, j)
}

func TestTheManagersContextEndingCancelsEveryJobAndReleasesItsLock(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	m := NewManager(ctx, dir, newFakeClock())
	a, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		_, _, err := j.WaitPassword(false)
		return err
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	b, err := m.start(KindRemove, flow.ConnectForm{Host: "other.example.com"}, Params{}, "", func(ctx context.Context, j *Job) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, a, "password wait", waiting(WaitPassword))
	cancel()
	for _, j := range []*Job{a, b} {
		if s := ended(t, j); s.Status != "cancelled" {
			t.Fatalf("%s: status %q", s.ID, s.Status)
		}
	}
	fresh := NewManager(context.Background(), dir, newFakeClock())
	j, err := fresh.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error { return nil })
	if err != nil {
		t.Fatalf("the lock outlived the cancelled job: %v", err)
	}
	ended(t, j)
}

func TestJobsHaveSixteenHexIDsAndAreFoundByID(t *testing.T) {
	m, _, _ := newManager(t)
	hex16 := regexp.MustCompile(`^[0-9a-f]{16}$`)
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		j, err := m.start(KindInstall, flow.ConnectForm{Host: "h" + string(rune('a'+i))}, Params{}, "", func(ctx context.Context, j *Job) error { return nil })
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		id := j.State().ID
		if !hex16.MatchString(id) || seen[id] {
			t.Fatalf("id %q", id)
		}
		seen[id] = true
		if got, ok := m.Get(id); !ok || got != j {
			t.Fatalf("Get(%q) = %v, %v", id, got, ok)
		}
		ended(t, j)
		if _, ok := m.Get(id); !ok {
			t.Fatal("a finished job is still found")
		}
	}
	if _, ok := m.Get("0000000000000000"); ok {
		t.Fatal("found a job that was never started")
	}
}

func TestStartRefusesAnUnknownKindOrAMissingHost(t *testing.T) {
	m, _, _ := newManager(t)
	noop := func(ctx context.Context, j *Job) error { return nil }
	if _, err := m.start("reboot", target, Params{}, "", noop); err == nil {
		t.Fatal("started an unknown kind")
	}
	if _, err := m.start(KindInstall, flow.ConnectForm{}, Params{}, "", noop); err == nil {
		t.Fatal("started without a host")
	}
}

func TestAnAnswerNothingWaitsForIsRefused(t *testing.T) {
	m, _, _ := newManager(t)
	release := make(chan struct{})
	j, err := m.start(KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		<-release
		return nil
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	refused(t, j.Answer("approved"), "not-waiting")
	refused(t, j.Answer("reset"), "not-waiting")
	refused(t, j.Answer("launch"), "bad-answer")
	close(release)
	ended(t, j)
}

// TestStateNeverCarriesASecret drives one job through every secret the
// job machinery sees and checks the marshalled state at each stop.
func TestStateNeverCarriesASecret(t *testing.T) {
	m, _, _ := newManager(t)
	withSecrets := target
	withSecrets.Password = "Target-Pw-Secret"
	withSecrets.KeyPassphrase = "Target-Pp-Secret"
	secrets := []string{"Target-Pw-Secret", "Target-Pp-Secret", "SSH-Pw-Secret", "Key-Pp-Secret", "731904", creds.Password, creds.JoinCode}
	next := make(chan struct{})
	j, err := m.start(KindInstall, withSecrets, Params{}, "", func(ctx context.Context, j *Job) error {
		if _, _, err := j.WaitPassword(true); err != nil {
			return err
		}
		<-next
		if _, err := j.WaitQuestion(flow.Question{Kind: "totp", Account: "admin"}); err != nil {
			return err
		}
		<-next
		_, err := j.WaitCredentials(creds)
		return err
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, j, "password", waiting(WaitPassword))
	noSecretIn(t, j, secrets...)
	j.Act(flow.Input{Action: ActPassword, Values: map[string]string{"password": "SSH-Pw-Secret", "keyPassphrase": "Key-Pp-Secret"}})
	waitFor(t, j, "running", func(s State) bool { return s.Status == "running" })
	noSecretIn(t, j, secrets...)
	next <- struct{}{}
	waitFor(t, j, "totp", waiting(WaitQuestion))
	j.Act(flow.Input{Action: ActAnswerCode, Values: map[string]string{"code": "731904"}})
	waitFor(t, j, "running", func(s State) bool { return s.Status == "running" })
	noSecretIn(t, j, secrets...)
	next <- struct{}{}
	waitFor(t, j, "credentials", waiting(WaitCredentials))
	noSecretIn(t, j, secrets...)
	j.Act(flow.Input{Action: ActSaved, Values: map[string]string{"saved": "on"}})
	ended(t, j)
	noSecretIn(t, j, secrets...)
	if tg := j.Target(); tg.Password != "" || tg.KeyPassphrase != "" {
		t.Fatalf("the target's secrets outlived the job: %+v", tg)
	}
}

func TestAStepAddedWithoutALabelIsLabelledWithItsID(t *testing.T) {
	m, _, _ := newManager(t)
	j := startJob(t, m, KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		j.SetStep("claim", "", "failed")
		j.SetStep("claim", "", "failed")
		return nil
	})
	s := ended(t, j)
	if len(s.Steps) != 1 || s.Steps[0].Label != "claim" {
		t.Fatalf("steps %+v", s.Steps)
	}
}

// credentials is what the credentials screen reveals; empty outside that
// wait.
func (j *Job) credentials() Credentials {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.creds
}
