package jobs

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"hyperdrop/servermanagement/flow"
)

// passwordThenHold is a run that waits for the password and then for the
// job to be cancelled.
func passwordThenHold(ctx context.Context, j *Job) error {
	if _, _, err := j.WaitPassword(false); err != nil {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}

// proceed waits for the test to let the run go on, or for the job to be
// cancelled, so a failing test never leaves a run blocked.
func proceed(ctx context.Context, step <-chan struct{}) error {
	select {
	case <-step:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func startJob(t *testing.T, m *Manager, kind Kind, tg flow.ConnectForm, p Params, agent string, run RunFunc) *Job {
	t.Helper()
	j, err := m.start(kind, tg, p, agent, run)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { j.Cancel(); <-j.Done() })
	return j
}

// pageSession exchanges the one-time token in u for the page's session, as
// the page's script does, and answers the page's origin and its client.
func pageSession(t *testing.T, u string) (string, *http.Client, int) {
	t.Helper()
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + parsed.Host
	tok := strings.TrimPrefix(parsed.Fragment, "t=")
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	req, _ := http.NewRequest("POST", base+"/session", strings.NewReader(`{"token":"`+tok+`"}`))
	req.Header.Set("Origin", base)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return base, c, resp.StatusCode
}

// events opens the page's screen stream and answers a reader of its next
// screen.
func events(t *testing.T, base string, c *http.Client) (next func() flow.Screen, closeIt func()) {
	t.Helper()
	resp, err := c.Get(base + "/events")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("events: %v %v", resp, err)
	}
	r := bufio.NewReader(resp.Body)
	next = func() flow.Screen {
		t.Helper()
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				t.Fatalf("stream: %v", err)
			}
			if data, ok := strings.CutPrefix(line, "data: "); ok {
				var sc flow.Screen
				if err := json.Unmarshal([]byte(data), &sc); err != nil {
					t.Fatalf("screen %q: %v", data, err)
				}
				return sc
			}
		}
	}
	return next, func() { resp.Body.Close() }
}

func screenJSON(t *testing.T, sc flow.Screen) string {
	t.Helper()
	b, err := json.Marshal(sc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func field(sc flow.Screen, id string) (flow.Field, bool) {
	for _, f := range sc.Fields {
		if f.ID == id {
			return f, true
		}
	}
	return flow.Field{}, false
}

func action(sc flow.Screen, id string) (flow.Action, bool) {
	for _, a := range sc.Actions {
		if a.ID == id {
			return a, true
		}
	}
	return flow.Action{}, false
}

// panelAction finds an action the job window's panel offers.
func panelAction(sc flow.Screen, id string) (flow.Action, bool) {
	for _, a := range sc.Panel.Actions {
		if a.ID == id {
			return a, true
		}
	}
	return flow.Action{}, false
}

// outsideReveal is the screen as JSON with the reveal, the join code and
// its link left out: everything a secret may never reach.
func outsideReveal(t *testing.T, sc flow.Screen) string {
	t.Helper()
	sc.Reveal, sc.JoinCode, sc.JoinLink = nil, "", ""
	return screenJSON(t, sc)
}

// wantNothingToDo is the line under a job's title while it waits for nobody.
const wantNothingToDo = "Nothing to do right now. You can close this window; it comes back when you're needed."

func noteText(sc flow.Screen) string {
	var b strings.Builder
	for _, f := range sc.Fields {
		b.WriteString(f.Label + " " + f.Value + " " + f.Help + "\n")
	}
	return b.String()
}

func TestServeWritesARecordThatHoldsNoSecret(t *testing.T) {
	m, _, dir := newManager(t)
	tg := target
	tg.Password = "Target-Pw-Secret"
	tg.KeyPassphrase = "Target-Pp-Secret"
	j := startJob(t, m, KindInstall, tg, Params{}, "claude-code 2.1", passwordThenHold)
	waitFor(t, j, "password", waiting(WaitPassword))

	u, err := j.Serve()
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if !strings.HasPrefix(u, "http://127.0.0.1:") {
		t.Fatalf("url %q", u)
	}
	path := filepath.Join(dir, "jobs", j.ID()+".json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("record mode %v, want 0600", info.Mode().Perm())
	}
	dinfo, _ := os.Stat(filepath.Join(dir, "jobs"))
	if dinfo.Mode().Perm() != 0o700 {
		t.Fatalf("jobs dir mode %v, want 0700", dinfo.Mode().Perm())
	}

	raw, _ := os.ReadFile(path)
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("record %q: %v", raw, err)
	}
	var keys []string
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != "agent,host,id,kind,pid,port,token" {
		t.Fatalf("record keys %v", keys)
	}
	for _, s := range []string{"Target-Pw-Secret", "Target-Pp-Secret"} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("the record holds a secret: %s", raw)
		}
	}

	r, err := ReadRecord(dir, j.ID())
	if err != nil {
		t.Fatalf("ReadRecord: %v", err)
	}
	parsed, _ := url.Parse(u)
	if r.ID != j.ID() || r.Kind != KindInstall || r.Host != target.Host || r.Agent != "claude-code 2.1" ||
		r.PID != os.Getpid() || strconv.Itoa(r.Port) != parsed.Port() || "t="+r.Token != parsed.Fragment {
		t.Fatalf("record %+v for url %q", r, u)
	}

	if s := j.State(); s.Window != "none" {
		t.Fatalf("window before a page connects: %q", s.Window)
	}
	base, c, code := pageSession(t, "http://127.0.0.1:"+strconv.Itoa(r.Port)+"/#t="+r.Token)
	if code != 204 {
		t.Fatalf("the record's token opens no session: %d", code)
	}
	next, closeIt := events(t, base, c)
	if sc := next(); sc.Screen != "job-password" {
		t.Fatalf("first screen %+v", sc)
	}
	waitFor(t, j, "window open", func(s State) bool { return s.Window == "open" })
	closeIt()
	waitFor(t, j, "window closed", func(s State) bool { return s.Window == "closed" })
}

func TestReadRecordTakesOnlyAJobID(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "jobs"), 0o700)
	os.WriteFile(filepath.Join(dir, "x.json"), []byte(`{"id":"x","port":1}`), 0o600)
	for _, id := range []string{"", "../x", "0123456789ABCDEF", "0123456789abcdef/..", "0123"} {
		if _, err := ReadRecord(dir, id); err == nil {
			t.Fatalf("ReadRecord(%q) read something", id)
		}
	}
	if _, err := ReadRecord(dir, "0123456789abcdef"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a missing record: %v", err)
	}
}

func TestTheRecordAndThePageEndWithTheJob(t *testing.T) {
	m, _, dir := newManager(t)
	j := startJob(t, m, KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		if _, _, err := j.WaitPassword(false); err != nil {
			return err
		}
		return errors.New("ssh: connection refused")
	})
	waitFor(t, j, "password", waiting(WaitPassword))
	u, err := j.Serve()
	if err != nil {
		t.Fatal(err)
	}
	base, c, _ := pageSession(t, u)
	next, closeIt := events(t, base, c)
	defer closeIt()
	next()

	j.Act(flow.Input{Action: ActPassword, Values: map[string]string{"password": "pw"}})
	<-j.Done()
	if _, err := os.Stat(filepath.Join(dir, "jobs", j.ID()+".json")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the record outlived the job: %v", err)
	}
	var last flow.Screen
	for {
		last = next()
		if last.Finished {
			break
		}
	}
	if last.Screen != "job-failed" || !strings.Contains(last.Notice, "connection refused") {
		t.Fatalf("final screen %+v", last)
	}
	if _, err := c.Get(base + "/"); err == nil {
		t.Fatal("the page still answers after the job ended")
	}
	if _, err := j.Serve(); err == nil {
		t.Fatal("an ended job served a page")
	}
	if _, err := j.Reopen(); err == nil {
		t.Fatal("an ended job reopened a page")
	}
}

func TestReopenGivesAFreshTokenAndRewritesTheRecord(t *testing.T) {
	m, _, dir := newManager(t)
	j := startJob(t, m, KindInstall, target, Params{}, "", passwordThenHold)
	waitFor(t, j, "password", waiting(WaitPassword))
	if _, err := j.Reopen(); err == nil {
		t.Fatal("Reopen before Serve")
	}
	u, err := j.Serve()
	if err != nil {
		t.Fatal(err)
	}
	base, first, code := pageSession(t, u)
	if code != 204 {
		t.Fatalf("first session %d", code)
	}

	again, err := j.Reopen()
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	r, _ := ReadRecord(dir, j.ID())
	if !strings.HasSuffix(again, "/#t="+r.Token) || strings.Contains(u, r.Token) {
		t.Fatalf("record token %q for reopened %q (first %q)", r.Token, again, u)
	}
	if _, _, code := pageSession(t, u); code != 403 {
		t.Fatalf("the first token after a reopen: %d", code)
	}
	if _, _, code := pageSession(t, again); code != 204 {
		t.Fatalf("the reopened token: %d", code)
	}
	next, closeIt := events(t, base, first)
	defer closeIt()
	if sc := next(); sc.Screen != "job-password" {
		t.Fatalf("the first window after a reopen: %+v", sc)
	}
	if u2, err := j.Serve(); err != nil || u2 != again {
		t.Fatalf("Serve after a reopen answers %q %v, want the reopened %q", u2, err, again)
	}
}

// Serve only makes sure the page exists: a second Serve answers the same
// URL, leaves the record alone and never spends the token a window
// launched from the first one has yet to exchange.
func TestServeTwiceKeepsTheTokenAWindowIsOpeningWith(t *testing.T) {
	m, _, dir := newManager(t)
	j := startJob(t, m, KindInstall, target, Params{}, "", passwordThenHold)
	waitFor(t, j, "password", waiting(WaitPassword))
	u, err := j.Serve()
	if err != nil {
		t.Fatal(err)
	}
	before, _ := ReadRecord(dir, j.ID())
	again, err := j.Serve()
	if err != nil || again != u {
		t.Fatalf("second Serve %q %v, want %q", again, err, u)
	}
	if after, _ := ReadRecord(dir, j.ID()); after != before {
		t.Fatalf("a second Serve rewrote the record: %+v, was %+v", after, before)
	}
	if _, _, code := pageSession(t, u); code != 204 {
		t.Fatalf("the first token after a second Serve: %d", code)
	}

	reopened, err := j.Reopen()
	if err != nil || reopened == u {
		t.Fatalf("Reopen %q %v", reopened, err)
	}
	if _, _, code := pageSession(t, u); code != 403 {
		t.Fatalf("the old token after a reopen: %d", code)
	}
	if _, _, code := pageSession(t, reopened); code != 204 {
		t.Fatalf("the reopened token: %d", code)
	}
}

// The agent quitting while a job waits for the password is the Manager's
// context ending: every job is cancelled, its record removed and its lock
// released.
func TestAnAbandonedJobCleansUp(t *testing.T) {
	dir := t.TempDir()
	ctx, quit := context.WithCancel(context.Background())
	defer quit()
	m := NewManager(ctx, dir, newFakeClock())
	j, err := m.start(KindInstall, target, Params{}, "", passwordThenHold)
	if err != nil {
		t.Fatal(err)
	}
	other := flow.ConnectForm{Host: "second.example.com", Port: 22, User: "root", Auth: "agent"}
	k, err := m.start(KindRemove, other, Params{}, "", func(ctx context.Context, j *Job) error {
		return j.WaitConfirm(other.Host)
	})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, j, "password", waiting(WaitPassword))
	waitFor(t, k, "confirm", waiting(WaitConfirm))
	u, err := j.Serve()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Serve(); err != nil {
		t.Fatal(err)
	}
	base, c, _ := pageSession(t, u)
	next, closeIt := events(t, base, c)
	defer closeIt()
	next()

	quit()
	for _, job := range []*Job{j, k} {
		s := ended(t, job)
		if s.Status != StatusCancelled {
			t.Fatalf("%s: %+v", job.ID(), s)
		}
		if _, err := ReadRecord(dir, job.ID()); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s: record after the abandon: %v", job.ID(), err)
		}
	}
	var last flow.Screen
	for !last.Finished {
		last = next()
	}
	if last.Screen != "job-cancelled" {
		t.Fatalf("the window's last screen %+v", last)
	}
	fresh := NewManager(context.Background(), dir, nil)
	for _, tg := range []flow.ConnectForm{target, other} {
		again, err := fresh.start(KindInstall, tg, Params{}, "", func(ctx context.Context, j *Job) error { return nil })
		if err != nil {
			t.Fatalf("the lock of %s outlived the abandoned job: %v", tg.Host, err)
		}
		<-again.Done()
	}
}

func TestEveryChangeReachesTheOpenPage(t *testing.T) {
	m, _, _ := newManager(t)
	step := make(chan struct{})
	j := startJob(t, m, KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		if err := proceed(ctx, step); err != nil {
			return err
		}
		j.SetStep("connect", "Connecting over SSH", "running")
		if err := proceed(ctx, step); err != nil {
			return err
		}
		j.AddLog("unpacking the server")
		if err := proceed(ctx, step); err != nil {
			return err
		}
		_, _, err := j.WaitPassword(false)
		return err
	})
	if s := j.State(); s.Window != "none" {
		t.Fatalf("window before Serve: %q", s.Window)
	}
	u, err := j.Serve()
	if err != nil {
		t.Fatal(err)
	}
	base, c, _ := pageSession(t, u)
	next, closeIt := events(t, base, c)
	defer closeIt()
	if sc := next(); sc.Screen != "job-running" {
		t.Fatalf("first %+v", sc)
	}
	step <- struct{}{}
	if sc := next(); len(sc.Panel.Steps) != 1 || sc.Panel.Steps[0].Title != "Connecting over SSH" || sc.Panel.Steps[0].State != "current" {
		t.Fatalf("after SetStep %+v", sc)
	}
	step <- struct{}{}
	if sc := next(); len(sc.Log) != 1 || sc.Log[0] != "unpacking the server" {
		t.Fatalf("after AddLog %+v", sc)
	}
	step <- struct{}{}
	if sc := next(); sc.Screen != "job-password" {
		t.Fatalf("after the wait %+v", sc)
	}
	j.Act(flow.Input{Action: ActPassword, Values: map[string]string{"password": ""}})
	if sc := next(); sc.Notice == "" {
		t.Fatalf("a refused password pushes its notice: %+v", sc)
	}
	j.Act(flow.Input{Action: ActPassword, Values: map[string]string{"password": "pw"}})
	for sc := next(); !sc.Finished; sc = next() {
		if sc.Screen == "job-password" && sc.Notice == "" {
			t.Fatalf("the password screen came back: %+v", sc)
		}
	}
}

// Posting through the page reaches the job: the page's /act is the job's Act.
func TestThePagesActionsReachTheJob(t *testing.T) {
	m, _, _ := newManager(t)
	got := make(chan string, 1)
	j := startJob(t, m, KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		pw, _, err := j.WaitPassword(false)
		got <- pw
		return err
	})
	waitFor(t, j, "password", waiting(WaitPassword))
	u, _ := j.Serve()
	base, c, _ := pageSession(t, u)
	req, _ := http.NewRequest("POST", base+"/act", strings.NewReader(`{"action":"password","values":{"password":"typed pw"}}`))
	req.Header.Set("Origin", base)
	resp, err := c.Do(req)
	if err != nil || resp.StatusCode != 204 {
		t.Fatalf("act: %v %v", resp, err)
	}
	if pw := <-got; pw != "typed pw" {
		t.Fatalf("runner got %q", pw)
	}
}

func TestTheRunningScreenNamesTheJobTheAgentAndItsSteps(t *testing.T) {
	m, _, _ := newManager(t)
	hold := make(chan struct{})
	for _, tc := range []struct {
		kind  Kind
		agent string
		title string
		by    string
	}{
		{KindInstall, "claude-code 2.1", "Setting up HyperDrop on box.example.com", "Requested by claude-code 2.1"},
		{KindResetTwoFactor, "", "Resetting two-factor on box.example.com", "Requested by your AI agent"},
		{KindRemove, "codex 0.9", "Removing HyperDrop from box.example.com", "Requested by codex 0.9"},
	} {
		j := startJob(t, m, tc.kind, target, Params{}, tc.agent, func(ctx context.Context, j *Job) error {
			j.SetStep("connect", "Connecting over SSH", "done")
			j.SetStep("install", "Installing HyperDrop", "running")
			select {
			case <-hold:
			case <-ctx.Done():
			}
			return nil
		})
		waitFor(t, j, "steps", func(s State) bool { return len(s.Steps) == 2 })
		sc := j.Screen()
		if sc.Panel.Title != tc.title || sc.Panel.Who != tc.by || sc.Finished {
			t.Fatalf("%s: %+v", tc.kind, sc)
		}
		if _, ok := field(sc, "requested"); ok {
			t.Fatalf("%s: who asked is drawn in the fields too: %+v", tc.kind, sc.Fields)
		}
		if sc.Title != "Installing HyperDrop\u2026" || sc.Sub != wantNothingToDo {
			t.Fatalf("%s: title %q sub %q", tc.kind, sc.Title, sc.Sub)
		}
		want := []flow.RailItem{{ID: "connect", Title: "Connecting over SSH", State: "done"},
			{ID: "install", Title: "Installing HyperDrop", State: "current"}}
		if len(sc.Panel.Steps) != 2 || sc.Panel.Steps[0] != want[0] || sc.Panel.Steps[1] != want[1] || len(sc.Progress) != 0 {
			t.Fatalf("%s: steps %+v progress %+v", tc.kind, sc.Panel.Steps, sc.Progress)
		}
		if a, ok := panelAction(sc, ActCancel); !ok || a.Label != "Cancel job" {
			t.Fatalf("%s: panel actions %+v", tc.kind, sc.Panel.Actions)
		}
		if _, ok := action(sc, ActCancel); ok {
			t.Fatalf("%s: Cancel job among the content's actions %+v", tc.kind, sc.Actions)
		}
		j.Cancel()
		<-j.Done()
	}
}

// Between inputs with no step running yet, the title names the kind's work.
func TestBetweenInputsTheTitleIsTheKindsWork(t *testing.T) {
	m, _, _ := newManager(t)
	for kind, want := range map[Kind]string{
		KindInstall:        "Installing\u2026",
		KindResetTwoFactor: "Resetting two-factor\u2026",
		KindRemove:         "Removing HyperDrop\u2026",
	} {
		j := startJob(t, m, kind, target, Params{}, "", func(ctx context.Context, j *Job) error {
			<-ctx.Done()
			return ctx.Err()
		})
		sc := j.Screen()
		if sc.Title != want || sc.Sub != wantNothingToDo || sc.Screen != "job-running" {
			t.Fatalf("%s: title %q sub %q screen %q", kind, sc.Title, sc.Sub, sc.Screen)
		}
		j.Cancel()
		<-j.Done()
	}
}

func TestThePasswordScreenSaysWhereThePasswordGoes(t *testing.T) {
	m, _, _ := newManager(t)
	j := startJob(t, m, KindInstall, target, Params{}, "claude-code 2.1", func(ctx context.Context, j *Job) error {
		j.SetHostKey("SHA256:q2dBzW3mXl0Vv1j8dGq3y7Yb2m2gJQn8QnXkqYVnJ9o")
		_, _, err := j.WaitPassword(false)
		return err
	})
	waitFor(t, j, "password", waiting(WaitPassword))
	sc := j.Screen()
	if sc.Screen != "job-password" {
		t.Fatalf("screen %q", sc.Screen)
	}
	f, ok := field(sc, "password")
	if !ok || f.Kind != flow.KindSecret || f.Value != "" {
		t.Fatalf("password field %+v", f)
	}
	if _, ok := field(sc, "keyPassphrase"); ok {
		t.Fatal("a password wait asks for a passphrase")
	}
	if sc.Title != "Your agent needs the SSH password" {
		t.Fatalf("title %q", sc.Title)
	}
	if want := "for root@box.example.com, which must present host key SHA256:q2dBzW3mXl0Vv1j8dGq3y7Yb2m2gJQn8QnXkqYVnJ9o"; sc.Sub != want {
		t.Fatalf("sub %q, want %q", sc.Sub, want)
	}
	safe, ok := field(sc, "secrecy")
	if !ok || safe.Kind != flow.KindSafe ||
		safe.Value != "The password goes straight to your server over SSH. claude-code 2.1 never sees it, and it is not saved." {
		t.Fatalf("safe callout %+v", safe)
	}
	if _, ok := field(sc, "hostKey"); ok {
		t.Fatal("the host key is drawn as a field as well as under the title")
	}
	if sc.Foot != "Tip: an SSH key means no password at all. Ask your agent to use your SSH key." {
		t.Fatalf("tip %q", sc.Foot)
	}
	if a, ok := action(sc, ActPassword); !ok || !a.Primary || !a.Enter {
		t.Fatalf("continue %+v", sc.Actions)
	}
	if _, ok := panelAction(sc, ActCancel); !ok {
		t.Fatal("no Cancel job")
	}
}

// With no host key known the line under the title is the login alone, and
// a key path the job knows is the one the tip names.
func TestThePasswordScreenNamesTheLoginAndAKeyItKnows(t *testing.T) {
	m, _, _ := newManager(t)
	tg := target
	tg.KeyPath = "~/.ssh/id_ed25519"
	j := startJob(t, m, KindRemove, tg, Params{}, "", func(ctx context.Context, j *Job) error {
		_, _, err := j.WaitPassword(false)
		return err
	})
	waitFor(t, j, "password", waiting(WaitPassword))
	sc := j.Screen()
	if sc.Sub != "for root@box.example.com" {
		t.Fatalf("sub %q", sc.Sub)
	}
	if sc.Foot != "Tip: an SSH key means no password at all. Ask your agent to use ~/.ssh/id_ed25519." {
		t.Fatalf("tip %q", sc.Foot)
	}
	if safe, _ := field(sc, "secrecy"); !strings.Contains(safe.Value, "Your AI agent never sees it") {
		t.Fatalf("safe callout %+v", safe)
	}
}

func TestThePassphraseScreenAsksForThePassphraseOnly(t *testing.T) {
	m, _, _ := newManager(t)
	j := startJob(t, m, KindResetTwoFactor, target, Params{}, "", func(ctx context.Context, j *Job) error {
		_, _, err := j.WaitPassword(true)
		return err
	})
	waitFor(t, j, "passphrase", waiting(WaitPassword))
	sc := j.Screen()
	if f, ok := field(sc, "keyPassphrase"); !ok || f.Kind != flow.KindSecret || f.Value != "" {
		t.Fatalf("passphrase field %+v", sc.Fields)
	}
	if _, ok := field(sc, "password"); ok {
		t.Fatal("a passphrase wait asks for a password")
	}
	if _, ok := field(sc, "hostKey"); ok {
		t.Fatal("a host key shown with none learned")
	}
	if safe, _ := field(sc, "secrecy"); safe.Kind != flow.KindSafe || !strings.Contains(safe.Value, "Your AI agent never sees it, and it is not saved.") {
		t.Fatalf("the sentence is missing: %+v", safe)
	}
	if sc.Title != "Your agent needs your SSH key's passphrase" || sc.Sub != "for root@box.example.com" {
		t.Fatalf("title %q sub %q", sc.Title, sc.Sub)
	}
	if sc.Foot != "" {
		t.Fatalf("a passphrase wait offers the key tip: %q", sc.Foot)
	}
}

func TestTheConfirmScreenTakesTheHostAndShowsThePurge(t *testing.T) {
	for _, purge := range []bool{false, true} {
		m, _, _ := newManager(t)
		j := startJob(t, m, KindRemove, target, Params{Purge: purge}, "", func(ctx context.Context, j *Job) error {
			return j.WaitConfirm(target.Host)
		})
		waitFor(t, j, "confirm", waiting(WaitConfirm))
		sc := j.Screen()
		if f, ok := field(sc, "confirmHost"); !ok || f.Kind != flow.KindText || f.Value != "" {
			t.Fatalf("confirm field %+v", sc.Fields)
		}
		for _, f := range sc.Fields {
			if f.Kind == flow.KindToggle {
				t.Fatalf("the purge is chosen by the agent and shown read-only, not as %+v", f)
			}
		}
		p, ok := field(sc, "purge")
		if !ok || p.Kind != flow.KindNote {
			t.Fatalf("purge %+v", sc.Fields)
		}
		if deletes := strings.Contains(p.Value, "deleted"); deletes != purge {
			t.Fatalf("purge %v shown as %q", purge, p.Value)
		}
		if a, ok := action(sc, ActConfirm); !ok || !a.Primary {
			t.Fatalf("actions %+v", sc.Actions)
		}
		if sc.Title != "Confirm the removal" || sc.Sub != "Your AI agent asks to remove HyperDrop from box.example.com." {
			t.Fatalf("title %q sub %q", sc.Title, sc.Sub)
		}
		if _, ok := panelAction(sc, ActCancel); !ok {
			t.Fatal("no Cancel job")
		}
	}
}

func TestTheAdminExistsScreenIsTheWizards(t *testing.T) {
	m, _, _ := newManager(t)
	q := make(chan flow.Question)
	j := startJob(t, m, KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		for {
			select {
			case question, ok := <-q:
				if !ok {
					return nil
				}
				if _, err := j.WaitQuestion(question); err != nil {
					return err
				}
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	})
	q <- flow.Question{Kind: "admin-exists", Admins: []string{"alice"}}
	waitFor(t, j, "question", waiting(WaitQuestion))
	sc := j.Screen()
	if f, ok := field(sc, "existing"); !ok || !strings.Contains(f.Value, "(alice)") {
		t.Fatalf("existing %+v", sc.Fields)
	}
	if sc.Title != "HyperDrop is already on this server" {
		t.Fatalf("title %q", sc.Title)
	}
	if _, ok := panelAction(sc, ActCancel); !ok {
		t.Fatalf("no Cancel job in %+v", sc.Panel.Actions)
	}
	for _, id := range []string{ActAnswerCancel, ActAnswerReset} {
		if _, ok := action(sc, id); !ok {
			t.Fatalf("no %s in %+v", id, sc.Actions)
		}
	}
	if _, ok := action(sc, ActAnswerResetKeepDomain); ok {
		t.Fatal("keep-domain offered with no domain changing")
	}
	j.Act(flow.Input{Action: ActAnswerReset})
	q <- flow.Question{Kind: "admin-exists", DomainChanging: true, CurrentDomain: "old.example.com"}
	waitFor(t, j, "second question", waiting(WaitQuestion))
	sc = j.Screen()
	if a, ok := action(sc, ActAnswerResetKeepDomain); !ok || !strings.Contains(a.Label, "old.example.com") {
		t.Fatalf("keep-domain %+v", sc.Actions)
	}
	j.Act(flow.Input{Action: ActAnswerCancel})
	q <- flow.Question{Kind: "totp", Account: "admin"}
	waitFor(t, j, "totp", waiting(WaitQuestion))
	sc = j.Screen()
	if f, ok := field(sc, "code"); !ok || f.Kind != flow.KindText {
		t.Fatalf("totp %+v", sc.Fields)
	}
	if a, ok := action(sc, ActAnswerCode); !ok || !a.Enter {
		t.Fatalf("totp %+v", sc.Actions)
	}
	if sc.Title != "Enter your authenticator code" || sc.Sub != "admin has two-factor on. Server Management signs in as admin to finish the install." {
		t.Fatalf("totp title %q sub %q", sc.Title, sc.Sub)
	}
	if safe, ok := field(sc, "secrecy"); !ok || safe.Kind != flow.KindSafe || safe.Value != "The code goes straight to your server. Your AI agent never sees it." {
		t.Fatalf("totp safe callout %+v", safe)
	}
	close(q)
}

func TestTheApprovalScreenLinksTheApproval(t *testing.T) {
	m, _, _ := newManager(t)
	const link = "https://gethyperdrop.com/dashboard/approve/abc"
	j := startJob(t, m, KindInstall, target, Params{FreeName: "Kettle"}, "", func(ctx context.Context, j *Job) error {
		_, err := j.WaitApproval(link, time.Time{})
		return err
	})
	waitFor(t, j, "approval", waiting(WaitApproval))
	sc := j.Screen()
	f, ok := field(sc, "approval")
	if !ok || f.Help != link || !strings.Contains(f.Value, "kettle.hyperdrop.link") || !strings.Contains(f.Value, "15 minutes") {
		t.Fatalf("approval %+v", f)
	}
	if a, ok := action(sc, ActApproved); !ok || a.Label != "I approved it" || !a.Primary {
		t.Fatalf("actions %+v", sc.Actions)
	}
	if sc.Title != "Approve your address" {
		t.Fatalf("title %q", sc.Title)
	}
	if _, ok := panelAction(sc, ActCancel); !ok {
		t.Fatal("no Cancel job")
	}
}

func TestTheCredentialsScreenRevealsThemUntilSaved(t *testing.T) {
	m, _, _ := newManager(t)
	var opened []string
	m.AppInstalled = true
	m.OpenLink = func(l string) error { opened = append(opened, l); return nil }
	j := startJob(t, m, KindInstall, target, Params{}, "claude-code 2.1", func(ctx context.Context, j *Job) error {
		_, err := j.WaitCredentials(creds)
		return err
	})
	waitFor(t, j, "credentials", waiting(WaitCredentials))
	sc := j.Screen()
	want := []flow.RevealItem{
		{Key: "login", Label: "Admin account", Value: creds.AdminUser, Plain: true},
		{Key: "password", Label: "Admin password", Value: creds.Password},
	}
	if len(sc.Reveal) != len(want) || sc.Reveal[0] != want[0] || sc.Reveal[1] != want[1] {
		t.Fatalf("reveal %+v", sc.Reveal)
	}
	if sc.JoinCode != creds.JoinCode || sc.JoinLink != creds.JoinLink {
		t.Fatalf("join %q %q", sc.JoinCode, sc.JoinLink)
	}
	if sc.Title != "Save these now" || sc.Sub != "Shown once, kept nowhere, and never sent to claude-code 2.1." {
		t.Fatalf("title %q sub %q", sc.Title, sc.Sub)
	}
	if sc.Panel.Title != "HyperDrop is running on share.example.com" {
		t.Fatalf("panel title %q", sc.Panel.Title)
	}
	if f, ok := field(sc, "next"); !ok || f.Kind != flow.KindNote ||
		f.Value != "Next: Open in HyperDrop signs you in to HyperDrop Desktop on this Mac; on another Mac, open the join link there or sign in with the password. It will ask you to turn on two-factor." {
		t.Fatalf("next %+v", sc.Fields)
	}
	if _, ok := field(sc, "download"); ok {
		t.Fatal("the download link is offered beside Open in HyperDrop")
	}
	if f, ok := field(sc, "saved"); !ok || f.Kind != flow.KindToggle || f.Label != "I have saved the password and the join link" {
		t.Fatalf("saved %+v", sc.Fields)
	}
	if a, ok := action(sc, ActSaved); !ok || a.Label != "Done" || !a.Primary {
		t.Fatalf("done %+v", sc.Actions)
	}
	if _, ok := panelAction(sc, ActCancel); !ok {
		t.Fatal("no Cancel job")
	}
	if _, ok := action(sc, ActOpenApp); !ok {
		t.Fatalf("no Open in HyperDrop %+v", sc.Actions)
	}
	j.Act(flow.Input{Action: ActOpenApp})
	if len(opened) != 1 || opened[0] != creds.JoinLink {
		t.Fatalf("opened %v", opened)
	}

	j.Act(flow.Input{Action: ActSaved, Values: map[string]string{"saved": ""}})
	if s := j.State(); s.Waiting != WaitCredentials || j.Screen().Notice == "" {
		t.Fatalf("Done without the tick: %+v", s)
	}
	j.Act(flow.Input{Action: ActSaved, Values: map[string]string{"saved": "on"}})
	s := ended(t, j)
	if s.Status != StatusDone || s.Result["credentialsSaved"] != true {
		t.Fatalf("final %+v", s)
	}
	final := screenJSON(t, j.Screen())
	for _, secret := range []string{creds.Password, creds.JoinCode} {
		if strings.Contains(final, secret) {
			t.Fatalf("the final screen still shows %q: %s", secret, final)
		}
	}
}

// Without a join code the address is revealed too, the next step is
// signing in by hand and the tick names the password alone; without the
// app the screen links its download instead of opening it.
func TestTheCredentialsScreenWithoutAJoinCodeOrTheApp(t *testing.T) {
	m, _, _ := newManager(t)
	c := creds
	c.JoinCode, c.JoinLink = "", ""
	j := startJob(t, m, KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
		_, err := j.WaitCredentials(c)
		return err
	})
	waitFor(t, j, "credentials", waiting(WaitCredentials))
	sc := j.Screen()
	if len(sc.Reveal) != 3 || sc.Reveal[0] != (flow.RevealItem{Key: "server", Label: "Server address", Value: c.Server}) {
		t.Fatalf("reveal %+v", sc.Reveal)
	}
	if sc.Sub != "Shown once, kept nowhere, and never sent to your AI agent." {
		t.Fatalf("sub %q", sc.Sub)
	}
	if f, _ := field(sc, "next"); f.Value != "Next: in HyperDrop Desktop sign in to https://share.example.com as admin with the admin password. It will ask you to turn on two-factor." {
		t.Fatalf("next %+v", f)
	}
	if f, _ := field(sc, "saved"); f.Label != "I have saved the password" {
		t.Fatalf("saved %+v", f)
	}
	if f, ok := field(sc, "download"); !ok || f.Kind != flow.KindLink || f.Label != "Download HyperDrop Desktop" || f.Value != DesktopDownloadURL {
		t.Fatalf("download %+v", sc.Fields)
	}
	if _, ok := action(sc, ActOpenApp); ok {
		t.Fatal("Open in HyperDrop without the app")
	}
}

func TestOpenInHyperDropNeedsTheAppAndALink(t *testing.T) {
	for _, tc := range []struct {
		installed bool
		link      string
	}{{false, creds.JoinLink}, {true, ""}} {
		m, _, _ := newManager(t)
		m.AppInstalled = tc.installed
		m.OpenLink = func(string) error { t.Fatal("opened"); return nil }
		c := creds
		c.JoinLink = tc.link
		j := startJob(t, m, KindInstall, target, Params{}, "", func(ctx context.Context, j *Job) error {
			_, err := j.WaitCredentials(c)
			return err
		})
		waitFor(t, j, "credentials", waiting(WaitCredentials))
		sc := j.Screen()
		if _, ok := action(sc, ActOpenApp); ok {
			t.Fatalf("Open in HyperDrop with installed=%v link=%q", tc.installed, tc.link)
		}
		j.Act(flow.Input{Action: ActOpenApp})
	}
}

func TestTheFinalScreensHaveNoCancel(t *testing.T) {
	for _, tc := range []struct {
		name   string
		run    RunFunc
		cancel bool
		screen string
		title  string
		notice string
	}{
		{"done", func(ctx context.Context, j *Job) error { return nil }, false, "job-done", "Finished", "You can close this window."},
		{"failed", func(ctx context.Context, j *Job) error {
			return &flow.CodedError{Code: "ssh-failed", Message: "ssh: handshake failed"}
		}, false, "job-failed", "The job failed", "ssh: handshake failed"},
		{"cancelled", passwordThenHold, true, "job-cancelled", "The job was cancelled", "You can close this window."},
	} {
		m, _, _ := newManager(t)
		j := startJob(t, m, KindInstall, target, Params{}, "", tc.run)
		if tc.cancel {
			waitFor(t, j, "password", waiting(WaitPassword))
			j.Act(flow.Input{Action: ActCancel})
		}
		ended(t, j)
		sc := j.Screen()
		if sc.Screen != tc.screen || !sc.Finished || sc.Title != tc.title || sc.Notice != tc.notice || sc.Sub != "" {
			t.Fatalf("%s: %+v", tc.name, sc)
		}
		if _, ok := panelAction(sc, ActCancel); ok {
			t.Fatalf("%s: Cancel job on a final screen", tc.name)
		}
		if sc.Panel.Title == "" || sc.Panel.Who == "" {
			t.Fatalf("%s: panel %+v", tc.name, sc.Panel)
		}
	}
}

// The final panel says how a job that finished left the server; a job that
// failed or was cancelled keeps the job's own title.
func TestTheFinalPanelSaysWhereTheServerIsNow(t *testing.T) {
	for _, tc := range []struct {
		kind Kind
		p    Params
		run  RunFunc
		want string
	}{
		{KindInstall, Params{}, func(ctx context.Context, j *Job) error {
			j.SetResult("server", "https://share.example.com")
			return nil
		}, "HyperDrop is running on share.example.com"},
		{KindInstall, Params{}, func(ctx context.Context, j *Job) error { return nil }, "HyperDrop is running on box.example.com"},
		{KindResetTwoFactor, Params{Account: "alice"}, func(ctx context.Context, j *Job) error {
			j.SetResult("account", "alice")
			return nil
		}, "Two-factor is off for alice on box.example.com"},
		{KindRemove, Params{}, func(ctx context.Context, j *Job) error { return nil }, "HyperDrop is removed from box.example.com"},
		{KindInstall, Params{}, func(ctx context.Context, j *Job) error {
			j.SetResult("server", "https://share.example.com")
			return errors.New("boom")
		}, "Setting up HyperDrop on box.example.com"},
		{KindRemove, Params{}, passwordThenHold, "Removing HyperDrop from box.example.com"},
	} {
		m, _, _ := newManager(t)
		j := startJob(t, m, tc.kind, target, tc.p, "", tc.run)
		if tc.want == "Removing HyperDrop from box.example.com" {
			waitFor(t, j, "password", waiting(WaitPassword))
			j.Cancel()
		}
		ended(t, j)
		if got := j.Screen().Panel.Title; got != tc.want {
			t.Fatalf("%s: panel title %q, want %q", tc.kind, got, tc.want)
		}
	}
}

// TestNoScreenShowsASecretBeforeItsWait drives an install through every
// wait and checks the page's screen at each stop: the SSH password the page
// submitted is never drawn, and the admin password and join code appear
// only while the credentials wait reveals them.
func TestNoScreenShowsASecretBeforeItsWait(t *testing.T) {
	m, _, _ := newManager(t)
	tg := target
	tg.Password = "Target-Pw-Secret"
	next := make(chan struct{})
	j := startJob(t, m, KindInstall, tg, Params{FreeName: "kettle"}, "", func(ctx context.Context, j *Job) error {
		j.SetStep("connect", "Connecting over SSH", "running")
		if _, _, err := j.WaitPassword(false); err != nil {
			return err
		}
		if err := proceed(ctx, next); err != nil {
			return err
		}
		if _, err := j.WaitQuestion(flow.Question{Kind: "admin-exists", Admins: []string{"admin"}}); err != nil {
			return err
		}
		if _, err := j.WaitApproval("https://gethyperdrop.com/approve/x", time.Time{}); err != nil {
			return err
		}
		if _, err := j.WaitQuestion(flow.Question{Kind: "totp", Account: "admin"}); err != nil {
			return err
		}
		_, err := j.WaitCredentials(creds)
		return err
	})
	u, err := j.Serve()
	if err != nil {
		t.Fatal(err)
	}
	base, c, _ := pageSession(t, u)
	stream, closeIt := events(t, base, c)
	defer closeIt()

	never := []string{"Target-Pw-Secret", "SSH-Pw-Secret", "731904"}
	late := []string{creds.Password, creds.JoinCode}
	check := func(stop string, sc flow.Screen, revealed bool) {
		t.Helper()
		js := screenJSON(t, sc)
		if sc.Panel.Title == "" || sc.Panel.Who == "" {
			t.Fatalf("%s: panel %+v", stop, sc.Panel)
		}
		if _, ok := panelAction(sc, ActCancel); ok == sc.Finished {
			t.Fatalf("%s: Cancel job offered %v on a screen finished %v", stop, ok, sc.Finished)
		}
		panel, _ := json.Marshal(sc.Panel)
		for _, s := range append(append([]string(nil), never...), late...) {
			if strings.Contains(string(panel), s) {
				t.Fatalf("%s: the panel shows %q: %s", stop, s, panel)
			}
		}
		for _, s := range never {
			if strings.Contains(js, s) {
				t.Fatalf("%s: the screen shows %q: %s", stop, s, js)
			}
		}
		for _, s := range late {
			if strings.Contains(js, s) != revealed {
				t.Fatalf("%s: %q shown=%v, want %v: %s", stop, s, !revealed, revealed, js)
			}
		}
		outside := outsideReveal(t, sc)
		for _, s := range append(append([]string(nil), never...), late...) {
			if strings.Contains(outside, s) {
				t.Fatalf("%s: %q outside the reveal: %s", stop, s, outside)
			}
		}
		if !sc.Finished && sc.Title == "" {
			t.Fatalf("%s: no title", stop)
		}
	}
	// drain reads the pushed screens until one is the named screen,
	// checking each on the way.
	drain := func(want string) flow.Screen {
		t.Helper()
		for {
			sc := stream()
			check(sc.Screen, sc, sc.Screen == "job-credentials")
			if sc.Screen == want {
				return sc
			}
		}
	}

	drain("job-password")
	j.Act(flow.Input{Action: ActPassword, Values: map[string]string{"password": "SSH-Pw-Secret"}})
	check("after the password", j.Screen(), false)
	next <- struct{}{}
	drain("job-question")
	j.Act(flow.Input{Action: ActAnswerReset})
	drain("job-approval")
	j.Act(flow.Input{Action: ActApproved})
	drain("job-question")
	j.Act(flow.Input{Action: ActAnswerCode, Values: map[string]string{"code": "731904"}})
	drain("job-credentials")
	check("credentials", j.Screen(), true)
	j.Act(flow.Input{Action: ActSaved, Values: map[string]string{"saved": "on"}})
	for {
		sc := stream()
		check(sc.Screen, sc, false)
		if sc.Finished {
			break
		}
	}
	check("the end", j.Screen(), false)
}
