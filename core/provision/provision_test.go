package provision

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeVPS simulates the detached run: uploads land in a map, the launcher
// answers STARTED/ATTACHED, and each poll serves complete log lines past the
// requested offset plus the status marker — exactly the remote contract.
type fakeVPS struct {
	uploads      map[string][]byte
	attached     bool     // launcher answers ATTACHED instead of STARTED
	launcherSays string   // overrides the launcher reply entirely (e.g. "FAILED")
	log          []string // the detached run's log, revealed pollsRevealed at a time
	perPoll      int      // lines revealed per poll (0 = all at once)
	exitAfter    int      // poll number after which the exit file "appears"
	exitCode     int
	pidDead      bool     // polls report the run's pid as dead (kill -0 fails)

	// failPolls[n] = true → poll number n returns a transport error.
	failPolls map[int]bool

	execs    []string // every Execute command, in order
	polls    int
	revealed int
	dials    int
	okDials  int // this many initial Connects succeed before dialErrs kicks in
	dialErrs int // Connect failures injected after the first okDials dials
}

type vpsSession struct{ v *fakeVPS }

func (s *vpsSession) Upload(data []byte, p string) error { s.v.uploads[p] = data; return nil }
func (s *vpsSession) Close()                             {}

func (s *vpsSession) Execute(cmd string, onLine func(string)) (int, error) {
	v := s.v
	v.execs = append(v.execs, cmd)
	if strings.Contains(cmd, "nohup") { // the launcher
		switch {
		case v.launcherSays != "":
			onLine(v.launcherSays)
		case v.attached:
			onLine("ATTACHED")
		default:
			onLine("STARTED")
		}
		return 0, nil
	}
	// A poll.
	v.polls++
	if v.failPolls[v.polls] {
		return -1, errors.New("connection reset")
	}
	// Reveal more of the log.
	step := v.perPoll
	if step == 0 {
		step = len(v.log)
	}
	v.revealed = min(v.revealed+step, len(v.log))
	// Serve lines after the offset the client asked for.
	var after int
	fmt.Sscanf(cmd[strings.Index(cmd, "-v a=")+5:], "%d", &after)
	for i := after; i < v.revealed; i++ {
		onLine(v.log[i])
	}
	status := "running"
	if v.exitAfter > 0 && v.polls >= v.exitAfter && v.revealed == len(v.log) {
		status = fmt.Sprintf("%d", v.exitCode)
	}
	alive := "alive"
	if v.pidDead {
		alive = "dead"
	}
	onLine(fmt.Sprintf("HYPERDROP-POLL:%d:%s:%s", v.revealed, status, alive))
	return 0, nil
}

type vpsDialer struct{ v *fakeVPS }

func (d vpsDialer) Connect(host string, port int, user string, auth Auth) (Session, error) {
	d.v.dials++
	if d.v.dials > d.v.okDials && d.v.dialErrs > 0 {
		d.v.dialErrs--
		return nil, errors.New("no route to host")
	}
	return &vpsSession{v: d.v}, nil
}

func newProv(v *fakeVPS) *Provisioner {
	return &Provisioner{Dialer: vpsDialer{v}, Tarball: []byte("tgz"),
		PollInterval: time.Millisecond, Sleep: func(time.Duration) {}}
}

func kinds(events []Event) string {
	var out strings.Builder
	for _, e := range events {
		out.WriteString(e.Kind + " ")
	}
	return out.String()
}

func TestProvisionSuccessAcrossPolls(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, perPoll: 2, exitAfter: 2, exitCode: 0,
		log: []string{"HYPERDROP-STEP:1:docker", "installing…", "HYPERDROP-STEP:6:health", "HYPERDROP-DONE"}}
	p := newProv(v)
	var events []Event
	err := p.Provision(Request{Host: "203.0.113.9", Port: 22, User: "root", Auth: Auth{Password: "pw"}, AdminPassword: "tok"},
		func(e Event) { events = append(events, e) })
	if err != nil {
		t.Fatal(err)
	}
	if kinds(events) != "step output step done " {
		t.Fatalf("events %q", kinds(events))
	}
	// Staged uploads + secrets in the run wrapper, not the exec command line.
	if string(v.uploads[RemoteTarballPath+".new"]) != "tgz" {
		t.Fatal("tarball not staged as .new")
	}
	if !strings.Contains(string(v.uploads[RemoteScriptPath+".new"]), "HYPERDROP-STEP") {
		t.Fatal("script upload missing")
	}
	run := string(v.uploads[RemoteRunPath+".new"])
	if !strings.Contains(run, "HYPERDROP_ADMIN_PASSWORD='tok'") || !strings.Contains(run, "HYPERDROP_IP='203.0.113.9'") ||
		!strings.Contains(run, RemoteExitPath) {
		t.Fatalf("run wrapper %q", run)
	}
	launcher := v.execs[0]
	for _, want := range []string{"nohup", RemotePIDPath, RemoteLogPath, "chmod 600"} {
		if !strings.Contains(launcher, want) {
			t.Fatalf("launcher missing %q: %s", want, launcher)
		}
	}
	// Second poll must resume after the 2 lines the first one consumed.
	if !strings.Contains(v.execs[2], "-v a=2") {
		t.Fatalf("second poll offset wrong: %s", v.execs[2])
	}
}

func TestProvisionFailure(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, exitAfter: 1, exitCode: 1,
		log: []string{"HYPERDROP-STEP:3:build", "boom", "HYPERDROP-FAIL:build"}}
	err := newProv(v).Provision(Request{Host: "h", AdminPassword: "t", Auth: Auth{Password: "p"}}, func(Event) {})
	se, ok := err.(*ScriptError)
	if !ok || se.Label != "build" || len(se.Tail) == 0 {
		t.Fatalf("err %v", err)
	}
}

func TestExitZeroWithoutDoneFails(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, exitAfter: 1, exitCode: 0, log: []string{"hi"}}
	if err := newProv(v).Provision(Request{Host: "h", AdminPassword: "t"}, func(Event) {}); err == nil {
		t.Fatal("want error")
	}
}

func TestDropReconnectsAndResumes(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, perPoll: 1, exitAfter: 4, exitCode: 0,
		failPolls: map[int]bool{2: true}, dialErrs: 0,
		log: []string{"HYPERDROP-STEP:1:docker", "HYPERDROP-STEP:5:run", "HYPERDROP-DONE"}}
	p := newProv(v)
	var events []Event
	err := p.Provision(Request{Host: "h", AdminPassword: "t"}, func(e Event) { events = append(events, e) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(kinds(events), "reconnect") {
		t.Fatalf("no reconnect event: %q", kinds(events))
	}
	if v.dials < 2 {
		t.Fatalf("dials = %d, want a re-dial after the drop", v.dials)
	}
	// The poll after the drop resumes from the 1 line already consumed.
	resumed := false
	for _, cmd := range v.execs {
		if strings.Contains(cmd, "-v a=1") {
			resumed = true
		}
	}
	if !resumed {
		t.Fatalf("no poll resumed from offset 1: %v", v.execs)
	}
	if kinds(events) != "step reconnect step done " {
		t.Fatalf("events %q", kinds(events))
	}
}

func TestOfflineBudgetExhausted(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, perPoll: 1,
		failPolls: map[int]bool{1: true}, okDials: 1, dialErrs: 1 << 30, // never reconnects
		log: []string{"x"}}
	p := newProv(v)
	// A virtual clock advanced only by the backoff sleeps: the budget is now
	// measured against wall time, so time.Since(offlineStart) must exhaust it.
	clock := time.Unix(0, 0)
	p.Now = func() time.Time { return clock }
	p.Sleep = func(d time.Duration) { clock = clock.Add(d) }
	start := clock
	err := p.Provision(Request{Host: "h", AdminPassword: "t"}, func(Event) {})
	if !errors.Is(err, ErrWatchLost) {
		t.Fatalf("err = %v, want ErrWatchLost", err)
	}
	if clock.Sub(start) < offlineBudget {
		t.Fatalf("gave up after only %v", clock.Sub(start))
	}
}

// A run whose pid dies without ever writing an exit file must be declared dead
// after the grace window, not polled forever.
func TestDeadPidWithoutExitFails(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, pidDead: true,
		log: []string{"HYPERDROP-STEP:1:docker"}} // never exits, never done
	err := newProv(v).Provision(Request{Host: "h", AdminPassword: "t"}, func(Event) {})
	if _, ok := err.(*ScriptError); !ok {
		t.Fatalf("err = %v, want *ScriptError for a killed run", err)
	}
	// grace of deadPollGrace + the one that trips it.
	if v.polls != deadPollGrace+1 {
		t.Fatalf("polled %d times, want %d (grace + trip)", v.polls, deadPollGrace+1)
	}
}

// A present exit file wins even when the pid already reads dead.
func TestExitWinsOverDeadPid(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, pidDead: true, exitAfter: 1, exitCode: 0,
		log: []string{"HYPERDROP-STEP:6:health", "HYPERDROP-DONE"}}
	if err := newProv(v).Provision(Request{Host: "h", AdminPassword: "t"}, func(Event) {}); err != nil {
		t.Fatalf("exit file present should win over dead pid: %v", err)
	}
}

func TestAttachedRunIsWatchedNotRestarted(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, attached: true, exitAfter: 1, exitCode: 0,
		log: []string{"HYPERDROP-STEP:6:health", "HYPERDROP-DONE"}}
	var events []Event
	err := newProv(v).Provision(Request{Host: "h", AdminPassword: "t"}, func(e Event) { events = append(events, e) })
	if err != nil {
		t.Fatal(err)
	}
	if kinds(events) != "step done " {
		t.Fatalf("events %q", kinds(events))
	}
	// First poll starts from 0 → the whole log replays (checklist repopulates).
	if !strings.Contains(v.execs[1], "-v a=0") {
		t.Fatalf("attach did not replay from 0: %s", v.execs[1])
	}
}

func TestParsePoll(t *testing.T) {
	for line, want := range map[string]struct {
		total  int64
		status string
		alive  bool
		ok     bool
	}{
		"HYPERDROP-POLL:12:running:alive": {12, "running", true, true},
		"HYPERDROP-POLL:12:running:dead":  {12, "running", false, true},
		"HYPERDROP-POLL:  3:0:alive":      {3, "0", true, true},
		"HYPERDROP-POLL:4:1:dead":         {4, "1", false, true},
		// A liveness-less marker (legacy shape) defaults to alive.
		"HYPERDROP-POLL:5:running": {5, "running", true, true},
		"random log line":          {0, "", false, false},
		"HYPERDROP-POLL:xyz":       {0, "", false, false},
	} {
		total, status, alive, ok := parsePoll(line)
		if total != want.total || status != want.status || alive != want.alive || ok != want.ok {
			t.Errorf("parsePoll(%q) = %d %q alive=%v %v", line, total, status, alive, ok)
		}
	}
}

func TestProvisionPrivateOmitsIP(t *testing.T) {
	if strings.Contains(Command(Request{Host: "192.168.1.53", AdminPassword: "t"}), "HYPERDROP_IP") {
		t.Fatal("private host should omit IP")
	}
}

func TestCommandRootRunsDirect(t *testing.T) {
	for _, user := range []string{"", "root"} {
		cmd := Command(Request{Host: "203.0.113.9", AdminPassword: "t", User: user})
		if strings.Contains(cmd, "sudo") {
			t.Errorf("user %q: unexpected sudo in %q", user, cmd)
		}
		if !strings.HasPrefix(cmd, "HYPERDROP_ADMIN_PASSWORD=") {
			t.Errorf("user %q: command changed shape: %q", user, cmd)
		}
	}
}

// Command is now root-only (prefix assignments, no sudo) for every user — the
// sudo path moved into runScript, which keeps the token off every argv.
func TestCommandIsRootFormForAllUsers(t *testing.T) {
	for _, user := range []string{"", "root", "ubuntu", "deploy"} {
		cmd := Command(Request{Host: "203.0.113.9", AdminPassword: "t", User: user})
		if strings.Contains(cmd, "sudo") {
			t.Errorf("user %q: Command must not carry sudo now: %q", user, cmd)
		}
		if !strings.HasPrefix(cmd, "HYPERDROP_ADMIN_PASSWORD='t'") {
			t.Errorf("user %q: Command shape changed: %q", user, cmd)
		}
	}
}

// On sudo targets runScript must keep the token out of every argv: it belongs
// only in the 0600 env-file heredoc, which the root shell sources.
func TestRunScriptSudoKeepsTokenOffArgv(t *testing.T) {
	script := runScript(Request{Host: "203.0.113.9", AdminPassword: "s3cr3t", User: "ubuntu"})
	// The env file heredoc carries the token…
	if !strings.Contains(script, "cat >"+RemoteEnvPath) ||
		!strings.Contains(script, "HYPERDROP_ADMIN_PASSWORD='s3cr3t'") {
		t.Fatalf("token not written to env-file heredoc: %q", script)
	}
	// …and the root shell sources it via sudo -n sh -c.
	if !strings.Contains(script, "sudo -n sh -c '. "+RemoteEnvPath) {
		t.Fatalf("sudo path does not source the env file: %q", script)
	}
	// The token must NOT appear on the sudo invocation's argv (only inside the
	// heredoc that precedes it).
	for line := range strings.SplitSeq(script, "\n") {
		if strings.HasPrefix(line, "sudo ") && strings.Contains(line, "s3cr3t") {
			t.Fatalf("token leaked onto the sudo argv: %q", line)
		}
	}
}

func TestRunScriptSudoQuoting(t *testing.T) {
	script := runScript(Request{Host: "h", AdminPassword: "a'b", User: "deploy"})
	if !strings.Contains(script, `HYPERDROP_ADMIN_PASSWORD='a'\''b'`) {
		t.Fatalf("bad quoting in env heredoc: %q", script)
	}
}

func TestNeedsSudo(t *testing.T) {
	for user, want := range map[string]bool{"": false, "root": false, "ubuntu": true, "ec2-user": true} {
		if got := NeedsSudo(user); got != want {
			t.Errorf("NeedsSudo(%q) = %v, want %v", user, got, want)
		}
	}
}

func TestShellQuote(t *testing.T) {
	if !strings.Contains(Command(Request{Host: "h", AdminPassword: "a'b"}), `HYPERDROP_ADMIN_PASSWORD='a'\''b'`) {
		t.Fatal("bad quoting")
	}
}

func TestIsPublicIPv4(t *testing.T) {
	for host, want := range map[string]bool{
		"203.0.113.9": true, "8.8.8.8": true, "192.168.1.1": false, "10.0.0.1": false,
		"172.16.0.1": false, "127.0.0.1": false, "169.254.1.1": false, "100.64.0.1": false,
		"example.com": false, "::1": false, "": false} {
		if IsPublicIPv4(host) != want {
			t.Errorf("IsPublicIPv4(%q)=%v want %v", host, IsPublicIPv4(host), want)
		}
	}
}

func TestBuildTarballExcludesGit(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main"), 0o644)
	os.MkdirAll(filepath.Join(dir, ".git"), 0o755)
	os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte("ref"), 0o644)
	data, err := BuildTarball(dir)
	if err != nil {
		t.Fatal(err)
	}
	gz, _ := gzip.NewReader(bytes.NewReader(data))
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
	}
	j := strings.Join(names, " ")
	if !strings.Contains(j, "main.go") || strings.Contains(j, ".git") {
		t.Fatalf("names %v", names)
	}
}

func TestLauncherFailedIsImmediateError(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, launcherSays: "FAILED"}
	err := newProv(v).Provision(Request{Host: "h", AdminPassword: "t"}, func(Event) {})
	if err == nil || !strings.Contains(err.Error(), "died immediately") {
		t.Fatalf("err = %v, want immediate-death error", err)
	}
	if v.polls != 0 {
		t.Fatalf("polled %d times after FAILED launch", v.polls)
	}
}
