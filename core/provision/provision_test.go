package provision

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeVPS simulates the detached run: uploads land in a map, the launcher
// answers STARTED/ATTACHED, and each poll serves complete log lines past the
// requested offset plus the status marker — exactly the remote contract.
type fakeVPS struct {
	// arch is what `uname -m` reports (default x86_64); archExit != 0 makes
	// the probe itself fail. servedArch records which build was asked for.
	// archProbeOutput, when set, is the probe's WHOLE answer, line by line,
	// so a test can script the admin and domain marker lines as well.
	arch            string
	archExit        int
	servedArch      string
	archProbeOutput string
	// sudoProbeOutput, when set, is what the probe answers when it is asked
	// in its sudo form; the plain form then answers the architecture alone,
	// as a login that cannot read the data directory would.
	sudoProbeOutput string

	uploads      map[string][]byte
	attached     bool     // launcher answers ATTACHED instead of STARTED
	launcherSays string   // overrides the launcher reply entirely (e.g. "FAILED")
	log          []string // the detached run's log, revealed pollsRevealed at a time
	perPoll      int      // lines revealed per poll (0 = all at once)
	exitAfter    int      // poll number after which the exit file "appears"
	exitCode     int
	pidDead      bool // polls report the run's pid as dead (kill -0 fails)

	// failPolls[n] = true → poll number n returns a transport error.
	failPolls map[int]bool
	// dirSquatted → the staging directory on the target already exists and is
	// owned by somebody else.
	dirSquatted bool

	execs []string // every Execute command, in order
	// uploadOrder records upload paths in order, and execsBeforeFirstUpload
	// how many commands had run when the first one landed — the staging
	// directory has to be made private before any payload arrives.
	uploadOrder            []string
	execsBeforeFirstUpload int
	polls                  int
	revealed               int
	dials                  int
	okDials                int // this many initial Connects succeed before dialErrs kicks in
	dialErrs               int // Connect failures injected after the first okDials dials
}

type vpsSession struct{ v *fakeVPS }

func (s *vpsSession) Upload(data []byte, p string) error { s.v.noteUpload(p, data); return nil }

// execAt returns the nth command containing substr. Tests match on content
// rather than a fixed index: the command sequence gains steps over time (the
// staging-directory preflight, most recently) and an index assertion then
// fails for a reason that has nothing to do with what it is testing.
func (v *fakeVPS) execAt(t *testing.T, substr string, n int) string {
	t.Helper()
	seen := 0
	for _, cmd := range v.execs {
		if !strings.Contains(cmd, substr) {
			continue
		}
		if seen == n {
			return cmd
		}
		seen++
	}
	t.Fatalf("no command #%d containing %q; ran: %v", n, substr, v.execs)
	return ""
}

func (v *fakeVPS) noteUpload(p string, data []byte) {
	if len(v.uploadOrder) == 0 {
		v.execsBeforeFirstUpload = len(v.execs)
	}
	v.uploadOrder = append(v.uploadOrder, p)
	v.uploads[p] = data
}
func (s *vpsSession) Close() {}

func (s *vpsSession) Execute(cmd string, onLine func(string)) (int, error) {
	v := s.v
	v.execs = append(v.execs, cmd)
	if strings.Contains(cmd, "UNSAFE") { // the staging-directory preflight
		if v.dirSquatted {
			onLine("UNSAFE")
			return 1, nil
		}
		onLine("READY")
		return 0, nil
	}
	if cmd == ArchProbeSudoCommand && v.sudoProbeOutput != "" {
		for _, line := range strings.Split(strings.TrimSuffix(v.sudoProbeOutput, "\n"), "\n") {
			onLine(line)
		}
		return 0, nil
	}
	if cmd == ArchProbeCommand || cmd == ArchProbeSudoCommand { // "which build do you need?"
		arch := v.arch
		if arch == "" {
			arch = "x86_64"
		}
		if v.archExit != 0 {
			return v.archExit, nil
		}
		if v.archProbeOutput != "" {
			for _, line := range strings.Split(strings.TrimSuffix(v.archProbeOutput, "\n"), "\n") {
				onLine(line)
			}
			return 0, nil
		}
		onLine(arch)
		return 0, nil
	}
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
	return &Provisioner{Dialer: vpsDialer{v},
		ServerBinary: func(goarch string) ([]byte, error) {
			v.servedArch = goarch
			return []byte("gz:" + goarch), nil
		},
		PollInterval: time.Millisecond, Sleep: func(time.Duration) {}}
}

// kinds summarises the REMOTE protocol's events. Client-side phases (connect,
// payload upload) bracket every run and would drown out what these tests are
// about; TestClientPhasesAreReported covers them instead.
func kinds(events []Event) string {
	var out strings.Builder
	for _, e := range events {
		if e.Kind == "phase" {
			continue
		}
		out.WriteString(e.Kind + " ")
	}
	return out.String()
}

// progressVPS is a fakeVPS whose session reports upload progress — the real
// SSH session does, so the checklist can show bytes moving.
type progressVPS struct{ *fakeVPS }

type progressSession struct{ *vpsSession }

func (d progressVPS) Connect(host string, port int, user string, auth Auth) (Session, error) {
	s, err := vpsDialer{d.fakeVPS}.Connect(host, port, user, auth)
	if err != nil {
		return nil, err
	}
	return &progressSession{s.(*vpsSession)}, nil
}

func (s *progressSession) UploadProgress(data []byte, p string, onProgress func(int64)) error {
	// Two half-sized writes: enough to prove the callback is wired through
	// and throttled to whole chunks.
	half := len(data) / 2
	if err := s.Upload(data[:half], p); err != nil {
		return err
	}
	onProgress(int64(half))
	s.v.uploads[p] = data
	onProgress(int64(len(data)))
	return nil
}

// The install's first four script steps take under a second between them,
// while the payload upload is the longest single stretch on a home uplink.
// Without these events the checklist sits on "connecting" and then flips
// four steps at once — which is exactly what it looked like in the app.
func TestClientPhasesAreReported(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, exitAfter: 1, exitCode: 0,
		log: []string{"HYPERDROP-STEP:1:preflight", "HYPERDROP-DONE"}}
	p := newProv(v)
	p.Dialer = progressVPS{v}
	// A payload big enough that the throttle can't swallow the mid-upload tick.
	binary := make([]byte, 4<<20)
	p.ServerBinary = func(goarch string) ([]byte, error) { return binary, nil }
	var phases []Event
	err := p.Provision(Request{Host: "203.0.113.9", User: "root", Auth: Auth{Password: "pw"}},
		func(e Event) {
			if e.Kind == "phase" {
				phases = append(phases, e)
			}
		})
	if err != nil {
		t.Fatal(err)
	}
	if len(phases) < 3 {
		t.Fatalf("want connect + upload start + progress, got %+v", phases)
	}
	if phases[0].Label != PhaseConnect {
		t.Errorf("first phase = %q, want %q", phases[0].Label, PhaseConnect)
	}
	if phases[1].Label != PhaseUpload || phases[1].Done != 0 || phases[1].Total != int64(len(binary)) {
		t.Errorf("upload start = %+v", phases[1])
	}
	last := phases[len(phases)-1]
	if last.Done != int64(len(binary)) || last.Total != last.Done {
		t.Errorf("last upload event = %+v, want the full payload", last)
	}
	if string(v.uploads[RemoteBinaryPath+".new"]) != string(binary) {
		t.Error("progress upload did not deliver the whole payload")
	}
}

// A session that can't report progress must still show the phase — the
// bracket events are what put the upload on the checklist at all.
func TestUploadPhaseShowsWithoutProgressSupport(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, exitAfter: 1, exitCode: 0,
		log: []string{"HYPERDROP-DONE"}}
	var phases []Event
	err := newProv(v).Provision(Request{Host: "203.0.113.9", User: "root", Auth: Auth{Password: "pw"}},
		func(e Event) {
			if e.Kind == "phase" {
				phases = append(phases, e)
			}
		})
	if err != nil {
		t.Fatal(err)
	}
	if len(phases) != 2 || phases[1].Label != PhaseUpload || phases[1].Total == 0 {
		t.Fatalf("phases %+v", phases)
	}
}

func TestProvisionSuccessAcrossPolls(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, perPoll: 2, exitAfter: 2, exitCode: 0,
		log: []string{"HYPERDROP-STEP:1:preflight", "installing…", "HYPERDROP-STEP:5:health", "HYPERDROP-DONE"}}
	p := newProv(v)
	var events []Event
	err := p.Provision(Request{Host: "203.0.113.9", Port: 22, User: "root", Auth: Auth{Password: "pw"},
		AdminPassword: "tok", PublicAddress: "203.0.113.9"},
		func(e Event) { events = append(events, e) })
	if err != nil {
		t.Fatal(err)
	}
	if kinds(events) != "step output step done " {
		t.Fatalf("events %q", kinds(events))
	}
	// Staged uploads + secrets in the run wrapper, not the exec command line.
	if string(v.uploads[RemoteBinaryPath+".new"]) != "gz:amd64" {
		t.Fatalf("server binary not staged as .new (got %q)", v.uploads[RemoteBinaryPath+".new"])
	}
	if !strings.Contains(string(v.uploads[RemoteScriptPath+".new"]), "HYPERDROP-STEP") {
		t.Fatal("script upload missing")
	}
	run := string(v.uploads[RemoteRunPath+".new"])
	if !strings.Contains(run, "HYPERDROP_ADMIN_PASSWORD='tok'") || !strings.Contains(run, "HYPERDROP_IP='203.0.113.9'") ||
		!strings.Contains(run, RemoteExitPath) {
		t.Fatalf("run wrapper %q", run)
	}
	// execs[0] is the arch probe; the launcher follows it.
	if v.execs[0] != ArchProbeCommand {
		t.Fatalf("first command was %q, want the arch probe", v.execs[0])
	}
	if v.servedArch != "amd64" {
		t.Fatalf("served arch %q for a x86_64 host", v.servedArch)
	}
	launcher := v.execAt(t, "nohup", 0)
	for _, want := range []string{"nohup", RemotePIDPath, RemoteLogPath, "chmod 600"} {
		if !strings.Contains(launcher, want) {
			t.Fatalf("launcher missing %q: %s", want, launcher)
		}
	}
	// Second poll must resume after the 2 lines the first one consumed.
	if second := v.execAt(t, "-v a=", 1); !strings.Contains(second, "-v a=2") {
		t.Fatalf("second poll offset wrong: %s", second)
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
	if first := v.execAt(t, "-v a=", 0); !strings.Contains(first, "-v a=0") {
		t.Fatalf("attach did not replay from 0: %s", first)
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
		"HYPERDROP-POLL:5:running":        {0, "", false, false},
		"random log line":                 {0, "", false, false},
		"HYPERDROP-POLL:xyz":              {0, "", false, false},
	} {
		total, status, alive, ok := parsePoll(line)
		if total != want.total || status != want.status || alive != want.alive || ok != want.ok {
			t.Errorf("parsePoll(%q) = %d %q alive=%v %v", line, total, status, alive, ok)
		}
	}
}

func TestProvisionPrivateOmitsIP(t *testing.T) {
	if strings.Contains(Command(Request{Host: "192.168.1.20", AdminPassword: "t"}), "HYPERDROP_IP") {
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

// The script's whole premise: a prebuilt binary under systemd, with nothing
// distro-specific left in it. If any of this drifts, provisioning silently
// grows back a dependency on the target's package manager.
func TestScriptInstallsBinaryUnderSystemd(t *testing.T) {
	if strings.Contains(Script, "get.docker.com") || strings.Contains(Script, "docker run") {
		t.Error("script still installs or runs Docker")
	}
	for _, pm := range []string{"apt-get install", "dnf -y install", "yum install", "mirrorlist"} {
		if strings.Contains(Script, pm) {
			t.Errorf("script touches the package manager (%q) — that is the dependency we removed", pm)
		}
	}
	// Steps in order, 5 of them.
	order := []string{"STEP:1:preflight", "STEP:2:install", "STEP:3:schema", "STEP:4:service", "STEP:5:health"}
	last := -1
	for _, step := range order {
		i := strings.Index(Script, step)
		if i < 0 {
			t.Fatalf("missing %s", step)
		}
		if i < last {
			t.Errorf("%s runs out of order", step)
		}
		last = i
	}
	if strings.Contains(Script, "STEP:6") {
		t.Error("a 6th step appeared — the CLI reports totals of 5")
	}
}

// The downgrade guard must decide BEFORE the service is restarted, or a
// too-new data dir takes the running server down with it.
func TestScriptChecksSchemaBeforeRestartingService(t *testing.T) {
	schema := strings.Index(Script, "checkschema")
	restart := strings.Index(Script, `systemctl restart hyperdrop || fail "systemctl restart"`)
	if schema < 0 || restart < 0 {
		t.Fatalf("checkschema=%d restart=%d", schema, restart)
	}
	if schema > restart {
		t.Error("checkschema runs after the service restart")
	}
	if !strings.Contains(Script, "app-outdated") {
		t.Error("exit 3 no longer maps to app-outdated")
	}
}

// The probe runs on boxes that have never held a server: it is what picks the
// build to upload, so it must ask the binary for the admins only when one is
// there to ask.
func TestTheArchProbeGuardsTheServerBinary(t *testing.T) {
	for _, want := range []string{"test -x /usr/local/bin/hyperdrop-server", "admins", AdminMarker,
		"/usr/local/bin/hyperdrop-server version", VersionMarker} {
		if !strings.Contains(ArchProbeCommand, want) {
			t.Errorf("the arch probe is missing %q: %s", want, ArchProbeCommand)
		}
	}
}

// The probe's answer is three kinds of line in one reply, and the parser has
// to tell them apart.
func TestTheArchProbeReportsAdminsAndDomain(t *testing.T) {
	cases := []struct {
		name          string
		out           string
		wantAdmins    []string
		wantDomain    string
		wantBin       string
		wantInstalled bool
		wantVersion   string
	}{
		{"a box with two admins and a domain",
			"x86_64\nHYPERDROP-VERSION:4.3.1\nHYPERDROP-ADMIN:alice\nHYPERDROP-ADMIN:ops\nHYPERDROP-DOMAIN:shares.example\n",
			[]string{"alice", "ops"}, "shares.example", "gz:amd64", true, "4.3.1"},
		{"a fresh box that answers the architecture alone",
			"aarch64\n", nil, "", "gz:arm64", false, ""},
		{"an installed server whose version cannot be read",
			"x86_64\nHYPERDROP-VERSION:\n", nil, "", "gz:amd64", true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := &fakeVPS{uploads: map[string][]byte{}, archProbeOutput: c.out}
			bin, found, err := newProv(v).serverBinaryFor(context.Background(), &vpsSession{v: v}, "root")
			if err != nil {
				t.Fatal(err)
			}
			if string(bin) != c.wantBin {
				t.Errorf("served %q, want %q", bin, c.wantBin)
			}
			if strings.Join(found.Admins, ",") != strings.Join(c.wantAdmins, ",") {
				t.Errorf("admins %v, want %v", found.Admins, c.wantAdmins)
			}
			if found.Domain != c.wantDomain {
				t.Errorf("domain %q, want %q", found.Domain, c.wantDomain)
			}
			if found.HasAdmin() != (len(c.wantAdmins) > 0) {
				t.Errorf("HasAdmin %v for %v", found.HasAdmin(), found.Admins)
			}
			if found.Installed != c.wantInstalled || found.Version != c.wantVersion {
				t.Errorf("installed %v version %q, want %v %q", found.Installed, found.Version, c.wantInstalled, c.wantVersion)
			}
		})
	}
}

// OnExisting refusing the box ends the run before anything is staged there:
// no staging directory, no upload, no launcher.
func TestARefusalOfTheExistingInstallStagesNothing(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, archProbeOutput: "x86_64\nHYPERDROP-VERSION:9.9.9\n"}
	refused := errors.New("the box runs a newer server")
	var seen ExistingInstall
	err := newProv(v).Provision(Request{Host: "203.0.113.9", User: "root", Auth: Auth{Password: "pw"},
		OnExisting: func(e ExistingInstall) error { seen = e; return refused }}, func(Event) {})
	if !errors.Is(err, refused) {
		t.Fatalf("err %v", err)
	}
	if !seen.Installed || seen.Version != "9.9.9" {
		t.Fatalf("OnExisting saw %+v", seen)
	}
	if len(v.execs) != 1 || len(v.uploadOrder) != 0 {
		t.Fatalf("ran %v, uploaded %v after the refusal", v.execs, v.uploadOrder)
	}
}

// An update that cannot serve must put back what worked.
// The root updater asks the INSTALLED binary to verify the staged one and
// nothing else: every released server has verify-update, so a version gate
// in front of it would only refuse updates.
func TestScriptUpdaterVerifiesWithTheInstalledBinaryAndNoVersionGate(t *testing.T) {
	for _, gone := range []string{"installed_verifies", "cannot verify release signatures", `-ge 2`} {
		if strings.Contains(Script, gone) {
			t.Errorf("the updater still carries a version gate: %q", gone)
		}
	}
	if !strings.Contains(Script, `"$BIN" verify-update "$TMP" "$TMPSIG"`) {
		t.Error("the updater does not run verify-update with the installed binary")
	}
}

func TestScriptRollsBackWhenNewBinaryIsUnhealthy(t *testing.T) {
	for _, want := range []string{"$BIN.old", "health-rollback", "rolling back to the previous binary"} {
		if !strings.Contains(Script, want) {
			t.Errorf("rollback path missing %q", want)
		}
	}
}

// Hardening, and no ambient capability where the box's bounding set lacks
// CAP_NET_BIND_SERVICE (some unprivileged containers drop it, and a unit that
// demands it there never starts).
func TestScriptUnitIsHardened(t *testing.T) {
	for _, want := range []string{
		"Restart=always",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ReadWritePaths=$DATA_DIR",
		"EnvironmentFile=$ENV_FILE",
		"AmbientCapabilities=CAP_NET_BIND_SERVICE",
		"WantedBy=multi-user.target",
		"UMask=0077",
		"LockPersonality=true",
		"RestrictRealtime=true",
		"RestrictSUIDSGID=true",
		"RestrictNamespaces=true",
		"SystemCallArchitectures=native",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
		"PrivateDevices=true",
		"ProtectKernelTunables=true",
		"ProtectKernelModules=true",
		"ProtectKernelLogs=true",
		"ProtectControlGroups=true",
		"ProtectClock=true",
		"ProtectHostname=true",
		"MemoryDenyWriteExecute=true",
		"SystemCallFilter=@system-service",
		"SystemCallErrorNumber=EPERM",
		"ProtectHome=true",
		"PrivateTmp=true",
	} {
		if !strings.Contains(Script, want) {
			t.Errorf("unit missing %q", want)
		}
	}
	if !strings.Contains(Script, "    if ! bind_cap_bounded; then\n        caps=\"\"") {
		t.Error("the ambient capability is not dropped where the bounding set lacks it — the unit would fail to start there")
	}
	// The bounding set is written whatever the box's own set holds, so a
	// service on a box without the bind capability holds no capability at all.
	if !strings.Contains(Script, "$caps\n") || strings.Contains(Script, "caps=\"AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet") ||
		!strings.Contains(Script, "\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n") {
		t.Error("the unit's bounding set depends on the service user")
	}
	if !strings.Contains(Script, "no-systemd") {
		t.Error("preflight must refuse a host without systemd by name")
	}
	// The rollback restores the previous binary and restarts it — but a
	// binary that exits on start has already burned systemd's start limit by
	// then, so without reset-failed the restart is refused and the safety
	// net silently drops the box.
	rollback := strings.Index(Script, "health-rollback")
	reset := strings.Index(Script, "systemctl reset-failed hyperdrop")
	if rollback < 0 || reset < 0 || reset > rollback {
		t.Error("the rollback must reset the start-limit counter before restarting")
	}
	if !strings.Contains(Script, "StartLimitIntervalSec=0") {
		t.Error("Restart=always is a lie under the default rate limit: a transient crash loop kills the server for good")
	}
}

// The unit carries a computed soft Go memory ceiling: 60% of the box's
// MemTotal with a 128 MiB floor. Without it, default GC headroom (~2x the
// live set - measured ~270 MB RSS at 300k shares) is what stands between a
// 0.5 GB host and the kernel OOM-killing the server mid-upload.
func TestScriptSizesGOMEMLIMITToTheBox(t *testing.T) {
	if !strings.Contains(Script, "Environment=GOMEMLIMIT=${gomemlimit_mib}MiB") {
		t.Error("unit missing the GOMEMLIMIT line")
	}
	if !strings.Contains(Script, "/^MemTotal:/{print $2}") {
		t.Error("GOMEMLIMIT is not computed from /proc/meminfo")
	}
	if !strings.Contains(Script, "-lt 128 ]; then\n            gomemlimit_mib=128\n") {
		t.Error("no floor: a tiny box would get a limit below any real live set and GC-thrash")
	}
	// The computation must happen before the heredoc that interpolates it.
	compute := strings.Index(Script, "gomemlimit_mib=$((")
	unit := strings.Index(Script, "Environment=GOMEMLIMIT=")
	if compute < 0 || unit < 0 || compute > unit {
		t.Error("gomemlimit_mib must be computed before the unit heredoc expands it")
	}
}

// Having systemd is not the same as being allowed to add a unit to it. On
// NixOS /etc/systemd/system is a read-only symlink into the Nix store; the
// install used to get all the way to step 4 — user created, binary written,
// schema stamped — before dying on the redirect with a bare "Read-only file
// system". The check has to sit in preflight, before any of that.
func TestReadOnlyUnitDirRefusedInPreflight(t *testing.T) {
	probe := strings.Index(Script, "systemd-readonly")
	if probe < 0 {
		t.Fatal("no systemd-readonly refusal")
	}
	install := strings.Index(Script, "HYPERDROP-STEP:2:install")
	if install < 0 {
		t.Fatal("no install step")
	}
	if probe > install {
		t.Error("the read-only check runs after the install step, so it can only catch a half-install")
	}
}

// Uninstall is what lets the e2e suite reuse a box, so it has to be
// idempotent and must not delete data unless explicitly asked.
func TestScriptUninstallPurgesOnlyOnRequest(t *testing.T) {
	if !strings.Contains(Script, `HYPERDROP_UNINSTALL:-`) {
		t.Fatal("no uninstall mode")
	}
	purge := strings.Index(Script, `HYPERDROP_PURGE:-`)
	data := strings.Index(Script, `rm -rf "$DATA_DIR"`)
	if purge < 0 || data < 0 || data < purge {
		t.Error("the data directory is removed outside the purge branch")
	}
}

// A data dir that is its own MOUNT — a block-storage volume at
// /var/lib/hyperdrop, or a ZFS dataset — can only be emptied, never removed:
// `rm -rf` deletes everything inside and then exits 1 on the mountpoint
// itself, which under set -e aborted the uninstall between the purge and
// userdel and reported a succeeded purge as failed (found live on the ZFS
// e2e target). The purge must fall back to emptying the directory.
func TestScriptPurgeToleratesAMountedDataDir(t *testing.T) {
	rm := strings.Index(Script, `rm -rf "$DATA_DIR"`)
	if rm < 0 {
		t.Fatal("no purge rm")
	}
	rest := Script[rm:]
	fallback := strings.Index(rest, `find "$DATA_DIR" -mindepth 1`)
	userdel := strings.Index(rest, "userdel")
	if fallback < 0 || userdel < 0 || userdel < fallback {
		t.Error("purging a data dir that is a mountpoint aborts the uninstall instead of emptying it")
	}
}

// An unsupported CPU must be refused BEFORE anything is uploaded — a 5 MB
// transfer and a half-install are the alternative.
func TestUnsupportedArchFailsBeforeUpload(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, arch: "armv7l"}
	err := newProv(v).Provision(Request{Host: "h", AdminPassword: "t"}, func(Event) {})
	if err == nil || !strings.Contains(err.Error(), "armv7l") {
		t.Fatalf("err = %v, want one naming armv7l", err)
	}
	if len(v.uploads) != 0 {
		t.Fatalf("uploaded %d files despite an unsupported arch", len(v.uploads))
	}
}

// An arm64 host gets the arm64 build. Sending the wrong one produces an
// exec-format error on the box that reads like a corrupt download.
func TestArm64HostGetsArm64Build(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, arch: "aarch64", perPoll: 4, exitAfter: 1, exitCode: 0,
		log: []string{"HYPERDROP-STEP:1:preflight", "HYPERDROP-DONE"}}
	if err := newProv(v).Provision(Request{Host: "h", AdminPassword: "t"}, func(Event) {}); err != nil {
		t.Fatal(err)
	}
	if v.servedArch != "arm64" {
		t.Fatalf("served %q to an aarch64 host", v.servedArch)
	}
	if string(v.uploads[RemoteBinaryPath+".new"]) != "gz:arm64" {
		t.Fatalf("uploaded %q", v.uploads[RemoteBinaryPath+".new"])
	}
}

// The uploaded payload's checksum reaches the script, which re-hashes it.
func TestBinaryChecksumTravelsToTheScript(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, perPoll: 4, exitAfter: 1, exitCode: 0,
		log: []string{"HYPERDROP-STEP:1:preflight", "HYPERDROP-DONE"}}
	if err := newProv(v).Provision(Request{Host: "h", AdminPassword: "t"}, func(Event) {}); err != nil {
		t.Fatal(err)
	}
	want := SHA256Hex([]byte("gz:amd64"))
	if run := string(v.uploads[RemoteRunPath+".new"]); !strings.Contains(run, "HYPERDROP_BIN_SHA256='"+want+"'") {
		t.Fatalf("checksum not passed to the script: %s", run)
	}
}

// SELinux (RHEL family) labels a binary under /usr/local/lib as lib_t, which
// leaves the service in the init_t domain where its OUTBOUND connections are
// denied — silently, since those denials are dontaudit'ed. Let's Encrypt then
// never issues. A bin_t binary transitions to unconfined_service_t. Verified
// on CentOS Stream 8 enforcing.
func TestScriptInstallsBinaryWhereSELinuxLabelsItExecutable(t *testing.T) {
	if !strings.Contains(Script, "BIN=/usr/local/bin/hyperdrop-server") {
		t.Error("the server binary must live in a bin directory (bin_t), not a lib directory")
	}
	if !strings.Contains(Script, "restorecon -F") || !strings.Contains(Script, "chcon -t bin_t") {
		t.Error("no SELinux relabel after install (restorecon with a chcon fallback)")
	}
	// /usr/local/bin is shared with the whole system: uninstall must remove
	// our files, never the directory.
	if strings.Contains(Script, `rm -rf "$INSTALL_DIR"`) {
		t.Error("uninstall would delete a shared bin directory")
	}
	if !strings.Contains(Script, `rm -f "$BIN" "$BIN.old"`) {
		t.Error("uninstall must remove the binary and its rollback copy by name")
	}
}

// The server must ask ACME for a certificate for the address people USE, not
// the one we installed over. A NAT'd NAS is installed at 192.168.1.50 and
// serves links at share.example.com; asking for a cert for the LAN address
// would never succeed.
// A new server's automatic-update choice always travels, as
// HYPERDROP_AUTO_UPDATE=1 when chosen and HYPERDROP_AUTO_UPDATE=0 when not,
// into server.env as 1 or 0: a server of contract 1.11 or older reads nothing
// as off. A run with nothing set, the one-line installer's, means on, and a
// value the server could not read fails the install instead of a boot.
func TestTheAutomaticUpdateChoiceReachesTheServer(t *testing.T) {
	sent := func(req Request) []string {
		var got []string
		for _, a := range envAssigns(req) {
			if strings.HasPrefix(a, "HYPERDROP_AUTO_UPDATE=") {
				got = append(got, a)
			}
		}
		return got
	}
	if got := sent(Request{AutoUpdate: true}); !slices.Equal(got, []string{"HYPERDROP_AUTO_UPDATE=1"}) {
		t.Errorf("chosen on sends %q", got)
	}
	if got := sent(Request{}); !slices.Equal(got, []string{"HYPERDROP_AUTO_UPDATE=0"}) {
		t.Errorf("chosen off sends %q", got)
	}
	if !strings.Contains(Script, "HYPERDROP_AUTO_UPDATE=${HYPERDROP_AUTO_UPDATE:-}") {
		t.Error("server.env does not carry HYPERDROP_AUTO_UPDATE")
	}
	start := strings.Index(Script, `case "${HYPERDROP_AUTO_UPDATE:-}" in`)
	end := strings.Index(Script[start:], "\nesac\n")
	if start < 0 || end < 0 {
		t.Fatal("provision.sh does not check HYPERDROP_AUTO_UPDATE")
	}
	check := Script[start : start+end+len("\nesac\n")]
	for raw, want := range map[string]string{"": "1", "0": "0", "off": "0", "false": "0", "1": "1", "on": "1", "true": "1", "yes": "FAIL"} {
		cmd := exec.Command("sh", "-c", "fail() { echo FAIL; exit 1; }\n"+check+`echo "$HYPERDROP_AUTO_UPDATE"`)
		cmd.Env = append(os.Environ(), "HYPERDROP_AUTO_UPDATE="+raw)
		out, _ := cmd.Output()
		if got := strings.TrimSpace(string(out)); got != want {
			t.Errorf("HYPERDROP_AUTO_UPDATE=%q: %q, want %q", raw, got, want)
		}
	}
}

// A new server's audit log choice travels as HYPERDROP_AUDIT_LOG=1 when
// chosen on and HYPERDROP_AUDIT_LOG=0 when chosen off, and no choice sends
// nothing (the server's default); server.env holds 1, 0 or nothing, and a
// value the server could not read fails the install instead of a boot.
func TestTheAuditLogChoiceReachesTheServer(t *testing.T) {
	sent := func(req Request) []string {
		var got []string
		for _, a := range envAssigns(req) {
			if strings.HasPrefix(a, "HYPERDROP_AUDIT_LOG=") {
				got = append(got, a)
			}
		}
		return got
	}
	on, off := true, false
	if got := sent(Request{}); len(got) != 0 {
		t.Errorf("no choice sends %v, want nothing", got)
	}
	if got := sent(Request{AuditLog: &on}); len(got) != 1 || got[0] != "HYPERDROP_AUDIT_LOG=1" {
		t.Errorf("on sends %v, want HYPERDROP_AUDIT_LOG=1", got)
	}
	if got := sent(Request{AuditLog: &off}); len(got) != 1 || got[0] != "HYPERDROP_AUDIT_LOG=0" {
		t.Errorf("off sends %v, want HYPERDROP_AUDIT_LOG=0", got)
	}
	if !strings.Contains(Script, "\nHYPERDROP_AUDIT_LOG=${HYPERDROP_AUDIT_LOG:-}\n") {
		t.Error("server.env does not carry HYPERDROP_AUDIT_LOG")
	}
	start := strings.Index(Script, `case "${HYPERDROP_AUDIT_LOG:-}" in`)
	if start < 0 {
		t.Fatal("provision.sh does not check HYPERDROP_AUDIT_LOG")
	}
	end := strings.Index(Script[start:], "\nesac\n")
	if end < 0 {
		t.Fatal("provision.sh's HYPERDROP_AUDIT_LOG check has no end")
	}
	if envAt := strings.Index(Script, `cat > "$ENV_FILE" <<EOF`); envAt < start {
		t.Error("HYPERDROP_AUDIT_LOG is checked after server.env is written")
	}
	check := Script[start : start+end+len("\nesac\n")]
	for raw, want := range map[string]string{"": "", "0": "0", "off": "0", "false": "0", "1": "1", "on": "1", "true": "1", "yes": "FAIL", "2": "FAIL"} {
		cmd := exec.Command("sh", "-c", "fail() { echo FAIL; exit 1; }\n"+check+`echo "$HYPERDROP_AUDIT_LOG"`)
		cmd.Env = append(os.Environ(), "HYPERDROP_AUDIT_LOG="+raw)
		out, _ := cmd.Output()
		if got := strings.TrimSpace(string(out)); got != want {
			t.Errorf("HYPERDROP_AUDIT_LOG=%q: %q, want %q", raw, got, want)
		}
	}
}

func TestEnvUsesThePublicAddressNotTheSSHHost(t *testing.T) {
	run := Command(Request{Host: "192.168.1.50", AdminPassword: "t",
		PublicAddress: "share.example.com"})
	if !strings.Contains(run, "HYPERDROP_IP='share.example.com'") {
		t.Fatalf("HYPERDROP_IP should be the public address:\n%s", run)
	}
	if strings.Contains(run, "192.168.1.50") {
		t.Fatalf("the SSH host leaked into the server env:\n%s", run)
	}
}

// No public address (the escape hatch) means no public identity, so nothing is
// set and the server serves plain HTTP.
func TestEnvOmitsIPWithoutAPublicAddress(t *testing.T) {
	run := Command(Request{Host: "192.168.1.50", AdminPassword: "t"})
	if strings.Contains(run, "HYPERDROP_IP") {
		t.Fatalf("HYPERDROP_IP set without a public address:\n%s", run)
	}
}

// A free name and the behind-NAT flag reach the service through its
// environment file. The website installer sets them; a box installed that
// way must claim its name at boot, which the server does only when the
// variable is in the environment the unit loads.
func TestScriptPassesTheFreeNameAndTheNATFlagToTheService(t *testing.T) {
	for _, want := range []string{
		"HYPERDROP_DDNS_NAME=${HYPERDROP_DDNS_NAME:-}",
		"HYPERDROP_BEHIND_NAT=${HYPERDROP_BEHIND_NAT:-}",
	} {
		if !strings.Contains(Script, want) {
			t.Errorf("server.env lacks %q", want)
		}
	}
	env := strings.Index(Script, "HYPERDROP_DDNS_NAME=${HYPERDROP_DDNS_NAME:-}")
	unit := strings.Index(Script, "render_unit > \"$UNIT\"")
	if env < 0 || unit < 0 || env > unit {
		t.Errorf("the env file must be written before the unit that loads it (env=%d unit=%d)", env, unit)
	}
}

// The first admin's password never reaches server.env or the service's
// environment: server.env names the seed file, the service account writes
// the seed after the data directory is settled as its own, and the restart
// that reads it comes after.
func TestTheAdminPasswordTravelsOnlyAsTheSeedFile(t *testing.T) {
	if strings.Contains(Script, "HYPERDROP_ADMIN_PASSWORD=$") || strings.Contains(Script, "env_quote") {
		t.Fatal("server.env still carries the password")
	}
	if !strings.Contains(Script, "HYPERDROP_ADMIN_PASSWORD_FILE=$SEED") || !strings.Contains(Script, `SEED="$DATA_DIR/admin-password.seed"`) {
		t.Fatal("server.env does not name the seed file in the data directory")
	}
	if !strings.Contains(Script, "unset HYPERDROP_ADMIN_PASSWORD") {
		t.Error("the password stays in the environment every command inherits")
	}
	seed := strings.Index(Script, "if ! has_admin; then\n    write_seed\nfi\n")
	owned := strings.Index(Script, `chown -R "$svc_user" "$DATA_DIR"`)
	restart := strings.Index(Script, "systemctl restart hyperdrop || fail")
	if seed < 0 || owned < 0 || restart < 0 || seed < owned || seed > restart {
		t.Fatalf("the seed must be written by the service account after the data directory is its own and before the restart (seed %d, chown %d, restart %d)", seed, owned, restart)
	}
	// A reset hands resetadmin the same seed, written before it runs, and
	// never the password itself.
	write := strings.Index(Script, "    write_seed\n    if ! as_svc env HYPERDROP_DATA=\"$DATA_DIR\" HYPERDROP_ADMIN_PASSWORD_FILE=\"$SEED\" \"$BIN\" resetadmin; then\n")
	if write < 0 {
		t.Error("a reset does not write the seed and name it to resetadmin")
	}
	if strings.Contains(Script, `HYPERDROP_ADMIN_PASSWORD="$admin_password"`) {
		t.Error("the password reaches a command's environment")
	}
	// The write itself: exactly the bytes, 0600, whatever the password holds.
	fn := shellFunction(t, "as_svc") + shellFunction(t, "fail") + shellFunction(t, "write_seed")
	dir := t.TempDir()
	path := filepath.Join(dir, "admin-password.seed")
	for _, pw := range []string{"plain", `a\b"c $x` + "`y` ", "it's", "trailing\n", "Zx9!@#%^&*()-_=+[]{};:,.<>/?|~"} {
		cmd := exec.Command("sh", "-c", fn+`admin_password=$1 SEED=$2; write_seed`, "sh", pw, path)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != pw {
			t.Errorf("seed holds %q, want %q", got, pw)
		}
		if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
			t.Errorf("seed mode %v, want 0600", st.Mode().Perm())
		}
	}
}

// shellFunction is one function definition from provision.sh.
func shellFunction(t *testing.T, name string) string {
	t.Helper()
	start := strings.Index(Script, "\n"+name+"() {\n")
	end := strings.Index(Script[start+1:], "\n}\n")
	if start < 0 || end < 0 {
		t.Fatalf("provision.sh has no %s function", name)
	}
	return Script[start+1 : start+1+end+3]
}

// as_svc drops to the service account only as root and only when that
// account owns the data directory: setpriv first, then runuser, and the
// caller itself on a box with neither.
func TestAsServiceDropsToTheAccountThatOwnsTheData(t *testing.T) {
	fn := shellFunction(t, "as_svc")
	if fn != asServiceFunction {
		t.Fatal("the SSH commands carry a different as_svc than provision.sh")
	}
	run := func(t *testing.T, uid, owner string, tools ...string) string {
		bin := t.TempDir()
		stubs := map[string]string{
			// id -u answers the caller's uid; id -u/-g hyperdrop answer 999/998.
			"id":   `if [ "$#" = 1 ]; then echo ` + uid + `; elif [ "$1" = -g ]; then echo 998; else echo 999; fi`,
			"stat": `echo ` + owner,
		}
		for _, tool := range tools {
			stubs[tool] = `echo ` + tool + ` "$@"`
		}
		for name, body := range stubs {
			if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("/bin/sh", "-c", fn+"as_svc echo ran")
		cmd.Env = []string{"PATH=" + bin}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	for _, c := range []struct {
		name, uid, owner string
		tools            []string
		want             string
	}{
		{"root over the service's data, setpriv", "0", "999", []string{"setpriv", "runuser"},
			"setpriv --reuid=999 --regid=998 --clear-groups -- echo ran"},
		{"root over the service's data, runuser", "0", "999", []string{"runuser"},
			"runuser -u hyperdrop -- echo ran"},
		{"root over the service's data, neither tool", "0", "999", nil, "ran"},
		{"root over root's data", "0", "0", []string{"setpriv"}, "ran"},
		{"no data directory yet", "0", "", []string{"setpriv"}, "ran"},
		{"a caller that is not root", "1000", "999", []string{"setpriv"}, "ran"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := run(t, c.uid, c.owner, c.tools...); got != c.want {
				t.Errorf("ran %q, want %q", got, c.want)
			}
		})
	}
}

// Every operator command the provisioner and the SSH clients run against
// the data directory goes through as_svc.
func TestOperatorCommandsRunAsTheServiceAccount(t *testing.T) {
	for _, want := range []string{
		`as_svc env HYPERDROP_DATA="$DATA_DIR" "$BIN" admins`,
		`as_svc env HYPERDROP_DATA="$DATA_DIR" "$BIN" checkschema`,
		`as_svc env HYPERDROP_DATA="$DATA_DIR" HYPERDROP_ADMIN_PASSWORD_FILE="$SEED" "$BIN" resetadmin`,
		`as_svc mkdir -p "$UPDATE_DIR"`,
	} {
		if !strings.Contains(Script, want) {
			t.Errorf("provision.sh does not run %q", want)
		}
	}
	for name, cmd := range map[string]string{
		"the arch probe": ArchProbeCommand,
		"the server log": ServerLogCommand,
	} {
		if !strings.Contains(cmd, asServiceFunction) || !strings.Contains(cmd, "as_svc env HYPERDROP_DATA=/var/lib/hyperdrop") {
			t.Errorf("%s does not run through as_svc: %s", name, cmd)
		}
	}
	if !strings.HasPrefix(ServerLogCommand, "sh -c '") {
		t.Errorf("the server log is not one command sudo can run: %s", ServerLogCommand)
	}
	// The re-own happens only when the service user changes.
	if !strings.Contains(Script, `if [ "$(stat -c %u "$DATA_DIR")" != "$(id -u "$svc_user")" ]; then`) {
		t.Error("the data directory is re-owned on every run")
	}
}

// updaterScript is the root installer provision.sh writes, with its
// directories moved under dir (boxPaths) so it can run unprivileged.
func updaterScript(t *testing.T, dir string) string {
	t.Helper()
	const open = "render_updater() {\n    cat <<'UPDEOF'\n"
	start := strings.Index(Script, open)
	end := strings.Index(Script, "\nUPDEOF\n")
	if start < 0 || end < start {
		t.Fatal("provision.sh writes no updater")
	}
	return boxPaths(Script[start+len(open):end+1], dir)
}

// boxPaths moves every directory provision.sh and its updater name under dir:
// the data directory becomes dir itself (so the staging directory is
// dir/update), the binaries dir/bin, the updater's own directory dir/lib, the
// units dir/systemd and the configuration dir/etc.
func boxPaths(script, dir string) string {
	for _, p := range [][2]string{
		{"/usr/local/lib/hyperdrop", filepath.Join(dir, "lib")},
		{"/usr/local/bin", filepath.Join(dir, "bin")},
		{"/etc/systemd/system", filepath.Join(dir, "systemd")},
		{"/etc/hyperdrop", filepath.Join(dir, "etc")},
		{"/var/lib/hyperdrop", dir},
	} {
		script = strings.ReplaceAll(script, p[0], p[1])
	}
	return script
}

// The service account writes the staging directory, so the root installer
// refuses anything there that is not a plain regular file, consumes it either
// way (a staged file that survives is retried on every trigger) and leaves
// none of its own copies behind.
func TestTheUpdaterConsumesAnOddStagedFileAndRefusesIt(t *testing.T) {
	for name, plant := range map[string]func(string) error{
		"a directory": func(p string) error {
			if err := os.Mkdir(p, 0o755); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(p, "inner"), []byte("x"), 0o644)
		},
		"a link": func(p string) error {
			target := filepath.Join(filepath.Dir(p), "..", "target")
			if err := os.WriteFile(target, []byte("\x7fELF"), 0o644); err != nil {
				return err
			}
			return os.Symlink(target, p)
		},
		"a FIFO": func(p string) error { return exec.Command("mkfifo", p).Run() },
	} {
		dir := t.TempDir()
		for _, d := range []string{"bin", "update"} {
			if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		tools := updaterTools(t, dir)
		staged := filepath.Join(dir, "update", "staged.bin")
		if err := plant(staged); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "update", "staged.sig"), []byte("sig"), 0o644); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cmd := exec.CommandContext(ctx, "sh", "-c", updaterScript(t, dir))
		cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("%s: the updater failed: %v\n%s", name, err, out)
		}
		if !strings.Contains(string(out), "staged binary refused") {
			t.Errorf("%s: the updater did not refuse it:\n%s", name, out)
		}
		left, _ := os.ReadDir(filepath.Join(dir, "update"))
		if len(left) != 0 {
			t.Errorf("%s: the staging directory still holds %v", name, left)
		}
		copies, _ := os.ReadDir(filepath.Join(dir, "bin"))
		if len(copies) != 0 {
			t.Errorf("%s: the updater left %v behind", name, copies)
		}
	}
}

// A box whose dd lacks the no-following, non-blocking read consumes the
// staged files and says why, instead of refusing every update as empty.
func TestTheUpdaterNamesADdItCannotUse(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"bin", "update", "tools"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "tools", "dd"), []byte("#!/bin/sh\necho 'dd: unknown iflag' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"staged.bin", "staged.sig"} {
		if err := os.WriteFile(filepath.Join(dir, "update", f), []byte("\x7fELF"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "-c", updaterScript(t, dir))
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "tools")+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the updater failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "GNU coreutils") {
		t.Errorf("the updater did not name the dd it needs:\n%s", out)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "update")); len(left) != 0 {
		t.Errorf("the staging directory still holds %v", left)
	}
}

// A staged binary that is fine but cannot be copied for verification (a
// full disk) is consumed and logged as such, not as a refused file.
func TestTheUpdaterNamesACopyThatFailed(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"bin", "update"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	updaterTools(t, dir)
	// GNU stat's -c %s, which the updater reads sizes with, and a cp that
	// fails as on a full disk.
	tools := map[string]string{
		"stat": "#!/bin/sh\n[ \"$1\" = -c ] || exit 1\nwc -c < \"$3\" | tr -d ' '\n",
		"cp":   "#!/bin/sh\necho 'cp: No space left on device' >&2\nexit 1\n",
	}
	for name, body := range tools {
		if err := os.WriteFile(filepath.Join(dir, "tools", name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "update", "staged.bin"), []byte("\x7fELF"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", updaterScript(t, dir))
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "tools")+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the updater failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "could not be copied") || strings.Contains(string(out), "not a regular file") {
		t.Errorf("the updater gave the wrong reason:\n%s", out)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "update")); len(left) != 0 {
		t.Errorf("the staging directory still holds %v", left)
	}
}

// updaterTools is a directory for the updater's PATH holding GNU dd, which
// the updater's no-follow, non-blocking read needs, under its own name: the
// system's dd when it is GNU's, Homebrew's gdd otherwise. Without either the
// test is skipped.
func updaterTools(t *testing.T, dir string) string {
	t.Helper()
	tools := filepath.Join(dir, "tools")
	if err := os.MkdirAll(tools, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"dd", "gdd"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		if out, _ := exec.Command(path, "--version").Output(); strings.Contains(string(out), "coreutils") {
			if err := os.Symlink(path, filepath.Join(tools, "dd")); err != nil {
				t.Fatal(err)
			}
			return tools
		}
	}
	t.Skip("no GNU dd on this system")
	return ""
}

// The service account can re-point anything in the staging directory at any
// moment, so whatever stands at staged.bin when root reads it, root copies at
// most MAX_BIN+1 bytes, never waits on it and never runs it unverified. The
// race is played out by a hook on stat and dd, the tools that touch the path:
// the first one to name staged.bin re-points it, after a stat has answered
// for the file and before a dd opens it.
func TestTheUpdaterReadsAStagedFileOnceAndBounded(t *testing.T) {
	const maxBin = 65536
	realCp, err := exec.LookPath("cp")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		plant func(staged string) error
		swap  string // what the racing stat leaves at staged.bin
	}{
		"a link to /dev/zero": {plant: func(p string) error { return os.Symlink("/dev/zero", p) }},
		"a FIFO":              {plant: func(p string) error { return exec.Command("mkfifo", p).Run() }},
		"a file over the limit": {plant: func(p string) error {
			return os.WriteFile(p, make([]byte, 4*maxBin), 0o644)
		}},
		"a file re-pointed at /dev/zero after a check": {
			plant: func(p string) error { return os.WriteFile(p, []byte("\x7fELF staged"), 0o644) },
			swap:  "ln -s /dev/zero",
		},
		"a file replaced by a FIFO after a check": {
			plant: func(p string) error { return os.WriteFile(p, []byte("\x7fELF staged"), 0o644) },
			swap:  "mkfifo",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for _, d := range []string{"bin", "update"} {
				if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			tools := updaterTools(t, dir)
			realDd, err := filepath.EvalSymlinks(filepath.Join(tools, "dd"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(tools, "dd")); err != nil {
				t.Fatal(err)
			}
			staged := filepath.Join(dir, "update", "staged.bin")
			written := filepath.Join(dir, "written")
			verified := filepath.Join(dir, "verified")
			swapped := filepath.Join(dir, "swapped")
			// repoint re-points staged.bin once, the first time it runs.
			repoint := "repoint() {\n  [ -n " + shellQuote(c.swap) + " ] && [ ! -e " + shellQuote(swapped) + " ] || return 0\n" +
				"  : > " + shellQuote(swapped) + "\n  rm -f " + shellQuote(staged) + "; " + c.swap + " " + shellQuote(staged) + "\n}\n"
			scripts := map[string]string{
				// cp records the size of every file it writes.
				filepath.Join(tools, "cp"): "#!/bin/sh\n" + shellQuote(realCp) + " \"$@\"\nrc=$?\n" +
					"for last; do :; done\nwc -c < \"$last\" >> " + shellQuote(written) + "\nexit $rc\n",
				// GNU stat's -c %s; on staged.bin it then re-points the path.
				filepath.Join(tools, "stat"): "#!/bin/sh\n" + repoint + "[ \"$1\" = -c ] || exit 1\nwc -c < \"$3\" | tr -d ' '\n" +
					"[ \"$3\" = " + shellQuote(staged) + " ] && repoint\nexit 0\n",
				// GNU dd; on staged.bin it first re-points the path.
				filepath.Join(tools, "dd"): "#!/bin/sh\n" + repoint + "for a; do case \"$a\" in if=staged.bin | if=" + staged + ") repoint ;; esac; done\n" +
					"exec " + shellQuote(realDd) + " \"$@\"\n",
				// The installed binary, refusing every signature.
				filepath.Join(dir, "bin", "hyperdrop-server"): "#!/bin/sh\n[ \"$1\" = verify-update ] && wc -c < \"$2\" >> " +
					shellQuote(verified) + "\nexit 1\n",
			}
			for path, body := range scripts {
				if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.plant(staged); err != nil {
				t.Fatal(err)
			}
			script := strings.Replace(updaterScript(t, dir), "MAX_BIN=268435456", fmt.Sprintf("MAX_BIN=%d", maxBin), 1)
			// A file-size limit far above MAX_BIN keeps an unbounded copy
			// from filling the disk the test runs on.
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "sh", "-c", "ulimit -f 8192\n"+script)
			cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"))
			cmd.WaitDelay = time.Second
			out, err := cmd.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatalf("the updater hung:\n%s", out)
			}
			if err != nil {
				t.Fatalf("the updater failed: %v\n%s", err, out)
			}
			sizes, _ := os.ReadFile(written)
			for _, field := range strings.Fields(string(sizes)) {
				var n int
				if _, err := fmt.Sscan(field, &n); err != nil || n > maxBin+1 {
					t.Errorf("root wrote a %s-byte copy, over MAX_BIN+1 (%d):\n%s", field, maxBin+1, out)
				}
			}
			if _, err := os.Stat(swapped); c.swap != "" && err != nil {
				t.Fatalf("the hook never re-pointed staged.bin:\n%s", out)
			}
			if !strings.Contains(string(out), "staged binary refused") {
				t.Errorf("the updater did not refuse it:\n%s", out)
			}
			if _, err := os.Stat(verified); err == nil {
				t.Errorf("the refused file reached verify-update:\n%s", out)
			}
			if left, _ := os.ReadDir(filepath.Join(dir, "update")); len(left) != 0 {
				t.Errorf("the staging directory still holds %v", left)
			}
		})
	}
}

// A regular staged file within the limit is copied whole for verification,
// so the bounded read refuses nothing a release could be.
func TestTheUpdaterCopiesAStagedBinaryWholeForVerification(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"bin", "update"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tools := updaterTools(t, dir)
	verified := filepath.Join(dir, "verified")
	installed := "#!/bin/sh\n[ \"$1\" = verify-update ] && cmp -s \"$2\" " +
		shellQuote(filepath.Join(dir, "want.bin")) + " && cmp -s \"$3\" " +
		shellQuote(filepath.Join(dir, "want.sig")) + " && echo match > " + shellQuote(verified) + "\nexit 1\n"
	body := append([]byte("\x7fELF"), make([]byte, 200000)...)
	for path, b := range map[string][]byte{
		filepath.Join(dir, "bin", "hyperdrop-server"): []byte(installed),
		filepath.Join(dir, "update", "staged.bin"):    body,
		filepath.Join(dir, "want.bin"):                body,
		filepath.Join(dir, "update", "staged.sig"):    []byte("a signature"),
		filepath.Join(dir, "want.sig"):                []byte("a signature"),
	} {
		if err := os.WriteFile(path, b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "-c", updaterScript(t, dir))
	cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the updater failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(verified); err != nil {
		t.Errorf("verify-update did not see the staged binary and signature whole:\n%s", out)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "update")); len(left) != 0 {
		t.Errorf("the staging directory still holds %v", left)
	}
}

// A staging directory replaced by a link is refused before anything is read
// through it, and only the link is removed, never what it points at.
func TestTheUpdaterRefusesALinkedStagingDirectory(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"bin", "elsewhere"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tools := updaterTools(t, dir)
	target := filepath.Join(dir, "elsewhere", "staged.bin")
	if err := os.WriteFile(target, []byte("\x7fELF"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), filepath.Join(dir, "update")); err != nil {
		t.Fatal(err)
	}
	verified := filepath.Join(dir, "verified")
	installed := "#!/bin/sh\necho called > " + shellQuote(verified) + "\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "bin", "hyperdrop-server"), []byte(installed), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", updaterScript(t, dir))
	cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the updater failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "staging directory refused") {
		t.Errorf("the updater did not refuse the linked directory:\n%s", out)
	}
	if _, err := os.Lstat(filepath.Join(dir, "update")); !os.IsNotExist(err) {
		t.Errorf("the link survived: %v", err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Errorf("root removed the file the link pointed at: %v", err)
	}
	if _, err := os.Stat(verified); err == nil {
		t.Errorf("a file read through the link reached the installed binary:\n%s", out)
	}
}

// bind_cap_bounded reads bit 10 of CapBnd, CAP_NET_BIND_SERVICE, from the
// status file, whatever the length of the mask.
func TestBindCapBoundedReadsBit10(t *testing.T) {
	start := strings.Index(Script, "bind_cap_bounded() {")
	end := strings.Index(Script[start:], "\n}\n")
	if start < 0 || end < 0 {
		t.Fatal("provision.sh has no bind_cap_bounded function")
	}
	dir := t.TempDir()
	status := filepath.Join(dir, "status")
	fn := strings.ReplaceAll(Script[start:start+end+3], "/proc/self/status", status)
	for mask, want := range map[string]bool{
		"000001ffffffffff": true,
		"ffffffffffffffff": true,
		"00000000fdecbfff": true,
		"0000000000000400": true,
		"400":              true,
		"000001fffffffbff": false,
		"0000000000000000": false,
	} {
		if err := os.WriteFile(status, []byte("Name:\tsh\nCapBnd:\t"+mask+"\nCapAmb:\t0000000000000000\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		err := exec.Command("sh", "-c", fn+"bind_cap_bounded").Run()
		if got := err == nil; got != want {
			t.Errorf("CapBnd %s: bounded = %v, want %v (%v)", mask, got, want, err)
		}
	}
	if err := os.WriteFile(status, []byte("Name:\tsh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if exec.Command("sh", "-c", fn+"bind_cap_bounded").Run() == nil {
		t.Error("a status without CapBnd reads as bounded")
	}
}

// A re-provision that moves the service to another user and then fails its
// health check puts the previous unit back and re-owns the data directory to
// the user that unit runs as, so the restored binary serves as it did.
func TestTheRollbackRestoresTheUnitAndItsUser(t *testing.T) {
	start := strings.Index(Script, "keep_unit() {")
	end := strings.Index(Script[start:], "\nrestore_unit() {")
	if start < 0 || end < 0 {
		t.Fatal("provision.sh has no keep_unit/restore_unit")
	}
	tail := strings.Index(Script[start+end+1:], "\n}\n")
	fns := Script[start : start+end+1+tail+3]
	rollback := strings.Index(Script, "rolling back to the previous binary")
	if rollback < 0 || !strings.Contains(Script[rollback:], "restore_unit") {
		t.Fatal("the health rollback does not restore the unit")
	}
	if strings.Index(Script, "\nkeep_unit\n") > strings.Index(Script, `render_unit > "$UNIT"`) {
		t.Fatal("the unit is kept after it is rewritten")
	}

	run := func(t *testing.T, oldUnit, newUser string) (unit, calls string) {
		dir := t.TempDir()
		bin := filepath.Join(dir, "bin")
		if err := os.Mkdir(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		log := filepath.Join(dir, "calls")
		for _, tool := range []string{"chown", "systemctl"} {
			stub := "#!/bin/sh\necho " + tool + " \"$@\" >> " + log + "\n"
			if err := os.WriteFile(filepath.Join(bin, tool), []byte(stub), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		unitPath := filepath.Join(dir, "hyperdrop.service")
		if oldUnit != "" {
			if err := os.WriteFile(unitPath, []byte(oldUnit), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		script := fns + `keep_unit
printf '[Service]\nUser=%s\n' "$svc_user" > "$UNIT"
restore_unit
`
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"),
			"UNIT="+unitPath, "DATA_DIR="+filepath.Join(dir, "data"), "svc_user="+newUser)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		got, err := os.ReadFile(unitPath)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := os.ReadFile(log)
		if _, err := os.Stat(unitPath + ".old"); err == nil {
			t.Error("the kept unit outlived the restore")
		}
		return string(got), strings.ReplaceAll(string(c), filepath.Join(dir, "data"), "DATA")
	}

	t.Run("root to the service user", func(t *testing.T) {
		unit, calls := run(t, "[Service]\nUser=root\nExecStart=/old\n", "hyperdrop")
		if unit != "[Service]\nUser=root\nExecStart=/old\n" {
			t.Errorf("unit after the rollback:\n%s", unit)
		}
		if !strings.Contains(calls, "chown -R root DATA\n") || !strings.Contains(calls, "systemctl daemon-reload\n") {
			t.Errorf("calls:\n%s", calls)
		}
	})
	t.Run("the service user to root", func(t *testing.T) {
		_, calls := run(t, "[Service]\nUser=hyperdrop\n", "root")
		if !strings.Contains(calls, "chown -R hyperdrop DATA\n") {
			t.Errorf("calls:\n%s", calls)
		}
	})
	t.Run("the same user", func(t *testing.T) {
		_, calls := run(t, "[Service]\nUser=hyperdrop\n", "hyperdrop")
		if strings.Contains(calls, "chown") || !strings.Contains(calls, "systemctl daemon-reload\n") {
			t.Errorf("calls:\n%s", calls)
		}
	})
	t.Run("a first install", func(t *testing.T) {
		unit, calls := run(t, "", "hyperdrop")
		if unit != "[Service]\nUser=hyperdrop\n" || calls != "" {
			t.Errorf("a first install's unit was touched: %q, calls %q", unit, calls)
		}
	})
}

// A line break in a setting would add or override a line of server.env, so the
// provisioner refuses before it changes anything.
func TestProvisionRefusesALineBreakInASetting(t *testing.T) {
	for _, name := range []string{"HYPERDROP_ADMIN_USER", "HYPERDROP_AUTO_UPDATE", "HYPERDROP_AUDIT_LOG", "HYPERDROP_IP",
		"HYPERDROP_DOMAIN", "HYPERDROP_DDNS_NAME", "HYPERDROP_BEHIND_NAT", "HYPERDROP_ALLOW_PRIVATE",
		"HYPERDROP_ACME_EMAIL", "HYPERDROP_ACME_CA"} {
		for _, br := range []string{"\n", "\r"} {
			script := filepath.Join(t.TempDir(), "provision.sh")
			if err := os.WriteFile(script, []byte(Script), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", script)
			cmd.Env = append(os.Environ(), "HYPERDROP_ADMIN_PASSWORD=x",
				name+"=a.example"+br+"HYPERDROP_WEB_DEV_KEYS=x")
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "HYPERDROP-FAIL:bad-setting") {
				t.Errorf("%s with %q: err %v, output %q, want HYPERDROP-FAIL:bad-setting", name, br, err, out)
			}
			if strings.Contains(string(out), "HYPERDROP-STEP") {
				t.Errorf("%s with %q: a step started before the refusal: %q", name, br, out)
			}
		}
	}
}
