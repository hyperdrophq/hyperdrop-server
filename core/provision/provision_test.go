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
	onLine(fmt.Sprintf("HYPERDROP-POLL:%d:%s", v.revealed, status))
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
	out := ""
	for _, e := range events {
		out += e.Kind + " "
	}
	return out
}

func TestProvisionSuccessAcrossPolls(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, perPoll: 2, exitAfter: 2, exitCode: 0,
		log: []string{"HYPERDROP-STEP:1:docker", "installing…", "HYPERDROP-STEP:6:health", "HYPERDROP-DONE"}}
	p := newProv(v)
	var events []Event
	err := p.Provision(Request{Host: "203.0.113.9", Port: 22, User: "root", Auth: Auth{Password: "pw"}, Token: "tok"},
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
	if !strings.Contains(run, "HYPERDROP_TOKEN='tok'") || !strings.Contains(run, "HYPERDROP_IP='203.0.113.9'") ||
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
	err := newProv(v).Provision(Request{Host: "h", Token: "t", Auth: Auth{Password: "p"}}, func(Event) {})
	se, ok := err.(*ScriptError)
	if !ok || se.Label != "build" || len(se.Tail) == 0 {
		t.Fatalf("err %v", err)
	}
}

func TestExitZeroWithoutDoneFails(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, exitAfter: 1, exitCode: 0, log: []string{"hi"}}
	if err := newProv(v).Provision(Request{Host: "h", Token: "t"}, func(Event) {}); err == nil {
		t.Fatal("want error")
	}
}

func TestDropReconnectsAndResumes(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, perPoll: 1, exitAfter: 4, exitCode: 0,
		failPolls: map[int]bool{2: true}, dialErrs: 0,
		log: []string{"HYPERDROP-STEP:1:docker", "HYPERDROP-STEP:5:run", "HYPERDROP-DONE"}}
	p := newProv(v)
	var events []Event
	err := p.Provision(Request{Host: "h", Token: "t"}, func(e Event) { events = append(events, e) })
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
	var waited time.Duration
	p.Sleep = func(d time.Duration) { waited += d }
	err := p.Provision(Request{Host: "h", Token: "t"}, func(Event) {})
	if !errors.Is(err, ErrWatchLost) {
		t.Fatalf("err = %v, want ErrWatchLost", err)
	}
	if waited < offlineBudget {
		t.Fatalf("gave up after only %v", waited)
	}
}

func TestAttachedRunIsWatchedNotRestarted(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, attached: true, exitAfter: 1, exitCode: 0,
		log: []string{"HYPERDROP-STEP:6:health", "HYPERDROP-DONE"}}
	var events []Event
	err := newProv(v).Provision(Request{Host: "h", Token: "t"}, func(e Event) { events = append(events, e) })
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
		ok     bool
	}{
		"HYPERDROP-POLL:12:running": {12, "running", true},
		"HYPERDROP-POLL:  3:0":      {3, "0", true},
		"HYPERDROP-POLL:4:1":        {4, "1", true},
		"random log line":           {0, "", false},
		"HYPERDROP-POLL:xyz":        {0, "", false},
	} {
		total, status, ok := parsePoll(line)
		if total != want.total || status != want.status || ok != want.ok {
			t.Errorf("parsePoll(%q) = %d %q %v", line, total, status, ok)
		}
	}
}

func TestProvisionPrivateOmitsIP(t *testing.T) {
	if strings.Contains(Command(Request{Host: "192.168.1.53", Token: "t"}), "HYPERDROP_IP") {
		t.Fatal("private host should omit IP")
	}
}

func TestCommandRootRunsDirect(t *testing.T) {
	for _, user := range []string{"", "root"} {
		cmd := Command(Request{Host: "203.0.113.9", Token: "t", User: user})
		if strings.Contains(cmd, "sudo") {
			t.Errorf("user %q: unexpected sudo in %q", user, cmd)
		}
		if !strings.HasPrefix(cmd, "HYPERDROP_TOKEN=") {
			t.Errorf("user %q: command changed shape: %q", user, cmd)
		}
	}
}

func TestCommandNonRootWrapsSudo(t *testing.T) {
	cmd := Command(Request{Host: "203.0.113.9", Token: "t", User: "ubuntu"})
	want := "sudo -n env HYPERDROP_TOKEN='t' HYPERDROP_IP='203.0.113.9' sh " + RemoteScriptPath
	if cmd != want {
		t.Fatalf("cmd = %q, want %q", cmd, want)
	}
}

func TestCommandNonRootQuoting(t *testing.T) {
	cmd := Command(Request{Host: "h", Token: "a'b", User: "deploy"})
	if !strings.HasPrefix(cmd, "sudo -n env ") || !strings.Contains(cmd, `HYPERDROP_TOKEN='a'\''b'`) {
		t.Fatalf("cmd = %q", cmd)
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
	if !strings.Contains(Command(Request{Host: "h", Token: "a'b"}), `HYPERDROP_TOKEN='a'\''b'`) {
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
	err := newProv(v).Provision(Request{Host: "h", Token: "t"}, func(Event) {})
	if err == nil || !strings.Contains(err.Error(), "died immediately") {
		t.Fatalf("err = %v, want immediate-death error", err)
	}
	if v.polls != 0 {
		t.Fatalf("polled %d times after FAILED launch", v.polls)
	}
}
