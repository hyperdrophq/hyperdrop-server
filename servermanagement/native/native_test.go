package native

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/core/compatwindow"
	"hyperdrop/core/provision"
	"hyperdrop/servermanagement/flow"
)

func TestSSHKeysListsPrivateKeysOnly(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	dir := filepath.Join(a.Home, ".ssh")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "id_ed25519"), []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "id_ed25519.pub"), []byte("ssh-ed25519 AAAA"), 0o644)
	os.WriteFile(filepath.Join(dir, "config"), []byte("Host *\n"), 0o644)
	got := a.SSHKeys(context.Background())
	if len(got) != 1 || !strings.HasSuffix(got[0], "id_ed25519") {
		t.Fatalf("got %v", got)
	}
}

func TestCheckReportsUnameAndSudo(t *testing.T) {
	d := &dialer{s: &session{}}
	a := withDialer(t, d)
	got, err := a.Check(context.Background(), flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: "deploy", Auth: "agent"})
	if err != nil || got.Uname != "Linux 6.1.0" || got.Sudo != "ok" {
		t.Fatalf("got %+v, %v", got, err)
	}
	if d.dials[0] != "deploy@203.0.113.9:22" || !d.auths[0].Agent {
		t.Fatalf("dialed %v with %+v", d.dials, d.auths)
	}
}

func TestCheckRefusesAUserWithoutPasswordlessSudo(t *testing.T) {
	a := withDialer(t, &dialer{s: &session{sudoExit: 1}})
	_, err := a.Check(context.Background(), flow.ConnectForm{Host: "h", Port: 22, User: "deploy", Auth: "agent"})
	if err == nil || !strings.Contains(err.Error(), "NOPASSWD") {
		t.Fatalf("err = %v", err)
	}
}

func TestARefusedLoginIsTheSSHAuthCode(t *testing.T) {
	a := withDialer(t, &dialer{err: provision.ErrAuth})
	_, err := a.Check(context.Background(), flow.ConnectForm{Host: "h", Port: 22, User: "root", Auth: "password", Password: "x"})
	var ce *flow.CodedError
	if !errors.As(err, &ce) || ce.Code != "ssh-auth" {
		t.Fatalf("err = %#v", err)
	}
}

func TestAPinnedKeyMismatchIsTheHostKeyMismatchCode(t *testing.T) {
	cause := fmt.Errorf("ssh: handshake failed: %w", fmt.Errorf("pin: %w", provision.ErrHostKeyMismatch))
	a := withDialer(t, &dialer{err: cause})
	_, err := a.Check(context.Background(), flow.ConnectForm{Host: "h", Port: 22, User: "root", Auth: "agent", HostKey: "SHA256:abc"})
	var ce *flow.CodedError
	if !errors.As(err, &ce) || ce.Code != "host-key-mismatch" || ce.Message != cause.Error() {
		t.Fatalf("err = %#v", err)
	}
}

func TestAChangedHostKeyIsTheHostKeyChangedCode(t *testing.T) {
	changed := &provision.HostKeyChangedError{Host: "h", Expected: "SHA256:old", Got: "SHA256:new", Path: "/k"}
	a := withDialer(t, &dialer{err: fmt.Errorf("ssh: handshake failed: %w", changed)})
	_, err := a.Check(context.Background(), flow.ConnectForm{Host: "h", Port: 22, User: "root", Auth: "agent"})
	var ce *flow.CodedError
	if !errors.As(err, &ce) || ce.Code != "host-key-changed" || strings.Contains(ce.Message, "SHA256:") {
		t.Fatalf("err = %#v", err)
	}
}

func TestHostKeysLiveInTheConfigDirectory(t *testing.T) {
	d := &dialer{s: &session{}}
	a := withDialer(t, d)
	a.Check(context.Background(), flow.ConnectForm{Host: "h", Port: 22, User: "root", Auth: "agent"})
	if d.learnt == nil || d.learnt.Path != filepath.Join(a.ConfigDir, "known_hosts") {
		t.Fatalf("host keys = %+v", d.learnt)
	}
}

func TestCheckPinsTheHostKeyTheFormNames(t *testing.T) {
	d := &dialer{s: &session{}}
	a := withDialer(t, d)
	a.Check(context.Background(), flow.ConnectForm{Host: "h", Port: 22, User: "root", Auth: "agent", HostKey: "SHA256:abc"})
	if d.learnt == nil || d.learnt.Pin != "SHA256:abc" {
		t.Fatalf("host keys = %+v", d.learnt)
	}
}

func TestAuthExpandsATildeKeyPath(t *testing.T) {
	d := &dialer{s: &session{}}
	a := withDialer(t, d)
	os.MkdirAll(filepath.Join(a.Home, ".ssh"), 0o700)
	os.WriteFile(filepath.Join(a.Home, ".ssh", "k"), []byte("PEM"), 0o600)
	if _, err := a.Check(context.Background(), flow.ConnectForm{Host: "h", Port: 22, User: "root", Auth: "key", KeyPath: "~/.ssh/k"}); err != nil {
		t.Fatal(err)
	}
	if d.auths[0].KeyPEM != "PEM" {
		t.Fatalf("auth = %+v", d.auths[0])
	}
}

func TestJoinCodeDecodesBack(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	code, link, err := a.JoinCode(context.Background(), "https://share.example.com", "admin", "pw")
	if err != nil || !strings.HasPrefix(code, "hdjoin1.") || !strings.HasPrefix(link, "hyperdrop://join?code=") {
		t.Fatalf("code %q link %q err %v", code, link, err)
	}
}

func TestResetAndUninstallNumberTheirSteps(t *testing.T) {
	var steps []flow.Event
	a := withDialer(t, &dialer{err: errors.New("unreachable")})
	a.ResetSecondFactor(context.Background(), flow.ConnectForm{Host: "h", Port: 22, User: "root", Auth: "agent"}, "alice",
		func(e flow.Event) { steps = append(steps, e) })
	if len(steps) == 0 || steps[0].Kind != "step" || steps[0].Label != "connect" || steps[0].N != 1 || steps[0].Of != 5 {
		t.Fatalf("steps = %+v", steps)
	}
}

func TestNewSetsTheDownloadFloorToTheContractVersion(t *testing.T) {
	a := New(t.TempDir(), t.TempDir(), 9)
	if a.Downloads.Floor != compatwindow.Contract {
		t.Fatalf("Floor = %q, want %q", a.Downloads.Floor, compatwindow.Contract)
	}
}

// The flow's context reaches the SSH work: a cancelled run dials nothing.
func TestACancelledRunDialsNothing(t *testing.T) {
	d := &dialer{s: &session{}}
	a := withDialer(t, d)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: "root", Auth: "agent"}
	if err := a.Uninstall(ctx, c, false, func(flow.Event) {}); !errors.Is(err, context.Canceled) {
		t.Errorf("Uninstall = %v", err)
	}
	if _, err := a.ResetSecondFactor(ctx, c, "alice", func(flow.Event) {}); !errors.Is(err, context.Canceled) {
		t.Errorf("ResetSecondFactor = %v", err)
	}
	if len(d.dials) != 0 {
		t.Fatalf("dialed %v", d.dials)
	}
}

// hangingSession hangs every command containing blockOn until it is closed,
// and records that it was.
type hangingSession struct {
	session
	blockOn   string
	started   chan struct{}
	startOnce sync.Once
	closed    chan struct{}
	closeOnce sync.Once
}

func (s *hangingSession) Execute(cmd string, onLine func(string)) (int, error) {
	if strings.Contains(cmd, s.blockOn) {
		s.startOnce.Do(func() { close(s.started) })
		<-s.closed
		return -1, errors.New("session closed")
	}
	return s.session.Execute(cmd, onLine)
}

func (s *hangingSession) Close() { s.closeOnce.Do(func() { close(s.closed) }) }

// hangingDialer hands out one session, or never finishes a dial when s is
// nil, until released.
type hangingDialer struct {
	s       provision.Session
	started chan struct{}
	release chan struct{}
}

func (d *hangingDialer) Connect(string, int, string, provision.Auth) (provision.Session, error) {
	if d.s != nil {
		return d.s, nil
	}
	close(d.started)
	<-d.release
	return nil, errors.New("released")
}

// checkUntilCancelled runs Check through d, cancels once started fires and
// answers Check's error; it fails the test when Check does not return
// promptly after the cancel.
func checkUntilCancelled(t *testing.T, d provision.Dialer, started chan struct{}, user string) error {
	t.Helper()
	a := New(t.TempDir(), t.TempDir(), 9)
	a.Dial = func(*provision.HostKeys) provision.Dialer { return d }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := a.Check(ctx, flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: user, Auth: "agent"})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("Check never reached the blocking step")
	}
	cancel()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("Check did not return after its context was cancelled")
		return nil
	}
}

// A cancelled Check closes its SSH session and returns at once, whichever
// question hangs.
func TestACancelledCheckClosesItsSession(t *testing.T) {
	for _, c := range []struct{ blockOn, user string }{{"uname", "root"}, {provision.SudoCheckCommand, "deploy"}} {
		t.Run(c.blockOn, func(t *testing.T) {
			s := &hangingSession{blockOn: c.blockOn, started: make(chan struct{}), closed: make(chan struct{})}
			err := checkUntilCancelled(t, &hangingDialer{s: s}, s.started, c.user)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("err %v", err)
			}
			select {
			case <-s.closed:
			default:
				t.Fatal("the session was left open")
			}
		})
	}
}

// A Check cancelled while the dial hangs returns at once.
func TestACancelledCheckAbandonsItsDial(t *testing.T) {
	d := &hangingDialer{started: make(chan struct{}), release: make(chan struct{})}
	defer close(d.release)
	if err := checkUntilCancelled(t, d, d.started, "root"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
}

// A box with a server installed answers its log with the check, so support
// can read what the service did even while it is down.
func TestCheckReadsTheServerLogWhenABinaryIsInstalled(t *testing.T) {
	d := &dialer{s: &session{log: []string{"2026/09/30 10:00:00 boot", "2026/09/30 10:00:01 http status=404"}}}
	a := withDialer(t, d)
	got, err := a.Check(context.Background(), flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: "deploy", Auth: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Log != "2026/09/30 10:00:00 boot\n2026/09/30 10:00:01 http status=404\n" {
		t.Fatalf("log %q", got.Log)
	}
	var ran string
	for _, c := range d.s.cmds {
		if strings.Contains(c, "logs --tail") {
			ran = c
		}
	}
	// The installed service keeps its data under /var/lib/hyperdrop; the
	// binary's own default is /data, which would answer an empty log. It
	// reads it as the service account, through sudo for a non-root login.
	if !strings.Contains(ran, "sudo -n "+provision.ServerLogCommand) ||
		!strings.Contains(ran, "as_svc env HYPERDROP_DATA=/var/lib/hyperdrop /usr/local/bin/hyperdrop-server logs --tail 300") {
		t.Fatalf("log command %q", ran)
	}
}
