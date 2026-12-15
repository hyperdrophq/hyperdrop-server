package provision

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

// resetSession scripts Execute answers by substring and records everything.
type resetSession struct {
	// answers maps a command substring to its output lines; first match wins.
	answers []struct {
		substr string
		lines  []string
		exit   int
		err    error
	}
	execs   []string
	uploads map[string][]byte
	// blockOn, when set, makes Execute hang on any command containing it
	// until Close, so a test can cancel while that command is in flight.
	// started fires once such a command begins; closed unblocks it.
	blockOn   string
	started   chan struct{}
	closed    chan struct{}
	startOnce sync.Once
	closeOnce sync.Once
}

func (s *resetSession) Upload(data []byte, p string) error {
	if s.uploads == nil {
		s.uploads = map[string][]byte{}
	}
	s.uploads[p] = data
	return nil
}
func (s *resetSession) Close() {
	s.closeOnce.Do(func() {
		if s.closed != nil {
			close(s.closed)
		}
	})
}
func (s *resetSession) Execute(cmd string, onLine func(string)) (int, error) {
	s.execs = append(s.execs, cmd)
	if s.blockOn != "" && strings.Contains(cmd, s.blockOn) {
		s.startOnce.Do(func() { close(s.started) })
		<-s.closed
		return -1, errors.New("session closed")
	}
	for _, a := range s.answers {
		if strings.Contains(cmd, a.substr) {
			for _, l := range a.lines {
				onLine(l)
			}
			return a.exit, a.err
		}
	}
	return 0, nil
}

func (s *resetSession) answer(substr string, exit int, lines ...string) {
	s.answers = append(s.answers, struct {
		substr string
		lines  []string
		exit   int
		err    error
	}{substr, lines, exit, nil})
}

type resetDialer struct{ s *resetSession }

func (d resetDialer) Connect(host string, port int, user string, auth Auth) (Session, error) {
	return d.s, nil
}

func (s *resetSession) indexOf(t *testing.T, substr string) int {
	t.Helper()
	for i, c := range s.execs {
		if strings.Contains(c, substr) {
			return i
		}
	}
	t.Fatalf("no command containing %q; ran: %v", substr, s.execs)
	return -1
}

// The fixed vector both modules pin: secret bytes 0x01..0x20. The server
// module's TestServerIDDerivationVector asserts the same id, so the two
// derivations cannot drift apart silently.
const (
	testSecretB64 = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
	testServerID  = "9fd50944021c8ecb"
)

func happyResetSession() *resetSession {
	s := &resetSession{}
	s.answer("command -v systemctl", 0, "RESET-SECRET:"+testSecretB64)
	s.answer("reset2fa ", 0, "RESET2FA-DONE")
	s.answer("is-active", 0, "RESET-ACTIVE")
	return s
}

func TestDeriveServerIDVector(t *testing.T) {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	if got := DeriveServerID(secret); got != testServerID {
		t.Fatalf("DeriveServerID = %q, want %q", got, testServerID)
	}
}

func TestReset2FAVerifiesServerIdentity(t *testing.T) {
	s := happyResetSession()
	o := resetOpts()
	o.ExpectServerID = testServerID
	if _, err := Reset2FA(resetDialer{s}, o); err != nil {
		t.Fatalf("matching identity refused: %v", err)
	}
}

func TestReset2FARefusesTheWrongServer(t *testing.T) {
	s := happyResetSession()
	o := resetOpts()
	o.ExpectServerID = "1111111111111111"
	_, err := Reset2FA(resetDialer{s}, o)
	if !errors.Is(err, ErrWrongServer) {
		t.Fatalf("err = %v, want ErrWrongServer", err)
	}
	for _, c := range s.execs {
		if strings.Contains(c, "systemctl stop") {
			t.Fatalf("stopped a server that failed the identity check")
		}
	}
}

func TestReset2FARefusesWhenIdentityUnreadable(t *testing.T) {
	s := &resetSession{}
	s.answer("command -v systemctl", 0)
	o := resetOpts()
	o.ExpectServerID = testServerID
	_, err := Reset2FA(resetDialer{s}, o)
	if err == nil || !strings.Contains(err.Error(), "identity") {
		t.Fatalf("err = %v, want an identity refusal", err)
	}
}

func resetOpts() Reset2FAOptions {
	return Reset2FAOptions{Host: "203.0.113.9", Port: 22, User: "root",
		Auth: Auth{Password: "pw"}, Account: "admin"}
}

func TestReset2FAHappySequence(t *testing.T) {
	s := happyResetSession()
	var steps []string
	o := resetOpts()
	o.OnStep = func(label string) { steps = append(steps, label) }
	res, err := Reset2FA(resetDialer{s}, o)
	if err != nil {
		t.Fatalf("Reset2FA: %v", err)
	}
	if res.AlreadyOff {
		t.Fatalf("reported already-off with a factor present")
	}
	// The subcommand runs between stop and start, and the unit is verified
	// after.
	stop := s.indexOf(t, "systemctl stop hyperdrop")
	reset := s.indexOf(t, "reset2fa ")
	start := s.indexOf(t, "systemctl start hyperdrop")
	verify := s.indexOf(t, "is-active")
	if !(stop < reset && reset < start && start < verify) {
		t.Fatalf("order wrong: %v", s.execs)
	}
	// The exec names the data directory, the server binary and the account.
	line := s.execs[reset]
	for _, want := range []string{"HYPERDROP_DATA=/var/lib/hyperdrop",
		"/usr/local/bin/hyperdrop-server", "reset2fa admin"} {
		if !strings.Contains(line, want) {
			t.Fatalf("exec %q missing %q", line, want)
		}
	}
	if len(s.uploads) != 0 {
		t.Fatalf("uploaded something: %v", s.uploads)
	}
	if len(steps) == 0 {
		t.Fatalf("no step reports")
	}
}

func TestReset2FAAlreadyOff(t *testing.T) {
	s := &resetSession{}
	s.answer("command -v systemctl", 0, "RESET-SECRET:"+testSecretB64)
	s.answer("reset2fa ", 0, "RESET2FA-ALREADY-OFF")
	s.answer("is-active", 0, "RESET-ACTIVE")
	res, err := Reset2FA(resetDialer{s}, resetOpts())
	if err != nil {
		t.Fatalf("Reset2FA: %v", err)
	}
	if !res.AlreadyOff {
		t.Fatalf("factorless account not reported as already off")
	}
	// The unit it stopped is running again.
	s.indexOf(t, "systemctl start hyperdrop")
}

func TestReset2FARefusesUnknownAccount(t *testing.T) {
	s := &resetSession{}
	s.answer("command -v systemctl", 0, "RESET-SECRET:"+testSecretB64)
	s.answer("reset2fa ", 4, "no account bob")
	s.answer("is-active", 0, "RESET-ACTIVE")
	o := resetOpts()
	o.Account = "bob"
	_, err := Reset2FA(resetDialer{s}, o)
	if err == nil || !strings.Contains(err.Error(), "no account") ||
		!strings.Contains(err.Error(), "bob") {
		t.Fatalf("err = %v, want a refusal naming the account", err)
	}
	// The unit comes back: the account was unknown, the box is not.
	if stop, start := s.indexOf(t, "systemctl stop"), s.indexOf(t, "systemctl start"); stop > start {
		t.Fatalf("start did not follow the stop: %v", s.execs)
	}
}

func TestReset2FARefusesNonSystemd(t *testing.T) {
	s := &resetSession{}
	s.answer("command -v systemctl", 0, "RESET-NO-SYSTEMD")
	_, err := Reset2FA(resetDialer{s}, resetOpts())
	if err == nil || !strings.Contains(err.Error(), "systemd") {
		t.Fatalf("err = %v", err)
	}
}

func TestTheNoSystemdRefusalNamesEachDSMsDataFolder(t *testing.T) {
	s := &resetSession{}
	s.answer("command -v systemctl", 0, "RESET-NO-SYSTEMD")
	_, err := Reset2FA(resetDialer{s}, resetOpts())
	if err == nil {
		t.Fatal("no refusal")
	}
	msg := err.Error()
	for _, want := range []string{
		"/var/packages/hyperdrop/shares/<folder>",
		"HyperDrop unless another name was chosen at install",
		"ls /var/packages/hyperdrop/shares",
		"/volume1/@appdata/hyperdrop/data",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("refusal %q does not name %s", msg, want)
		}
	}
	if strings.Contains(msg, "/var/packages/hyperdrop/var/data") {
		t.Errorf("refusal %q names the data folder at /var/packages/hyperdrop/var/data, which DSM 7 does not keep it in", msg)
	}
}

func TestReset2FAUsesSudoForNonRoot(t *testing.T) {
	s := happyResetSession()
	o := resetOpts()
	o.User = "deploy"
	if _, err := Reset2FA(resetDialer{s}, o); err != nil {
		t.Fatalf("Reset2FA: %v", err)
	}
	for _, c := range s.execs {
		if strings.Contains(c, "systemctl stop") && !strings.Contains(c, "sudo -n") {
			t.Fatalf("non-root stop without sudo: %q", c)
		}
		if strings.Contains(c, "reset2fa ") && !strings.Contains(c, "sudo -n") {
			t.Fatalf("non-root reset without sudo: %q", c)
		}
	}
}

func TestReset2FARestartsAfterAFailedWrite(t *testing.T) {
	s := &resetSession{}
	s.answer("command -v systemctl", 0, "RESET-SECRET:"+testSecretB64)
	s.answer("reset2fa ", 1, "permission denied")
	s.answer("is-active", 0, "RESET-ACTIVE")
	_, err := Reset2FA(resetDialer{s}, resetOpts())
	if err == nil {
		t.Fatalf("failed reset reported success")
	}
	// The service it stopped must not stay down.
	s.indexOf(t, "systemctl start hyperdrop")
}

func TestReset2FARejectsBadAccountName(t *testing.T) {
	o := resetOpts()
	o.Account = "../escape"
	if _, err := Reset2FA(resetDialer{&resetSession{}}, o); err == nil {
		t.Fatalf("path-shaped account accepted")
	}
}

func TestReset2FAErrsWhenUnitWontComeBack(t *testing.T) {
	s := happyResetSession()
	s.answers = s.answers[:len(s.answers)-1]
	s.answer("is-active", 0, "RESET-NOT-ACTIVE")
	_, err := Reset2FA(resetDialer{s}, resetOpts())
	if err == nil || !errors.Is(err, ErrUnitNotBack) {
		t.Fatalf("err = %v, want ErrUnitNotBack", err)
	}
}
