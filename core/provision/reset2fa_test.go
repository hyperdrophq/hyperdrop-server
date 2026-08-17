package provision

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestStripTwoFactorRemovesOnlyThatKey(t *testing.T) {
	in := []byte(`{"username":"admin","passwordHash":"$2a$x","role":"admin",` +
		`"twoFactor":{"secret":"S","recoveryCodes":["a","b"]},"tokens":[{"id":"t1"}]}`)
	out, had, err := StripTwoFactor(in)
	if err != nil || !had {
		t.Fatalf("StripTwoFactor: had=%v err=%v", had, err)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("output not JSON: %v", err)
	}
	if _, still := m["twoFactor"]; still {
		t.Fatalf("twoFactor survived: %s", out)
	}
	for _, k := range []string{"username", "passwordHash", "role", "tokens"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("field %q lost: %s", k, out)
		}
	}
}

func TestStripTwoFactorAlreadyOff(t *testing.T) {
	in := []byte(`{"username":"admin","role":"admin"}`)
	_, had, err := StripTwoFactor(in)
	if err != nil || had {
		t.Fatalf("had=%v err=%v, want had=false", had, err)
	}
}

func TestStripTwoFactorRejectsGarbage(t *testing.T) {
	if _, _, err := StripTwoFactor([]byte("not json at all")); err == nil {
		t.Fatalf("garbage accepted")
	}
}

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
}

func (s *resetSession) Upload(data []byte, p string) error {
	if s.uploads == nil {
		s.uploads = map[string][]byte{}
	}
	s.uploads[p] = data
	return nil
}
func (s *resetSession) Close() {}
func (s *resetSession) Execute(cmd string, onLine func(string)) (int, error) {
	s.execs = append(s.execs, cmd)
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

const testUserJSON = `{"username":"admin","passwordHash":"$2a$x",` +
	`"twoFactor":{"secret":"S"},"tokens":[]}`

// The fixed vector both modules pin: secret bytes 0x01..0x20. The server
// module's TestServerIDDerivationVector asserts the same id, so the two
// derivations cannot drift apart silently.
const (
	testSecretB64 = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
	testServerID  = "9fd50944021c8ecb"
)

func happyResetSession() *resetSession {
	s := &resetSession{}
	s.answer("command -v systemctl", 0, "RESET-ACCOUNT", "RESET-OWNER:0:0",
		"RESET-SECRET:"+testSecretB64)
	s.answer("cat ", 0, testUserJSON)
	s.answer("READY", 0, "READY") // staging-dir preflight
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
	s.answer("command -v systemctl", 0, "RESET-ACCOUNT", "RESET-OWNER:0:0")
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
	// The write lands between stop and start, and the unit is verified after.
	stop := s.indexOf(t, "systemctl stop hyperdrop")
	install := s.indexOf(t, "install -o 0 -g 0 -m 600")
	start := s.indexOf(t, "systemctl start hyperdrop")
	verify := s.indexOf(t, "is-active")
	if !(stop < install && install < start && start < verify) {
		t.Fatalf("order wrong: %v", s.execs)
	}
	// The uploaded record lost its factor and nothing else.
	var uploaded []byte
	for _, data := range s.uploads {
		uploaded = data
	}
	if uploaded == nil || strings.Contains(string(uploaded), "twoFactor") {
		t.Fatalf("uploaded record = %s", uploaded)
	}
	if !strings.Contains(string(uploaded), "passwordHash") {
		t.Fatalf("uploaded record lost fields: %s", uploaded)
	}
	if len(steps) == 0 {
		t.Fatalf("no step reports")
	}
}

func TestReset2FAAlreadyOff(t *testing.T) {
	s := happyResetSession()
	s.answers = nil
	s.answer("command -v systemctl", 0, "RESET-ACCOUNT", "RESET-OWNER:0:0")
	s.answer("cat ", 0, `{"username":"admin","tokens":[]}`)
	s.answer("is-active", 0, "RESET-ACTIVE")
	res, err := Reset2FA(resetDialer{s}, resetOpts())
	if err != nil {
		t.Fatalf("Reset2FA: %v", err)
	}
	if !res.AlreadyOff {
		t.Fatalf("factorless account not reported as already off")
	}
	if len(s.uploads) != 0 {
		t.Fatalf("uploaded a record with nothing to change")
	}
	// The unit it stopped is running again.
	s.indexOf(t, "systemctl start hyperdrop")
}

func TestReset2FARefusesUnknownAccount(t *testing.T) {
	s := &resetSession{}
	s.answer("command -v systemctl", 0, "RESET-NO-ACCOUNT")
	_, err := Reset2FA(resetDialer{s}, resetOpts())
	if err == nil || !strings.Contains(err.Error(), "no account") {
		t.Fatalf("err = %v", err)
	}
	for _, c := range s.execs {
		if strings.Contains(c, "systemctl stop") {
			t.Fatalf("stopped the service for an account that does not exist")
		}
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
	}
}

func TestReset2FARestartsAfterAFailedWrite(t *testing.T) {
	s := happyResetSession()
	s.answer("install -o", 1, "permission denied")
	_, err := Reset2FA(resetDialer{s}, resetOpts())
	if err == nil {
		t.Fatalf("failed install reported success")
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
