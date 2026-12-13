package provision

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

const rescuePassword = "kettle-orbit-7"

// rescueSession scripts a box running server version (empty: none
// installed) whose accounts subcommand prints accounts and whose admins
// --standing prints admins. The edit, the stop and the verify succeed.
// Answers match by substring, first match wins, so the edit's marker comes
// before the list commands its script also names.
func rescueSession(version string, accounts, admins []string) *resetSession {
	s := &resetSession{}
	pre := []string{"RESCUE-SECRET:" + testSecretB64}
	if version != "" {
		pre = append(pre, "RESCUE-VERSION:"+version)
	}
	s.answer("command -v systemctl", 0, pre...)
	s.answer("mktemp -d /tmp/hyperdrop-rescue.", 0, "/tmp/hyperdrop-rescue.Ab12Cd")
	s.answer("trap cleanup EXIT", 0, "RESCUE-PASSWORD-SET", "RESET2FA-DONE", "RESCUE-DONE")
	s.answer(" accounts", 0, accounts...)
	s.answer(" admins --standing", 0, admins...)
	s.answer("is-active", 0, "RESET-ACTIVE")
	return s
}

var newAccounts = []string{
	"alice\tadmin\tactive\ton",
	"bob\tuser\tsuspended\toff",
	"carol\tuser\texpired\ton",
}

func rescueTarget() RescueTarget {
	return RescueTarget{Host: "203.0.113.9", Port: 22, User: "root", Auth: Auth{Password: "ssh-pw"}}
}

func rescueOpts(account string) RescueOptions {
	return RescueOptions{RescueTarget: rescueTarget(), Account: account, NewPassword: rescuePassword, ClearTwoFactor: true}
}

// sent reports whether any command the session ran contains substr.
func (s *resetSession) sent(substr string) bool {
	for _, c := range s.execs {
		if strings.Contains(c, substr) {
			return true
		}
	}
	return false
}

func TestListAccountsReadsEveryAccountFromAccountRescueSince(t *testing.T) {
	for _, version := range []string{"1.6.3", "1.7.0"} {
		s := rescueSession(version, newAccounts, nil)
		list, err := ListAccounts(resetDialer{s}, rescueTarget())
		if err != nil {
			t.Fatalf("%s: %v", version, err)
		}
		if list.AdminsOnly || list.Version != version || list.ServerID != testServerID || len(list.Accounts) != 3 {
			t.Fatalf("%s: list = %+v", version, list)
		}
		if b, _ := list.Find("bob"); b != (RescueAccountInfo{Name: "bob", Role: "user", Standing: "suspended", TwoFactor: "off"}) {
			t.Fatalf("%s: bob = %+v", version, b)
		}
		if s.sent("admins") || s.sent("systemctl stop") {
			t.Fatalf("%s: ran %v", version, s.execs)
		}
	}
}

func TestListAccountsBelowAccountRescueSinceListsAdminsOnly(t *testing.T) {
	cases := map[string]struct {
		lines []string
		want  []RescueAccountInfo
	}{
		"1.4.0": {[]string{"alice\tactive", "dave\tsuspended"}, []RescueAccountInfo{
			{Name: "alice", Role: "admin", Standing: "active"}, {Name: "dave", Role: "admin", Standing: "suspended"}}},
		// 1.0.0 ignores --standing and prints names alone.
		"1.0.0": {[]string{"alice", "admins: some warning on stderr"}, []RescueAccountInfo{
			{Name: "alice", Role: "admin", Standing: "unknown"}}},
		"1.6.2": {[]string{"alice\texpired"}, []RescueAccountInfo{{Name: "alice", Role: "admin", Standing: "expired"}}},
	}
	for version, c := range cases {
		s := rescueSession(version, nil, c.lines)
		list, err := ListAccounts(resetDialer{s}, rescueTarget())
		if err != nil {
			t.Fatalf("%s: %v", version, err)
		}
		if !list.AdminsOnly || len(list.Accounts) != len(c.want) {
			t.Fatalf("%s: list = %+v", version, list)
		}
		for i := range c.want {
			if list.Accounts[i] != c.want[i] {
				t.Fatalf("%s: account %d = %+v, want %+v", version, i, list.Accounts[i], c.want[i])
			}
		}
		// Neither new subcommand ever reaches a binary that would serve on it.
		if s.sent(" accounts") || s.sent("setpassword") {
			t.Fatalf("%s: sent a 1.6.3 subcommand: %v", version, s.execs)
		}
	}
	if !strings.Contains(AdminsOnlyText("1.4.0"), "This server (1.4.0) lists administrators only. Update it to 1.6.3") {
		t.Fatalf("AdminsOnlyText = %q", AdminsOnlyText("1.4.0"))
	}
}

// A version that cannot be read, none at all, or another major is refused
// before any subcommand is sent.
func TestListAccountsRefusesAnUnknownVersion(t *testing.T) {
	for _, version := range []string{"garbage", "1.6", "4.7.3", "2.0.0", ""} {
		s := rescueSession(version, newAccounts, []string{"alice\tactive"})
		if _, err := ListAccounts(resetDialer{s}, rescueTarget()); err == nil {
			t.Fatalf("%q: accepted", version)
		}
		if s.sent(" accounts") || s.sent(" admins") {
			t.Fatalf("%q: sent a subcommand: %v", version, s.execs)
		}
	}
}

func TestRescueRefusesTheWrongServerBeforeAnythingStops(t *testing.T) {
	s := rescueSession("1.6.3", newAccounts, nil)
	o := rescueOpts("bob")
	o.ExpectServerID = "1111111111111111"
	if _, err := RescueAccount(resetDialer{s}, o); !errors.Is(err, ErrWrongServer) {
		t.Fatalf("err = %v, want ErrWrongServer", err)
	}
	if s.sent("systemctl stop") || len(s.uploads) != 0 || s.sent(" accounts") {
		t.Fatalf("acted on the wrong server: %v %v", s.execs, s.uploads)
	}

	// An identity that cannot be read is refused too.
	s = &resetSession{}
	s.answer("command -v systemctl", 0, "RESCUE-VERSION:1.6.3")
	o.ExpectServerID = testServerID
	if _, err := RescueAccount(resetDialer{s}, o); err == nil || !strings.Contains(err.Error(), "identity") {
		t.Fatalf("err = %v, want an identity refusal", err)
	}
	if s.sent("systemctl stop") || len(s.uploads) != 0 {
		t.Fatalf("acted on an unverified server: %v", s.execs)
	}
	if _, err := ListAccounts(resetDialer{s}, RescueTarget{Host: "h", User: "root", ExpectServerID: testServerID}); err == nil {
		t.Fatal("the list ran on an unverified server")
	}
}

func TestRescueSetsAPasswordAndClearsAFactor(t *testing.T) {
	s := rescueSession("1.6.3", newAccounts, nil)
	var steps []string
	o := rescueOpts("bob")
	o.ExpectServerID = testServerID
	o.OnStep = func(l string) { steps = append(steps, l) }
	res, err := RescueAccount(resetDialer{s}, o)
	if err != nil {
		t.Fatalf("RescueAccount: %v", err)
	}
	if !res.PasswordSet || !res.TwoFactorCleared || res.AdminsOnly || res.Version != "1.6.3" || res.Account.Role != "user" {
		t.Fatalf("result = %+v", res)
	}
	if strings.Join(steps, ",") != "connect,check,stop,edit,start,verify" {
		t.Fatalf("steps = %v", steps)
	}
	upload := s.indexOf(t, "mktemp -d /tmp/hyperdrop-rescue.")
	stop := s.indexOf(t, "systemctl stop hyperdrop")
	edit := s.indexOf(t, "trap cleanup EXIT")
	start := s.indexOf(t, "systemctl start hyperdrop")
	verify := s.indexOf(t, "echo RESET-NOT-ACTIVE")
	if !(upload < stop && stop < edit && edit < start && start < verify) {
		t.Fatalf("order wrong: %v", s.execs)
	}
	// The password travels as an uploaded file inside the private directory,
	// never in a command.
	if got := string(s.uploads["/tmp/hyperdrop-rescue.Ab12Cd/password"]); got != rescuePassword {
		t.Fatalf("uploads = %v", s.uploads)
	}
	for _, c := range s.execs {
		if strings.Contains(c, rescuePassword) {
			t.Fatalf("a command carries the password: %q", c)
		}
	}
	// One stop: the password and the factor change in the same edit.
	stops := 0
	for _, c := range s.execs {
		if strings.Contains(c, "systemctl stop") {
			stops++
		}
	}
	if stops != 1 {
		t.Fatalf("stopped %d times", stops)
	}
	script := s.execs[edit]
	for _, want := range []string{
		"UP=/tmp/hyperdrop-rescue.Ab12Cd",
		// The account is re-checked with the unit stopped, before any change.
		"hyperdrop-server accounts) ||", "grep -qxF bob",
		"as_svc mktemp -d", "umask 077", `< "$UP/password"`,
		`HYPERDROP_PASSWORD_FILE="$sd/seed" /usr/local/bin/hyperdrop-server setpassword bob`,
		"hyperdrop-server reset2fa bob",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("the edit lacks %q:\n%s", want, script)
		}
	}
	if strings.Index(script, "grep -qxF bob") > strings.Index(script, "setpassword") {
		t.Fatalf("the re-check comes after the change:\n%s", script)
	}
	if strings.Contains(script, "resetadmin") {
		t.Fatalf("resetadmin on a 1.6.3 server:\n%s", script)
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(script, "sh -c '"), "'")
	if strings.Contains(inner, "'") {
		t.Fatalf("the edit holds a single quote, which ends sh -c's argument:\n%s", script)
	}
}

// fakeServerBin is a stand-in for the server binary the edit drives: it
// records what it was asked and the password its seed held, and removes the
// seed as the real one does.
const fakeServerBin = `#!/bin/sh
log=$(dirname "$0")/calls
echo "$*" >> "$log"
case "$1" in
version) echo "${FAKE_VERSION:-1.6.3}" ;;
accounts) printf "alice\tadmin\tactive\ton\nbob\tuser\tsuspended\toff\n" ;;
admins) echo alice ;;
setpassword) cat "$HYPERDROP_PASSWORD_FILE" > "$(dirname "$0")/got"; ls -ld "$(dirname "$HYPERDROP_PASSWORD_FILE")" "$HYPERDROP_PASSWORD_FILE" >> "$(dirname "$0")/modes"; rm -f "$HYPERDROP_PASSWORD_FILE"; echo SETPASSWORD-DONE ;;
resetadmin) cat "$HYPERDROP_ADMIN_PASSWORD_FILE" > "$(dirname "$0")/got"; rm -f "$HYPERDROP_ADMIN_PASSWORD_FILE"; echo "admin password reset for $HYPERDROP_ADMIN_USER" ;;
reset2fa) echo RESET2FA-DONE ;;
*) exit 2 ;;
esac
`

// runEdit runs the edit rescueEdit composes, through the same sh -c wrapping
// the rescue uses, against fakeServerBin in a scratch directory, with the
// password uploaded where the rescue uploads it.
func runEdit(t *testing.T, o RescueOptions, adminsOnly bool, env ...string) (out string, exit int, dir string) {
	t.Helper()
	dir = t.TempDir()
	bin := filepath.Join(dir, "hyperdrop-server")
	if err := os.WriteFile(bin, []byte(fakeServerBin), 0o755); err != nil {
		t.Fatal(err)
	}
	upload, err := os.MkdirTemp("/tmp", "hyperdrop-rescue.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(upload) })
	if err := os.WriteFile(filepath.Join(upload, "password"), []byte(o.NewPassword), 0o600); err != nil {
		t.Fatal(err)
	}
	script := rescueEdit(o, "1.6.3", adminsOnly, true, upload)
	script = strings.ReplaceAll(script, remoteBin, bin)
	script = strings.ReplaceAll(script, remoteDataDir, dir)
	cmd := exec.Command("sh", "-c", "sh -c '"+script+"'")
	cmd.Env = append(os.Environ(), env...)
	b, _ := cmd.CombinedOutput()
	if _, err := os.Stat(upload); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the upload directory survived the edit: %v", err)
	}
	return string(b), cmd.ProcessState.ExitCode(), dir
}

// The edit's shell runs: the seed reaches the server byte for byte in a
// private directory, and the upload and the seed directory are gone after.
func TestTheRescueEditRuns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	o := rescueOpts("bob")
	o.NewPassword = "with spaces & $dollar \"quotes\""
	out, exit, dir := runEdit(t, o, false)
	if exit != 0 || !strings.Contains(out, "RESCUE-PASSWORD-SET") || !strings.Contains(out, "RESET2FA-DONE") || !strings.Contains(out, "RESCUE-DONE") {
		t.Fatalf("exit %d:\n%s", exit, out)
	}
	got, err := os.ReadFile(filepath.Join(dir, "got"))
	if err != nil || string(got) != o.NewPassword {
		t.Fatalf("the server read %q, %v", got, err)
	}
	modes, _ := os.ReadFile(filepath.Join(dir, "modes"))
	if !strings.HasPrefix(string(modes), "drwx------") || !strings.Contains(string(modes), "-rw-------") {
		t.Fatalf("the seed was not private:\n%s", modes)
	}
	seedDir := strings.Fields(strings.SplitN(string(modes), "\n", 2)[0])
	if _, err := os.Stat(seedDir[len(seedDir)-1]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the seed directory survived: %v", err)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if string(calls) != "version\naccounts\nsetpassword bob\nreset2fa bob\n" {
		t.Fatalf("calls:\n%s", calls)
	}

	// An account the re-check does not find exits 4 before any change.
	o = rescueOpts("mallory")
	out, exit, dir = runEdit(t, o, false)
	calls, _ = os.ReadFile(filepath.Join(dir, "calls"))
	if exit != 4 || !strings.Contains(out, "RESCUE-NO-ACCOUNT") || string(calls) != "version\naccounts\n" {
		t.Fatalf("exit %d, calls %q:\n%s", exit, calls, out)
	}

	// Below 1.6.3: admins, then resetadmin for a listed administrator.
	o = rescueOpts("alice")
	o.ClearTwoFactor = false
	out, exit, dir = runEdit(t, o, true)
	calls, _ = os.ReadFile(filepath.Join(dir, "calls"))
	got, _ = os.ReadFile(filepath.Join(dir, "got"))
	if exit != 0 || string(calls) != "version\nadmins\nresetadmin\n" || string(got) != o.NewPassword {
		t.Fatalf("exit %d, calls %q, got %q:\n%s", exit, calls, got, out)
	}

	// A binary that rolled back since the read pass is asked nothing more.
	o = rescueOpts("bob")
	out, exit, dir = runEdit(t, o, false, "FAKE_VERSION=1.6.2")
	calls, _ = os.ReadFile(filepath.Join(dir, "calls"))
	if exit != 6 || !strings.Contains(out, "RESCUE-VERSION-CHANGED") || string(calls) != "version\n" {
		t.Fatalf("exit %d, calls %q:\n%s", exit, calls, out)
	}
}

// Below AccountRescueSince an administrator's password is set with
// resetadmin, which creates a name it does not know, so the name is checked
// against admins in the same shell after the stop; neither 1.6.3 subcommand
// is sent.
func TestRescueBelowAccountRescueSinceUsesResetAdmin(t *testing.T) {
	for _, version := range []string{"1.0.0", "1.4.0", "1.6.2"} {
		s := rescueSession(version, nil, []string{"alice\tactive"})
		res, err := RescueAccount(resetDialer{s}, rescueOpts("alice"))
		if err != nil {
			t.Fatalf("%s: %v", version, err)
		}
		if !res.AdminsOnly || !res.PasswordSet {
			t.Fatalf("%s: result = %+v", version, res)
		}
		if s.sent(" accounts") || s.sent("setpassword") {
			t.Fatalf("%s: sent a 1.6.3 subcommand: %v", version, s.execs)
		}
		script := s.execs[s.indexOf(t, "trap cleanup EXIT")]
		recheck := strings.Index(script, "hyperdrop-server admins) ||")
		reset := strings.Index(script, `HYPERDROP_ADMIN_USER=alice HYPERDROP_ADMIN_PASSWORD_FILE="$sd/seed" /usr/local/bin/hyperdrop-server resetadmin`)
		if recheck < 0 || reset < 0 || recheck > reset || !strings.Contains(script, "grep -qxF alice") {
			t.Fatalf("%s: edit:\n%s", version, script)
		}
	}
}

// An older server lets a password be set for its administrators alone: any
// other name is refused before the unit stops, with the update note.
func TestRescueBelowAccountRescueSinceRefusesAPasswordForANonAdmin(t *testing.T) {
	s := rescueSession("1.4.0", nil, []string{"alice\tactive"})
	_, err := RescueAccount(resetDialer{s}, rescueOpts("bob"))
	if !errors.Is(err, ErrAdminsOnly) || !strings.Contains(err.Error(), "Update it to 1.6.3") {
		t.Fatalf("err = %v, want ErrAdminsOnly with the update note", err)
	}
	if s.sent("systemctl stop") || len(s.uploads) != 0 {
		t.Fatalf("acted: %v %v", s.execs, s.uploads)
	}
}

// Turning a factor off alone works for any account an older server holds,
// as the two-factor reset always has: reset2fa never creates an account.
func TestRescueBelowAccountRescueSinceClearsAnyAccountsFactor(t *testing.T) {
	s := rescueSession("1.4.0", nil, []string{"alice\tactive"})
	o := rescueOpts("bob")
	o.NewPassword = ""
	res, err := RescueAccount(resetDialer{s}, o)
	if err != nil {
		t.Fatalf("RescueAccount: %v", err)
	}
	if !res.TwoFactorCleared || len(s.uploads) != 0 || s.sent("mktemp -d /tmp/hyperdrop-rescue.") {
		t.Fatalf("result %+v, uploads %v, ran %v", res, s.uploads, s.execs)
	}
	script := s.execs[s.indexOf(t, "trap cleanup EXIT")]
	if strings.Contains(script, "resetadmin") || strings.Contains(script, "setpassword") || !strings.Contains(script, "reset2fa bob") {
		t.Fatalf("edit:\n%s", script)
	}
}

func TestRescueRefusesAnAccountTheServerLacksBeforeStopping(t *testing.T) {
	s := rescueSession("1.6.3", newAccounts, nil)
	if _, err := RescueAccount(resetDialer{s}, rescueOpts("mallory")); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("err = %v, want ErrNoAccount", err)
	}
	if s.sent("systemctl stop") || len(s.uploads) != 0 {
		t.Fatalf("acted: %v", s.execs)
	}
}

// An account that is gone once the unit stopped is refused, and the unit
// starts again.
func TestRescueRestartsWhenTheRecheckFails(t *testing.T) {
	s := &resetSession{}
	s.answer("command -v systemctl", 0, "RESCUE-SECRET:"+testSecretB64, "RESCUE-VERSION:1.6.3")
	s.answer("mktemp -d /tmp/hyperdrop-rescue.", 0, "/tmp/hyperdrop-rescue.Ab12Cd")
	s.answer("trap cleanup EXIT", 4, "RESCUE-NO-ACCOUNT")
	s.answer(" accounts", 0, newAccounts...)
	if _, err := RescueAccount(resetDialer{s}, rescueOpts("bob")); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("err = %v, want ErrNoAccount", err)
	}
	if s.indexOf(t, "systemctl start hyperdrop") < s.indexOf(t, "trap cleanup EXIT") {
		t.Fatalf("not restarted after the edit: %v", s.execs)
	}
	// The private upload directory is removed even though the edit refused.
	if !s.sent("rm -rf /tmp/hyperdrop-rescue.Ab12Cd") {
		t.Fatalf("the upload directory was left: %v", s.execs)
	}
}

// The server's refusal of the password is answered with its code, the unit
// restarts, and nothing the box printed carries the password into the error.
func TestRescueReportsTheServersPasswordRefusal(t *testing.T) {
	s := &resetSession{}
	s.answer("command -v systemctl", 0, "RESCUE-SECRET:"+testSecretB64, "RESCUE-VERSION:1.6.3")
	s.answer("mktemp -d /tmp/hyperdrop-rescue.", 0, "/tmp/hyperdrop-rescue.Ab12Cd")
	s.answer("trap cleanup EXIT", 5, "setpassword: password-common: this password is too common, choose another")
	s.answer(" accounts", 0, newAccounts...)
	_, err := RescueAccount(resetDialer{s}, rescueOpts("bob"))
	var refused *PasswordRefusedError
	if !errors.As(err, &refused) || refused.Code != "password-common" {
		t.Fatalf("err = %v, want password-common", err)
	}
	if !s.sent("systemctl start hyperdrop") {
		t.Fatalf("not restarted: %v", s.execs)
	}

	s = &resetSession{}
	s.answer("command -v systemctl", 0, "RESCUE-SECRET:"+testSecretB64, "RESCUE-VERSION:1.6.3")
	s.answer("mktemp -d /tmp/hyperdrop-rescue.", 0, "/tmp/hyperdrop-rescue.Ab12Cd")
	s.answer("trap cleanup EXIT", 1, "something echoed "+rescuePassword)
	s.answer(" accounts", 0, newAccounts...)
	_, err = RescueAccount(resetDialer{s}, rescueOpts("bob"))
	if err == nil || strings.Contains(err.Error(), rescuePassword) || !strings.Contains(err.Error(), "[hidden]") {
		t.Fatalf("err = %v, want the password hidden", err)
	}
}

func TestRescueChecksItsRequestBeforeDialling(t *testing.T) {
	for name, o := range map[string]RescueOptions{
		"nothing chosen":     {RescueTarget: rescueTarget(), Account: "bob"},
		"a short password":   {RescueTarget: rescueTarget(), Account: "bob", NewPassword: "short1"},
		"a long password":    {RescueTarget: rescueTarget(), Account: "bob", NewPassword: strings.Repeat("x", 73)},
		"a bad account name": {RescueTarget: rescueTarget(), Account: "bob;reboot", ClearTwoFactor: true},
	} {
		s := rescueSession("1.6.3", newAccounts, nil)
		if _, err := RescueAccount(resetDialer{s}, o); err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if len(s.execs) != 0 {
			t.Fatalf("%s: dialled and ran %v", name, s.execs)
		}
	}
	var refused *PasswordRefusedError
	if err := CheckRescuePassword("short1"); !errors.As(err, &refused) || refused.Code != "password-too-short" {
		t.Fatalf("CheckRescuePassword = %v", err)
	}
}

func TestRescueStopFailureChangesNothing(t *testing.T) {
	s := rescueSession("1.6.3", newAccounts, nil)
	s.answers = append([]struct {
		substr string
		lines  []string
		exit   int
		err    error
	}{{"systemctl stop", []string{"Failed to stop"}, 1, nil}}, s.answers...)
	if _, err := RescueAccount(resetDialer{s}, rescueOpts("bob")); err == nil || !strings.Contains(err.Error(), "stopping") {
		t.Fatalf("err = %v", err)
	}
	if s.sent("trap cleanup EXIT") {
		t.Fatalf("edited after a failed stop: %v", s.execs)
	}
}

func TestRescueUnitNotBack(t *testing.T) {
	s := rescueSession("1.6.3", newAccounts, nil)
	s.answers = append([]struct {
		substr string
		lines  []string
		exit   int
		err    error
	}{{"echo RESET-NOT-ACTIVE", []string{"RESET-NOT-ACTIVE"}, 0, nil}}, s.answers...)
	res, err := RescueAccount(resetDialer{s}, rescueOpts("bob"))
	if !errors.Is(err, ErrUnitNotBack) || !res.PasswordSet {
		t.Fatalf("err = %v, res = %+v, want ErrUnitNotBack with the change saved", err, res)
	}
}

// A cancel after the stop starts the unit again.
func TestRescueCancelAfterStopRestarts(t *testing.T) {
	s := rescueSession("1.6.3", newAccounts, nil)
	ctx, cancel := context.WithCancel(context.Background())
	o := rescueOpts("bob")
	o.Ctx = ctx
	o.OnStep = func(l string) {
		if l == "stop" {
			cancel()
		}
	}
	if _, err := RescueAccount(resetDialer{s}, o); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if !s.sent("systemctl start hyperdrop") || s.sent("trap cleanup EXIT") {
		t.Fatalf("ran %v", s.execs)
	}
}

// The edit checks, with the unit stopped and before any subcommand, that the
// binary still answers the version the read pass found and that no update
// runs: a rollback between the two would leave a binary that serves on
// accounts or setpassword. Either is refused with the unit started again.
func TestTheEditRefusesAChangedVersionOrARunningUpdate(t *testing.T) {
	for code, marker := range map[int]string{6: "RESCUE-VERSION-CHANGED", 7: "RESCUE-UPDATING"} {
		s := rescueSession("1.6.3", newAccounts, nil)
		s.answers = append([]struct {
			substr string
			lines  []string
			exit   int
			err    error
		}{{"trap cleanup EXIT", []string{marker}, code, nil}}, s.answers...)
		res, err := RescueAccount(resetDialer{s}, rescueOpts("bob"))
		want := ErrVersionChanged
		if code == 7 {
			want = ErrUpdating
		}
		if !errors.Is(err, want) || res.PasswordSet {
			t.Fatalf("exit %d: err = %v, res %+v", code, err, res)
		}
		if s.indexOf(t, "systemctl start hyperdrop") < s.indexOf(t, "trap cleanup EXIT") {
			t.Fatalf("exit %d: not restarted: %v", code, s.execs)
		}
	}
	script := rescueEdit(rescueOpts("bob"), "1.6.3", false, true, "/tmp/hyperdrop-rescue.Ab12Cd")
	version := strings.Index(script, `"$(`+remoteBin+` version 2>/dev/null)" = "1.6.3"`)
	updating := strings.Index(script, "systemctl show -p ActiveState hyperdrop-update.service")
	first := strings.Index(script, remoteBin+" accounts")
	if version < 0 || updating < 0 || version > first || updating > first {
		t.Fatalf("the checks do not come first:\n%s", script)
	}
}

// An update running when the rescue reads the box is refused before
// anything uploads or stops.
func TestARescueRefusesWhileAnUpdateRuns(t *testing.T) {
	s := &resetSession{}
	s.answer("command -v systemctl", 0, "RESCUE-SECRET:"+testSecretB64, "RESCUE-VERSION:1.6.3", "RESCUE-UPDATING")
	s.answer(" accounts", 0, newAccounts...)
	if _, err := RescueAccount(resetDialer{s}, rescueOpts("bob")); !errors.Is(err, ErrUpdating) {
		t.Fatalf("err = %v, want ErrUpdating", err)
	}
	if s.sent("systemctl stop") || len(s.uploads) != 0 {
		t.Fatalf("acted during an update: %v", s.execs)
	}
	if pre := s.execs[s.indexOf(t, "command -v systemctl")]; !strings.Contains(pre, "systemctl show -p ActiveState hyperdrop-update.service") {
		t.Fatalf("the read pass does not ask: %q", pre)
	}
}

// A name the commands cannot carry (a leading "." or "-") is not listed,
// but counted, so the window can say some accounts are not offered.
func TestAccountsTheCommandsCannotNameAreCounted(t *testing.T) {
	s := rescueSession("1.6.3", append([]string{"-dash\tuser\tactive\toff", ".dot\tadmin\tactive\ton", "accounts: a warning on stderr"}, newAccounts...), nil)
	list, err := ListAccounts(resetDialer{s}, rescueTarget())
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Accounts) != 3 || list.Unrescuable != 1+1 {
		t.Fatalf("list = %+v", list)
	}
	s = rescueSession("1.4.0", nil, []string{".dot\tactive", "alice\tactive"})
	if list, _ = ListAccounts(resetDialer{s}, rescueTarget()); len(list.Accounts) != 1 || list.Unrescuable != 1 {
		t.Fatalf("list = %+v", list)
	}
	if got := UnrescuableText(2); got != "2 accounts can't be rescued here (their names start with . or -); reset them in HyperDrop as an administrator." {
		t.Fatalf("text %q", got)
	}
	if got := UnrescuableText(1); !strings.HasPrefix(got, "1 account can't") {
		t.Fatalf("text %q", got)
	}
}

// The read pass removes what a dropped run left behind: the login's upload
// directories and the service account's seed directories, past their
// minutes of use.
func TestTheReadPassRemovesStaleSecretDirectories(t *testing.T) {
	s := rescueSession("1.6.3", newAccounts, nil)
	if _, err := ListAccounts(resetDialer{s}, rescueTarget()); err != nil {
		t.Fatal(err)
	}
	login := s.execs[s.indexOf(t, `-name "hyperdrop-rescue.*"`)]
	if !strings.HasPrefix(login, "sh -c '") || !strings.Contains(login, `-user "$(id -u)"`) || !strings.Contains(login, "-mmin +2") {
		t.Fatalf("the login's sweep: %q", login)
	}
	seeds := s.execs[s.indexOf(t, `-name "hyperdrop-seed.*"`)]
	if !strings.Contains(seeds, "as_svc find /tmp") || !strings.Contains(seeds, "-mmin +2") {
		t.Fatalf("the service account's sweep: %q", seeds)
	}
}

// A start that fails after the change says the change is saved.
func TestAStartFailureAfterTheChangeSaysItIsSaved(t *testing.T) {
	s := rescueSession("1.6.3", newAccounts, nil)
	s.answers = append([]struct {
		substr string
		lines  []string
		exit   int
		err    error
	}{{"systemctl start", []string{"Job failed"}, 1, nil}}, s.answers...)
	res, err := RescueAccount(resetDialer{s}, rescueOpts("bob"))
	if err == nil || !strings.Contains(err.Error(), "change is saved") || !res.PasswordSet || !res.TwoFactorCleared {
		t.Fatalf("err = %v, res = %+v", err, res)
	}
}

// A hang-up while the edit runs still removes the upload and the seed.
func TestTheEditCleansUpOnAHangUp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGPIPE} {
		t.Run(sig.String(), func(t *testing.T) { editCleansUpOn(t, sig) })
	}
}

// editCleansUpOn sends sig to the edit while setpassword runs and requires
// the upload and the seed to be gone.
func editCleansUpOn(t *testing.T, sig syscall.Signal) {
	// A shell started with a signal ignored cannot trap it, which is what a
	// run under nohup hands down.
	if signal.Ignored(sig) {
		t.Skipf("%v is ignored in this test run, so no child shell can trap it", sig)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "hyperdrop-server")
	slow := `#!/bin/sh
case "$1" in
version) echo 1.6.3 ;;
accounts) printf "bob\tuser\tactive\toff\n" ;;
setpassword) dirname "$HYPERDROP_PASSWORD_FILE" > "$(dirname "$0")/seeddir"; touch "$(dirname "$0")/started"
  while [ ! -e "$(dirname "$0")/release" ]; do sleep 0.02; done ;;
esac
`
	if err := os.WriteFile(bin, []byte(slow), 0o755); err != nil {
		t.Fatal(err)
	}
	upload, err := os.MkdirTemp("/tmp", "hyperdrop-rescue.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(upload) })
	os.WriteFile(filepath.Join(upload, "password"), []byte(rescuePassword), 0o600)
	o := rescueOpts("bob")
	o.ClearTwoFactor = false
	script := strings.ReplaceAll(strings.ReplaceAll(rescueEdit(o, "1.6.3", false, true, upload), remoteBin, bin), remoteDataDir, dir)
	cmd := exec.Command("sh", "-c", script)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// setpassword holds until the signal is pending, so the edit cannot finish
	// first. The shell runs its trap when that foreground command returns.
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			cmd.Process.Kill()
			cmd.Wait()
			t.Fatal("setpassword never started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "release"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	if cmd.ProcessState.ExitCode() == 0 {
		t.Fatal("the edit went on after a hang-up")
	}
	seedDir, _ := os.ReadFile(filepath.Join(dir, "seeddir"))
	for _, p := range []string{upload, strings.TrimSpace(string(seedDir))} {
		if p == "" {
			t.Fatal("the seed directory was never named")
		}
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s survived the hang-up: %v", p, err)
		}
	}
}

// fakeSystemctl puts a systemctl on PATH that answers the updater's state
// as state and answers every other question as a stopped unit.
func fakeSystemctl(t *testing.T, state string) string {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\ncase \"$*\" in\n*\"show -p ActiveState " + updateUnit + "\"*) echo ActiveState=" + state + " ;;\n*is-active*) exit 3 ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return "PATH=" + dir + ":" + os.Getenv("PATH")
}

// The updater is a oneshot unit, which reads "activating" for as long as it
// runs: both the read pass and the edit see that, through a real shell.
func TestARunningOneshotUpdaterIsSeen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	for state, want := range map[string]bool{"activating": true, "inactive": false, "failed": false} {
		cmd := exec.Command("sh", "-c", readPassCommand())
		cmd.Env = append(os.Environ(), fakeSystemctl(t, state))
		out, _ := cmd.CombinedOutput()
		if got := strings.Contains(string(out), "RESCUE-UPDATING"); got != want {
			t.Fatalf("read pass, updater %s: updating = %v:\n%s", state, got, out)
		}

		o := rescueOpts("bob")
		out2, exit, dir := runEdit(t, o, false, fakeSystemctl(t, state))
		calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
		if want && (exit != 7 || !strings.Contains(out2, "RESCUE-UPDATING") || len(calls) != 0) {
			t.Fatalf("edit, updater %s: exit %d, calls %q:\n%s", state, exit, calls, out2)
		}
		if !want && exit != 0 {
			t.Fatalf("edit, updater %s: exit %d:\n%s", state, exit, out2)
		}
	}
}

// The login's sweep is bounded and cancellable like every other question.
func TestTheSweepEndsOnACancel(t *testing.T) {
	s := rescueSession("1.6.3", newAccounts, nil)
	s.blockOn = `-name "hyperdrop-rescue.*"`
	s.started, s.closed = make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-s.started; cancel() }()
	o := rescueTarget()
	o.Ctx = ctx
	if _, err := ListAccounts(resetDialer{s}, o); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}
