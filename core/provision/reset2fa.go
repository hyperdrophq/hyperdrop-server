package provision

// Two-factor reset over SSH: the escape hatch for an owner who lost both
// their authenticator and their recovery codes. Root on the box already
// trumps 2FA (the factor is a JSON block in users/<account>.json), so this
// automates exactly what an owner could do by hand, and nothing an outsider
// without SSH credentials could not: stop the service, strip the block,
// start the service again.
//
// The record is edited CLIENT-side (read, parse, delete one key, write
// back), so the flow works against any server version already installed:
// nothing here calls the server's API or depends on a subcommand the
// installed binary may not have.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// remoteDataDir is where provisioning puts the data volume on every VPS
// install (provision.sh's DATA_DIR; ArchProbeCommand relies on it too).
const remoteDataDir = "/var/lib/hyperdrop"

// remoteUnit is the systemd unit provisioning installs.
const remoteUnit = "hyperdrop"

// ErrUnitNotBack: the record was reset but the service did not report active
// again within the wait. The data is intact; the operator checks the unit.
var ErrUnitNotBack = errors.New("the server's service did not come back after the reset. The change is saved; check `systemctl status hyperdrop` on the box")

// ErrWrongServer: the box the SSH credentials opened is not the HyperDrop
// install the caller expected. Refused before anything is touched: resetting
// a look-alike box would report success while the real lockout stands.
var ErrWrongServer = errors.New("this machine holds a different HyperDrop install than the one you are locked out of")

// DeriveServerID computes the server's public identity from its per-volume
// secret: hex(HMAC-SHA256(secret, "hyperdrop-server-id-v1")[:8]). It MUST
// match store.ServerID in the server module; both sides pin the same fixed
// vector in their tests so a drift fails loudly on whichever side moved.
func DeriveServerID(secret []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("hyperdrop-server-id-v1"))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

// StripTwoFactor removes the twoFactor block from one account's JSON record,
// leaving every other field as the server wrote it. had reports whether
// there was a factor to remove.
func StripTwoFactor(userJSON []byte) (out []byte, had bool, err error) {
	var m map[string]any
	if err := json.Unmarshal(userJSON, &m); err != nil {
		return nil, false, fmt.Errorf("this does not look like a HyperDrop account record: %w", err)
	}
	if _, had = m["twoFactor"]; !had {
		return userJSON, false, nil
	}
	delete(m, "twoFactor")
	out, err = json.Marshal(m)
	return out, true, err
}

type Reset2FAOptions struct {
	Host string
	Port int
	// User is the SSH login: root, or a user with passwordless sudo (the
	// same requirement setup has).
	User string
	Auth Auth
	// Account is the HyperDrop account whose factor is removed.
	Account string
	// ExpectServerID, when set, requires the box's derived identity to match
	// before anything is touched (ErrWrongServer otherwise). Empty skips the
	// check: a server this Mac never met has no identity on record.
	ExpectServerID string
	// OnStep (optional) names each phase as it starts: connect, stop, edit,
	// start, verify.
	OnStep func(label string)
}

type Reset2FAResult struct {
	// AlreadyOff: the account had no factor; nothing was changed.
	AlreadyOff bool
}

// validAccountName guards the shell commands and remote paths built from a
// caller-supplied account name. Account names are single path segments on
// the server (users/<name>.json); anything else here is refused.
func validAccountName(name string) bool {
	if name == "" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "-") {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// Reset2FA connects over SSH and removes the account's second factor:
// preflight (systemd present, account exists), stop the unit, rewrite the
// record without its twoFactor block, start the unit, verify it is active.
// A failure after the stop still tries to start the unit again, so the box
// is never left down by a half-run.
func Reset2FA(d Dialer, o Reset2FAOptions) (Reset2FAResult, error) {
	if !validAccountName(o.Account) {
		return Reset2FAResult{}, fmt.Errorf("invalid account name %q", o.Account)
	}
	step := o.OnStep
	if step == nil {
		step = func(string) {}
	}
	run := func(session Session, cmd string) (lines []string, exit int, err error) {
		wrapped := "sh -c '" + cmd + "'"
		if o.User != "root" {
			// -n fails fast if sudo wants a password, exactly like setup's
			// preflight: a prompt would hang a no-PTY exec forever.
			wrapped = "sudo -n " + wrapped
		}
		exit, err = session.Execute(wrapped, func(l string) { lines = append(lines, l) })
		return lines, exit, err
	}

	step("connect")
	session, err := d.Connect(o.Host, o.Port, o.User, o.Auth)
	if err != nil {
		return Reset2FAResult{}, err
	}
	defer session.Close()

	record := remoteDataDir + "/users/" + o.Account + ".json"
	// One round trip answers everything the flow depends on: RTT dominates
	// on a far-away VPS, so questions ride together (the ArchProbeCommand
	// lesson).
	pre, _, err := run(session, `command -v systemctl >/dev/null 2>&1 || { echo RESET-NO-SYSTEMD; exit 0; }; `+
		`test -f `+record+` && echo RESET-ACCOUNT || echo RESET-NO-ACCOUNT; `+
		`stat -c "RESET-OWNER:%u:%g" `+record+` 2>/dev/null || true; `+
		`test -f `+remoteDataDir+`/secret && echo RESET-SECRET:$(base64 `+remoteDataDir+`/secret | tr -d "\n") || true`)
	if err != nil {
		return Reset2FAResult{}, err
	}
	preOut := strings.Join(pre, "\n")
	if strings.Contains(preOut, "RESET-NO-SYSTEMD") {
		return Reset2FAResult{}, errors.New("this server does not run under systemd, so the reset cannot manage its service. On a Synology, stop the HyperDrop package in Package Center, remove the twoFactor block from " + record + " by hand, and start it again")
	}
	if strings.Contains(preOut, "RESET-NO-ACCOUNT") {
		return Reset2FAResult{}, fmt.Errorf("no account %q on this server (checked %s)", o.Account, record)
	}
	owner := "0:0"
	secretB64 := ""
	for _, l := range pre {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(l), "RESET-OWNER:"); ok {
			owner = rest
		}
		if rest, ok := strings.CutPrefix(strings.TrimSpace(l), "RESET-SECRET:"); ok {
			secretB64 = rest
		}
	}
	uid, gid, _ := strings.Cut(owner, ":")

	// The identity gate, BEFORE anything mutates: resetting a look-alike box
	// would report success while the real lockout stands.
	if o.ExpectServerID != "" {
		secret, derr := base64.StdEncoding.DecodeString(secretB64)
		if secretB64 == "" || derr != nil {
			return Reset2FAResult{}, fmt.Errorf("could not read this machine's HyperDrop identity to verify it is %s: refusing to change anything", o.Host)
		}
		if got := DeriveServerID(secret); got != o.ExpectServerID {
			return Reset2FAResult{}, fmt.Errorf("%w: %s reports identity %s, expected %s",
				ErrWrongServer, o.Host, got, o.ExpectServerID)
		}
	}

	// Everything past this point has stopped the service, so every early
	// return owes a best-effort start: a failed reset must not leave the
	// box down on top of the lockout it was trying to fix.
	step("stop")
	if lines, exit, err := run(session, "systemctl stop "+remoteUnit); err != nil || exit != 0 {
		return Reset2FAResult{}, remoteFail("stopping the service", lines, exit, err)
	}
	restart := func() { run(session, "systemctl start "+remoteUnit) }

	step("edit")
	lines, exit, err := run(session, "cat "+record)
	if err != nil || exit != 0 {
		restart()
		return Reset2FAResult{}, remoteFail("reading the account record", lines, exit, err)
	}
	stripped, had, err := StripTwoFactor([]byte(strings.Join(lines, "\n")))
	if err != nil {
		restart()
		return Reset2FAResult{}, err
	}
	if !had {
		restart()
		return Reset2FAResult{AlreadyOff: true}, nil
	}

	if err := prepareRemoteDir(session); err != nil {
		restart()
		return Reset2FAResult{}, err
	}
	staged := RemoteDir + "/users-2fa-reset.json"
	if err := session.Upload(stripped, staged); err != nil {
		restart()
		return Reset2FAResult{}, err
	}
	// install writes atomically enough for a stopped service, and puts the
	// record back under the exact owner and mode the server keeps (0600,
	// like the secret).
	if lines, exit, err := run(session, "install -o "+uid+" -g "+gid+" -m 600 "+staged+" "+record+" && rm -f "+staged); err != nil || exit != 0 {
		restart()
		return Reset2FAResult{}, remoteFail("writing the account record", lines, exit, err)
	}

	step("start")
	if lines, exit, err := run(session, "systemctl start "+remoteUnit); err != nil || exit != 0 {
		return Reset2FAResult{}, remoteFail("starting the service", lines, exit, err)
	}

	step("verify")
	lines, _, err = run(session, `for i in 1 2 3 4 5 6 7 8 9 10; do systemctl is-active --quiet `+remoteUnit+` && { echo RESET-ACTIVE; exit 0; }; sleep 1; done; echo RESET-NOT-ACTIVE`)
	if err != nil {
		return Reset2FAResult{}, err
	}
	if !strings.Contains(strings.Join(lines, "\n"), "RESET-ACTIVE") {
		return Reset2FAResult{}, ErrUnitNotBack
	}
	return Reset2FAResult{}, nil
}

// remoteFail words one failed remote step with the tail the command printed,
// which is usually the actual reason (permission denied, no such unit).
func remoteFail(doing string, lines []string, exit int, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", doing, err)
	}
	tail := ""
	if len(lines) > 0 {
		tail = ": " + strings.Join(lines[max(0, len(lines)-3):], " / ")
	}
	return fmt.Errorf("%s failed (exit %d)%s", doing, exit, tail)
}
