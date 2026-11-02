package provision

// Two-factor reset over SSH: the escape hatch for an owner who lost both
// their authenticator and their recovery codes. Root on the box already
// trumps 2FA, so this automates exactly what an owner could do by hand, and
// nothing an outsider without SSH credentials could not: stop the service,
// clear the factor, start the service again.
//
// The clearing is the server's own reset2fa subcommand, run over SSH with
// the unit stopped. It never touches the server's API, which is what the
// lockout guards.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// remoteDataDir is where provisioning puts the data volume on every VPS
// install (provision.sh's DATA_DIR; ArchProbeCommand is built on it too).
const remoteDataDir = "/var/lib/hyperdrop"

// remoteBin is where provisioning puts the server binary on every VPS
// install (provision.sh's BIN; ArchProbeCommand is built on it too).
const remoteBin = "/usr/local/bin/hyperdrop-server"

// remoteUnit is the systemd unit provisioning installs.
const remoteUnit = "hyperdrop"

// ErrUnitNotBack: the factor was cleared but the service did not report
// active again within the wait. The data is intact; the operator checks the
// unit.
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

type Reset2FAOptions struct {
	// Ctx ends the reset between its steps and in its wait for the service;
	// a reset that already stopped the service starts it again before
	// answering Ctx.Err(). Nil is context.Background().
	Ctx  context.Context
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

// validAccountName guards the remote command line built from a
// caller-supplied account name, and runs before any connection. The class it
// allows, [A-Za-z0-9._-] with no leading "." or "-", holds no quote, no
// space and no shell metacharacter, so a name that passes reaches the
// server's argv as one word and can be nothing but a name.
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
// preflight (systemd present, the volume's identity), stop the unit, run the
// server's reset2fa subcommand, start the unit, verify it is active.
// A failure after the stop still tries to start the unit again, so the box
// is never left down by a half-run.
func Reset2FA(d Dialer, o Reset2FAOptions) (Reset2FAResult, error) {
	if !validAccountName(o.Account) {
		return Reset2FAResult{}, fmt.Errorf("invalid account name %q", o.Account)
	}
	ctx := orBackground(o.Ctx)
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
	session, err := ConnectContext(ctx, d, o.Host, o.Port, o.User, o.Auth)
	if err != nil {
		return Reset2FAResult{}, err
	}
	defer session.Close()

	// One round trip answers everything the flow depends on: RTT dominates
	// on a far-away VPS, so questions ride together (as in ArchProbeCommand).
	// Nothing has changed on the box yet, so a cancel or a box that never
	// answers abandons it.
	var pre []string
	if err := preflight(ctx, session, "the reset's first check", func() error {
		var err error
		pre, _, err = run(session, `command -v systemctl >/dev/null 2>&1 || { echo RESET-NO-SYSTEMD; exit 0; }; `+
			asServiceFunction+`test -f `+remoteDataDir+`/secret && echo RESET-SECRET:$(as_svc base64 `+remoteDataDir+`/secret | tr -d "\n") || true`)
		return err
	}); err != nil {
		return Reset2FAResult{}, err
	}
	preOut := strings.Join(pre, "\n")
	if strings.Contains(preOut, "RESET-NO-SYSTEMD") {
		return Reset2FAResult{}, errors.New("this server does not run under systemd, so the reset cannot manage its service. On a Synology, stop the HyperDrop package in Package Center, run `hyperdrop-server reset2fa " + o.Account + "` with HYPERDROP_DATA pointing at the package's data folder (DSM 7: the package's shared folder, /var/packages/hyperdrop/shares/<folder> (HyperDrop unless another name was chosen at install; `ls /var/packages/hyperdrop/shares` shows it); DSM 6: /volume1/@appdata/hyperdrop/data, on the volume the package is installed on), and start it again")
	}
	secretB64 := ""
	for _, l := range pre {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(l), "RESET-SECRET:"); ok {
			secretB64 = rest
		}
	}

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

	if err := ctx.Err(); err != nil {
		return Reset2FAResult{}, err
	}

	// Everything past this point has stopped the service, so every early
	// return owes a best-effort start: a failed reset must not leave the
	// box down on top of the lockout it was trying to fix. A cancel is one
	// such return, so no command before the start is interrupted by it.
	step("stop")
	if lines, exit, err := run(session, "systemctl stop "+remoteUnit); err != nil || exit != 0 {
		return Reset2FAResult{}, remoteFail("stopping the service", lines, exit, err)
	}
	restart := func() { run(session, "systemctl start "+remoteUnit) }
	if err := ctx.Err(); err != nil {
		restart()
		return Reset2FAResult{}, err
	}

	step("edit")
	// The server's own subcommand clears the factor from the rows, as the
	// service account; the unit is stopped so no login is mid-flight while it
	// goes away. The data directory is named because the server's default is
	// a container path.
	lines, exit, err := run(session, asServiceFunction+"as_svc env HYPERDROP_DATA="+remoteDataDir+" "+remoteBin+" reset2fa "+o.Account)
	switch {
	case err != nil:
		restart()
		return Reset2FAResult{}, fmt.Errorf("resetting the factor: %w", err)
	case exit == 4:
		restart()
		return Reset2FAResult{}, fmt.Errorf("no account %q on this server", o.Account)
	case exit != 0:
		restart()
		return Reset2FAResult{}, remoteFail("resetting the factor", lines, exit, nil)
	}
	already := slices.Contains(lines, "RESET2FA-ALREADY-OFF")

	step("start")
	if lines, exit, err := run(session, "systemctl start "+remoteUnit); err != nil || exit != 0 {
		return Reset2FAResult{}, remoteFail("starting the service", lines, exit, err)
	}

	step("verify")
	var verifyLines []string
	if err := runCtx(ctx, session, func() error {
		var err error
		verifyLines, _, err = run(session, `for i in 1 2 3 4 5 6 7 8 9 10; do systemctl is-active --quiet `+remoteUnit+` && { echo RESET-ACTIVE; exit 0; }; sleep 1; done; echo RESET-NOT-ACTIVE`)
		return err
	}); err != nil {
		return Reset2FAResult{}, err
	}
	if !strings.Contains(strings.Join(verifyLines, "\n"), "RESET-ACTIVE") {
		return Reset2FAResult{}, ErrUnitNotBack
	}
	return Reset2FAResult{AlreadyOff: already}, nil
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
