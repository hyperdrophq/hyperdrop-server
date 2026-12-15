package provision

// Account rescue over SSH: set a new password for any account on a box, turn
// its second factor off, or both, for an owner who holds the box but no
// administrator's sign-in. Root on the box already outranks every account,
// so this automates what the owner could do by hand with the server's own
// subcommands, and nothing an outsider without SSH credentials could.
//
// A rescue is two passes. ListAccounts reads the box while the service keeps
// running: its version, its identity and its accounts. RescueAccount then
// reads the same again, stops the unit once, re-checks the account, sets the
// password and clears the factor as asked, and starts the unit.
//
// The new password crosses as a file, never as an argument or in a command
// string: it is uploaded into a fresh 0700 directory the SSH login owns,
// copied by root into a fresh 0700 directory the service account owns, and
// both are removed when the edit ends, whatever its outcome.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"hyperdrop/core/accountrule"
	"hyperdrop/core/releasemanifest"
)

// AccountRescueSince is the first server release whose binary knows the
// accounts and setpassword subcommands. Below it a rescue lists the
// administrators alone (admins --standing), sets a password with resetadmin
// and clears a factor with reset2fa. An older binary reads an argument it
// does not know as "start a server", so the version is always asked first
// and neither subcommand is ever sent to an older one.
const AccountRescueSince = "1.6.3"

// ErrAdminsOnly: the box runs a server older than AccountRescueSince and the
// account is not one of its administrators, the only accounts that server
// lets a password be set for over SSH.
var ErrAdminsOnly = errors.New("this server lists administrators only")

// ErrNoAccount: the box holds no account by the name the rescue was given.
var ErrNoAccount = errors.New("no such account on this server")

// ErrVersionChanged: the server binary answered another version once the
// unit was stopped than the read pass found (an update or its rollback ran
// between the two), so nothing was changed.
var ErrVersionChanged = errors.New("the server changed version while the rescue ran, so nothing was changed; try again")

// ErrUpdating: the box's updater is installing a release, so nothing was
// changed.
var ErrUpdating = errors.New("the server is installing an update, so nothing was changed; try again in a minute")

// updateUnit is the systemd unit provisioning installs to install a staged
// release (provision.sh's UPDATE_SERVICE).
const updateUnit = "hyperdrop-update.service"

// updateRunning is a shell condition true while updateUnit runs. The unit
// is a oneshot without RemainAfterExit, which reads "activating" for as
// long as it runs and never "active", so is-active cannot see it.
const updateRunning = `case "$(systemctl show -p ActiveState ` + updateUnit + ` 2>/dev/null)" in ActiveState=activating|ActiveState=active) true ;; *) false ;; esac`

// staleMinutes is how old a rescue's upload or seed directory must be
// before a later read pass removes it as left behind by a dropped run; a
// run of its own uses one for seconds.
const staleMinutes = "2"

// PasswordRefusedError is a new password the server's rule refuses. Code is
// the API's code for the rule: password-too-short, password-too-long or
// password-common.
type PasswordRefusedError struct {
	Code string
}

func (e *PasswordRefusedError) Error() string {
	switch e.Code {
	case "password-too-short":
		return fmt.Sprintf("the new password is too short: it needs at least %d characters", accountrule.MinPasswordBytes)
	case "password-too-long":
		return fmt.Sprintf("the new password is too long: it can be at most %d bytes", accountrule.MaxPasswordBytes)
	}
	return "the new password is one of the most common passwords: choose another"
}

// RescueTarget names the box and the login a rescue reaches it with.
type RescueTarget struct {
	// Ctx ends the run between its steps; a run that already stopped the
	// service starts it again before answering Ctx.Err(). Nil is
	// context.Background().
	Ctx  context.Context
	Host string
	Port int
	// User is the SSH login: root, or a user with passwordless sudo.
	User string
	Auth Auth
	// ExpectServerID, when set, requires the box's derived identity to match
	// before anything is listed or changed (ErrWrongServer otherwise).
	ExpectServerID string
	// OnStep (optional) names each phase as it starts: connect and check for
	// a list; connect, check, stop, edit, start and verify for a rescue.
	OnStep func(label string)
}

// RescueAccountInfo is one account as the box lists it.
type RescueAccountInfo struct {
	Name string `json:"name"`
	// Role is "admin" or "user".
	Role string `json:"role"`
	// Standing is whether the account can sign in: "active", "suspended",
	// "expired", or "unknown" on a server too old to say.
	Standing string `json:"standing"`
	// TwoFactor is "on" or "off", or "" on a server older than
	// AccountRescueSince, which does not say.
	TwoFactor string `json:"twoFactor,omitempty"`
}

// RescueList is what the read pass found on the box.
type RescueList struct {
	// Version is the installed server's version.
	Version string `json:"serverVersion"`
	// ServerID is the identity derived from the box's volume secret, "" when
	// the box holds no volume yet.
	ServerID string              `json:"serverID,omitempty"`
	Accounts []RescueAccountInfo `json:"accounts"`
	// AdminsOnly: the server is older than AccountRescueSince, so only its
	// administrators are listed and only they can have a password set.
	AdminsOnly bool `json:"adminsOnly,omitempty"`
	// Unrescuable counts the listed accounts whose names no rescue command
	// can carry (a leading "." or "-"), which Accounts leaves out.
	Unrescuable int `json:"unrescuable,omitempty"`
}

// UnrescuableText is the sentence a rescue surface shows for n accounts it
// leaves out of its list.
func UnrescuableText(n int) string {
	what := fmt.Sprintf("%d accounts can't", n)
	if n == 1 {
		what = "1 account can't"
	}
	return what + " be rescued here (their names start with . or -); reset them in HyperDrop as an administrator."
}

// Find answers the listed account named name.
func (l RescueList) Find(name string) (RescueAccountInfo, bool) {
	for _, a := range l.Accounts {
		if a.Name == name {
			return a, true
		}
	}
	return RescueAccountInfo{}, false
}

// AdminsOnlyText is the sentence a rescue surface shows for a server older
// than AccountRescueSince.
func AdminsOnlyText(version string) string {
	return fmt.Sprintf("This server (%s) lists administrators only. Update it to %s to rescue other accounts here, or reset them in HyperDrop signed in as an administrator.",
		version, AccountRescueSince)
}

type RescueOptions struct {
	RescueTarget
	// Account is the account rescued.
	Account string
	// NewPassword, when not empty, is set as the account's password; every
	// device of the account is signed out with it.
	NewPassword string
	// ClearTwoFactor turns the account's second factor off.
	ClearTwoFactor bool
}

type RescueResult struct {
	Account RescueAccountInfo
	// Version is the server version the edit ran against.
	Version string
	// AdminsOnly: the server is older than AccountRescueSince.
	AdminsOnly bool
	// PasswordSet: the new password is in place.
	PasswordSet bool
	// TwoFactorCleared: a second factor was turned off. A rescue that asked
	// for it and finds the factor already off answers false.
	TwoFactorCleared bool
}

// ValidAccountName reports whether name may be named in a rescue's
// commands: letters, digits, ".", "_" and "-", with no leading "." or "-".
func ValidAccountName(name string) bool { return validAccountName(name) }

// CheckRescuePassword is the length rule a new password meets before a
// rescue dials anything; the server also refuses the most common passwords,
// from AccountRescueSince on.
func CheckRescuePassword(pw string) error {
	if code, _ := accountrule.ChosenPasswordRefusal(pw); code != "" {
		return &PasswordRefusedError{Code: code}
	}
	return nil
}

// rescueRunner is one connected rescue: the session and its sudo wrapping.
type rescueRunner struct {
	ctx     context.Context
	session Session
	user    string
	hide    string
}

// run executes cmd through sh -c, under sudo -n for a login other than root,
// and answers its output lines with the secret the run holds hidden.
func (r rescueRunner) run(cmd string) (lines []string, exit int, err error) {
	wrapped := "sh -c '" + cmd + "'"
	if r.user != "root" {
		wrapped = "sudo -n " + wrapped
	}
	exit, err = r.session.Execute(wrapped, func(l string) { lines = append(lines, l) })
	return r.scrub(lines), exit, err
}

// scrub replaces the run's secret in every line.
func (r rescueRunner) scrub(lines []string) []string {
	if r.hide == "" {
		return lines
	}
	for i, l := range lines {
		lines[i] = strings.ReplaceAll(l, r.hide, "[hidden]")
	}
	return lines
}

// ListAccounts connects over SSH and reads the box while its service keeps
// running: systemd, the identity (held to ExpectServerID when set), the
// server's version and its accounts.
func ListAccounts(d Dialer, o RescueTarget) (RescueList, error) {
	ctx := orBackground(o.Ctx)
	step := o.OnStep
	if step == nil {
		step = func(string) {}
	}
	step("connect")
	session, err := ConnectContext(ctx, d, o.Host, o.Port, o.User, o.Auth)
	if err != nil {
		return RescueList{}, err
	}
	defer session.Close()
	step("check")
	return readRescue(rescueRunner{ctx: ctx, session: session, user: o.User}, o)
}

// readRescue is the read pass both ListAccounts and RescueAccount run. It
// changes nothing on the box but what a dropped run left behind: the SSH
// login's upload directories and the service account's seed directories,
// past staleMinutes. A cancel or a box that never answers abandons it.
func readRescue(r rescueRunner, o RescueTarget) (RescueList, error) {
	// The login's own sweep runs as the login, which owns its uploads,
	// through sh whatever the login's shell is.
	if err := preflight(r.ctx, r.session, "the rescue's sweep", func() error {
		_, err := r.session.Execute(`sh -c 'find /tmp -maxdepth 1 -type d -name "hyperdrop-rescue.*" -user "$(id -u)" -mmin +`+staleMinutes+
			` -exec rm -rf {} + 2>/dev/null || true'`, func(string) {})
		return err
	}); err != nil {
		return RescueList{}, err
	}
	var pre []string
	if err := preflight(r.ctx, r.session, "the rescue's first check", func() error {
		var err error
		pre, _, err = r.run(readPassCommand())
		return err
	}); err != nil {
		return RescueList{}, err
	}
	updating := false
	version, secretB64 := "", ""
	for _, l := range pre {
		l = strings.TrimSpace(l)
		if l == "RESCUE-UPDATING" {
			updating = true
		}
		if l == "RESCUE-NO-SYSTEMD" {
			return RescueList{}, errors.New("this server does not run under systemd, so Server Management cannot manage its service. On a Synology, open HyperDrop's page in DSM and use its admin rescue")
		}
		if rest, ok := strings.CutPrefix(l, "RESCUE-VERSION:"); ok {
			version = strings.TrimSpace(rest)
		}
		if rest, ok := strings.CutPrefix(l, "RESCUE-SECRET:"); ok {
			secretB64 = rest
		}
	}
	list := RescueList{Version: version}
	if secretB64 != "" {
		if secret, err := base64.StdEncoding.DecodeString(secretB64); err == nil {
			list.ServerID = DeriveServerID(secret)
		}
	}
	if err := checkIdentity(o.Host, secretB64, o.ExpectServerID); err != nil {
		return RescueList{}, err
	}
	if updating {
		return RescueList{}, ErrUpdating
	}
	if version == "" {
		return RescueList{}, fmt.Errorf("no HyperDrop server is installed at %s on this machine", remoteBin)
	}
	if !releasemanifest.Valid(version) || !strings.HasPrefix(version, "1.") {
		return RescueList{}, fmt.Errorf("this server reports version %q, which this Server Management does not know: refusing to run anything on it. Update Server Management, then try again", version)
	}
	list.AdminsOnly = releasemanifest.Less(version, AccountRescueSince)
	cmd := " accounts"
	if list.AdminsOnly {
		cmd = " admins --standing"
	}
	var lines []string
	var exit int
	if err := preflight(r.ctx, r.session, "the account list", func() error {
		var err error
		lines, exit, err = r.run(asServiceFunction + "as_svc env HYPERDROP_DATA=" + remoteDataDir + " " + remoteBin + cmd)
		return err
	}); err != nil {
		return RescueList{}, err
	}
	if exit != 0 {
		return RescueList{}, remoteFail("listing the accounts", lines, exit, nil)
	}
	list.Accounts, list.Unrescuable = parseRescueAccounts(lines, list.AdminsOnly)
	return list, nil
}

// readPassCommand is the read pass's one question: systemd, a running
// update, the server's version, the service account's sweep of stale seed
// directories, and the volume secret.
func readPassCommand() string {
	return `command -v systemctl >/dev/null 2>&1 || { echo RESCUE-NO-SYSTEMD; exit 0; }; ` +
		`if ` + updateRunning + `; then echo RESCUE-UPDATING; fi; ` +
		`test -x ` + remoteBin + ` && echo RESCUE-VERSION:$(` + remoteBin + ` version 2>/dev/null); ` +
		asServiceFunction + `as_svc find /tmp -maxdepth 1 -type d -name "hyperdrop-seed.*" -user "${SVC_USER:-hyperdrop}" -mmin +` + staleMinutes +
		` -exec rm -rf {} + 2>/dev/null; ` +
		`test -f ` + remoteDataDir + `/secret && echo RESCUE-SECRET:$(as_svc base64 ` + remoteDataDir + `/secret | tr -d "\n") || true`
}

// serverNameRe is the server's own account name rule (metadb.ValidUsername).
var serverNameRe = regexp.MustCompile(`^[a-z0-9._-]{3,32}$`)

// parseRescueAccounts reads the accounts subcommand's lines, or, from a
// server older than AccountRescueSince, admins --standing's (a server that
// ignores the flag prints names alone, whose standing is unknown). A line
// that is not an account (an error the command printed) is skipped; an
// account whose name no rescue command can carry is counted in unrescuable
// instead of listed.
func parseRescueAccounts(lines []string, adminsOnly bool) (out []RescueAccountInfo, unrescuable int) {
	for _, l := range lines {
		f := strings.Split(strings.TrimSpace(l), "\t")
		if !serverNameRe.MatchString(f[0]) || (adminsOnly && len(f) > 2) || (!adminsOnly && len(f) != 4) {
			continue
		}
		if !validAccountName(f[0]) {
			unrescuable++
			continue
		}
		if adminsOnly {
			a := RescueAccountInfo{Name: f[0], Role: "admin", Standing: "unknown"}
			if len(f) == 2 && slices.Contains([]string{"active", "suspended", "expired"}, f[1]) {
				a.Standing = f[1]
			}
			out = append(out, a)
			continue
		}
		if len(f) != 4 || (f[1] != "admin" && f[1] != "user") ||
			!slices.Contains([]string{"active", "suspended", "expired"}, f[2]) || (f[3] != "on" && f[3] != "off") {
			continue
		}
		out = append(out, RescueAccountInfo{Name: f[0], Role: f[1], Standing: f[2], TwoFactor: f[3]})
	}
	return out, unrescuable
}

// checkIdentity holds the box to expect when it is set: the secret must be
// readable and derive to it. Empty expect checks nothing.
func checkIdentity(host, secretB64, expect string) error {
	if expect == "" {
		return nil
	}
	secret, err := base64.StdEncoding.DecodeString(secretB64)
	if secretB64 == "" || err != nil {
		return fmt.Errorf("could not read this machine's HyperDrop identity to verify it is %s: refusing to change anything", host)
	}
	if got := DeriveServerID(secret); got != expect {
		return fmt.Errorf("%w: %s reports identity %s, expected %s", ErrWrongServer, host, got, expect)
	}
	return nil
}

// uploadDirRe is what the login's private upload directory must look like
// before its path is placed in a command.
var uploadDirRe = regexp.MustCompile(`^/tmp/hyperdrop-rescue\.[A-Za-z0-9]+$`)

// RescueAccount connects over SSH and rescues one account: the read pass
// again (the box may have updated since it was listed), the identity, the
// version gate and the account's presence, then the new password's upload,
// one stop of the unit, a re-check of the account with the unit stopped,
// the password and the factor as asked, a start and a check that the unit
// is active. Every failure after the stop starts the unit again, so a
// half-run never leaves the box down.
func RescueAccount(d Dialer, o RescueOptions) (RescueResult, error) {
	if !validAccountName(o.Account) {
		return RescueResult{}, fmt.Errorf("invalid account name %q", o.Account)
	}
	if o.NewPassword == "" && !o.ClearTwoFactor {
		return RescueResult{}, errors.New("choose what to do: set a new password, turn off two-factor, or both")
	}
	if o.NewPassword != "" {
		if err := CheckRescuePassword(o.NewPassword); err != nil {
			return RescueResult{}, err
		}
	}
	ctx := orBackground(o.Ctx)
	step := o.OnStep
	if step == nil {
		step = func(string) {}
	}

	step("connect")
	session, err := ConnectContext(ctx, d, o.Host, o.Port, o.User, o.Auth)
	if err != nil {
		return RescueResult{}, err
	}
	defer session.Close()
	r := rescueRunner{ctx: ctx, session: session, user: o.User, hide: o.NewPassword}

	step("check")
	list, err := readRescue(r, o.RescueTarget)
	if err != nil {
		return RescueResult{}, err
	}
	res := RescueResult{Version: list.Version, AdminsOnly: list.AdminsOnly}
	acct, listed := list.Find(o.Account)
	switch {
	case listed:
		res.Account = acct
	case list.AdminsOnly && o.NewPassword != "":
		return res, fmt.Errorf("%w: %s", ErrAdminsOnly, AdminsOnlyText(list.Version))
	case list.AdminsOnly:
		// A factor alone is cleared on any account an older server holds:
		// reset2fa never creates one, and exits 4 for a name it lacks.
		res.Account = RescueAccountInfo{Name: o.Account, Standing: "unknown"}
	default:
		return res, fmt.Errorf("%w: %q", ErrNoAccount, o.Account)
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}

	upload := ""
	if o.NewPassword != "" {
		if upload, err = uploadSecret(ctx, session, o.NewPassword); err != nil {
			return res, err
		}
		// The edit removes the directory; this covers a run that ends before
		// it, as the login that owns the directory.
		defer session.Execute("rm -rf "+upload, func(string) {})
	}

	// Everything past this point has stopped the service, so every early
	// return owes a best-effort start. A cancel is one such return, so no
	// command before the start is interrupted by it.
	step("stop")
	if lines, exit, err := r.run("systemctl stop " + remoteUnit); err != nil || exit != 0 {
		return res, remoteFail("stopping the service", lines, exit, err)
	}
	restart := func() { r.run("systemctl start " + remoteUnit) }
	if err := ctx.Err(); err != nil {
		restart()
		return res, err
	}

	step("edit")
	lines, exit, err := r.run(rescueEdit(o, list.Version, list.AdminsOnly, listed, upload))
	res.PasswordSet = slices.Contains(lines, "RESCUE-PASSWORD-SET")
	res.TwoFactorCleared = slices.Contains(lines, "RESET2FA-DONE")
	switch {
	case err != nil:
		restart()
		return res, fmt.Errorf("rescuing the account: %w", err)
	case exit == 4:
		restart()
		return res, fmt.Errorf("%w: %q", ErrNoAccount, o.Account)
	case exit == 5:
		restart()
		return res, &PasswordRefusedError{Code: refusalCode(lines)}
	case exit == 6:
		restart()
		return res, ErrVersionChanged
	case exit == 7:
		restart()
		return res, ErrUpdating
	case exit != 0 || !slices.Contains(lines, "RESCUE-DONE"):
		restart()
		failed := remoteFail("rescuing the account", lines, exit, nil)
		if res.PasswordSet {
			return res, fmt.Errorf("the new password is set, but turning off two-factor failed: %w", failed)
		}
		return res, failed
	}

	step("start")
	if lines, exit, err := r.run("systemctl start " + remoteUnit); err != nil || exit != 0 {
		return res, fmt.Errorf("the change is saved, but %w; check `systemctl status hyperdrop` on the box",
			remoteFail("starting the service", lines, exit, err))
	}

	step("verify")
	var verifyLines []string
	if err := runCtx(ctx, session, func() error {
		var err error
		verifyLines, _, err = r.run(`for i in 1 2 3 4 5 6 7 8 9 10; do systemctl is-active --quiet ` + remoteUnit + ` && { echo RESET-ACTIVE; exit 0; }; sleep 1; done; echo RESET-NOT-ACTIVE`)
		return err
	}); err != nil {
		return res, err
	}
	if !strings.Contains(strings.Join(verifyLines, "\n"), "RESET-ACTIVE") {
		return res, ErrUnitNotBack
	}
	return res, nil
}

// uploadSecret puts secret on the box in a fresh directory only the SSH
// login can enter (mktemp -d makes it 0700) and answers the directory. The
// upload itself creates its file 0600.
func uploadSecret(ctx context.Context, session Session, secret string) (string, error) {
	dir := ""
	if _, err := ExecuteContext(ctx, session, "the upload directory", "umask 077; mktemp -d /tmp/hyperdrop-rescue.XXXXXX", func(l string) {
		if dir == "" {
			dir = strings.TrimSpace(l)
		}
	}); err != nil {
		return "", err
	}
	if !uploadDirRe.MatchString(dir) {
		return "", errors.New("could not make a private directory for the new password on the box")
	}
	if err := runCtx(ctx, session, func() error { return session.Upload([]byte(secret), dir+"/password") }); err != nil {
		session.Execute("rm -rf "+dir, func(string) {})
		return "", fmt.Errorf("sending the new password: %w", err)
	}
	return dir, nil
}

// rescueEdit is the shell the edit step runs with the unit stopped. It
// re-checks the account first, because a server older than
// AccountRescueSince sets a password with resetadmin, which CREATES an
// administrator it does not know; then it copies the uploaded password into
// a 0600 seed in a fresh directory the service account owns, runs
// setpassword (or resetadmin) and, when asked, reset2fa. The upload and the
// seed directory are removed on exit whatever happened, a hang-up, an
// interrupt or a broken pipe (a dropped session without a terminal)
// included. Before any subcommand it checks that the binary still
// answers version, the one the read pass found, and that no update is
// installing: a binary rolled back below AccountRescueSince would serve on
// accounts or setpassword. Exit 4: the account is gone; 5: the server
// refused the password (its code on the output); 6: the version changed;
// 7: an update is installing.
func rescueEdit(o RescueOptions, version string, adminsOnly, listed bool, upload string) string {
	svc := "as_svc env HYPERDROP_DATA=" + remoteDataDir + " "
	var b strings.Builder
	b.WriteString(`UP=` + upload + `; sd=; cleanup() { if [ -n "$UP" ]; then rm -rf "$UP"; fi; if [ -n "$sd" ]; then rm -rf "$sd"; fi; }; trap cleanup EXIT; trap "exit 129" HUP INT TERM PIPE; `)
	b.WriteString(`if ` + updateRunning + `; then echo RESCUE-UPDATING; exit 7; fi; `)
	b.WriteString(`[ "$(` + remoteBin + ` version 2>/dev/null)" = "` + version + `" ] || { echo RESCUE-VERSION-CHANGED; exit 6; }; `)
	b.WriteString(asServiceFunction)
	if listed {
		lister := " accounts"
		if adminsOnly {
			lister = " admins"
		}
		b.WriteString(`list=$(` + svc + remoteBin + lister + `) || { echo RESCUE-LIST-FAILED; exit 1; }; `)
		b.WriteString(`printf "%s\n" "$list" | cut -f1 | grep -qxF ` + o.Account + ` || { echo RESCUE-NO-ACCOUNT; exit 4; }; `)
	}
	if o.NewPassword != "" {
		b.WriteString(`sd=$(as_svc mktemp -d /tmp/hyperdrop-seed.XXXXXX) || { echo RESCUE-SEED-FAILED; exit 1; }; `)
		b.WriteString(`as_svc sh -c "umask 077; cat > \"\$1\"" sh "$sd/seed" < "$UP/password" || { echo RESCUE-SEED-FAILED; exit 1; }; `)
		b.WriteString(`rm -rf "$UP"; `)
		if adminsOnly {
			b.WriteString(`as_svc env HYPERDROP_DATA=` + remoteDataDir + ` HYPERDROP_ADMIN_USER=` + o.Account +
				` HYPERDROP_ADMIN_PASSWORD_FILE="$sd/seed" ` + remoteBin + ` resetadmin || exit 1; `)
		} else {
			b.WriteString(`as_svc env HYPERDROP_DATA=` + remoteDataDir + ` HYPERDROP_PASSWORD_FILE="$sd/seed" ` + remoteBin +
				` setpassword ` + o.Account + `; rc=$?; case $rc in 0) ;; 4) echo RESCUE-NO-ACCOUNT; exit 4;; *) exit $rc;; esac; `)
		}
		b.WriteString(`echo RESCUE-PASSWORD-SET; `)
	}
	if o.ClearTwoFactor {
		b.WriteString(svc + remoteBin + ` reset2fa ` + o.Account + `; rc=$?; case $rc in 0) ;; 4) echo RESCUE-NO-ACCOUNT; exit 4;; *) exit 1;; esac; `)
	}
	b.WriteString(`echo RESCUE-DONE`)
	return b.String()
}

// refusalCode finds the code setpassword printed for a refused password.
func refusalCode(lines []string) string {
	joined := strings.Join(lines, "\n")
	for _, code := range []string{"password-too-short", "password-too-long", "password-common"} {
		if strings.Contains(joined, code) {
			return code
		}
	}
	return "password-common"
}
