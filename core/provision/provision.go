// Package provision installs the HyperDrop server on a VPS over SSH: upload the
// server-source tarball + provision.sh, run it, translate the
// HYPERDROP-STEP/DONE/FAIL protocol into events (docs/api.md § Provisioning).
//
// The run itself is DETACHED on the VPS (nohup/setsid, output to a log file,
// exit code to a marker file): a dropped client connection can never kill it
// mid-step, so an interrupted update leaves the server either old or new —
// never absent. The client tails the log by polling, reconnecting with
// backoff after network loss and resuming where it left off.
package provision

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"hyperdrop/core/accountrule"
	"hyperdrop/core/retry"
)

//go:embed provision.sh
var Script string

const (
	// RemoteDir is the staging directory on the target. Everything the
	// installer puts there lands inside it, and PrepareRemoteDirCommand makes
	// it 0700 and owned by the connecting user before a single byte arrives.
	//
	// Loose files in /tmp under fixed names would be squattable: any local
	// unprivileged user could pre-create them, sftp's Create sends no O_EXCL
	// and no mode, so the upload would write INTO the attacker's file, `mv`
	// (a rename) would keep the inode and its ownership, and the launcher
	// would run that file as root. The run wrapper carries
	// HYPERDROP_ADMIN_PASSWORD in cleartext, so squatting it would also hand
	// over the server's admin credential without needing to win any race.
	RemoteDir = "/tmp/hyperdrop-install"

	// RemoteBinaryPath is the gzipped prebuilt server binary — the whole
	// payload. Nothing is compiled on the target.
	RemoteBinaryPath = RemoteDir + "/hyperdrop-server.gz"
	RemoteScriptPath = RemoteDir + "/hyperdrop-provision.sh"
	// RemoteRunPath wraps the script with env + log/exit bookkeeping; it holds
	// the admin password, so it is uploaded 0600 into a 0700 directory and
	// removes itself as its first command.
	RemoteRunPath = RemoteDir + "/hyperdrop-run.sh"
	// RemoteEnvPath is written by the run wrapper on sudo targets (umask 077)
	// and sourced by the root shell — the token never appears on an argv.
	RemoteEnvPath  = RemoteDir + "/hyperdrop-run.env"
	RemoteLogPath  = RemoteDir + "/hyperdrop-provision.log"
	RemoteExitPath = RemoteDir + "/hyperdrop-provision.exit"
	RemotePIDPath  = RemoteDir + "/hyperdrop-provision.pid"
)

// PrepareRemoteDirCommand makes the staging directory private, or refuses.
//
// It deliberately does NOT adopt an existing path it does not own: adopting is
// precisely how a squatter keeps ownership of a file the launcher later
// executes as root. The directory is created first and judged from inside
// it: the shell enters whatever the name leads to, and only a real directory
// of that name, owned by this login, passes. A symlink lands somewhere else,
// another user's directory is not ours, and nobody else can replace our own
// entry in a sticky /tmp afterwards, so the directory checked is the one
// used. Once it is 0700 and ours, no other unprivileged user can create, read
// or replace anything inside it.
func PrepareRemoteDirCommand() string {
	return fmt.Sprintf(
		`sh -c 'D=%s; `+
			`if mkdir -p "$D" && P=$(cd "$(dirname "$D")" && pwd -P) && cd "$D" && `+
			`[ "$(pwd -P)" = "$P/$(basename "$D")" ] && [ -O . ] && chmod 700 .; `+
			`then echo READY; else echo UNSAFE; exit 1; fi'`, RemoteDir)
}

// ErrRemoteDirUnsafe: the staging directory on the target exists and is not
// ours. Someone else put it there; refusing is the only safe answer.
var ErrRemoteDirUnsafe = errors.New(
	RemoteDir + " on the target exists and is not owned by the connecting user — " +
		"refusing to stage an install there. Remove it and try again.")

// offlineBudget is how long the client keeps trying to reconnect to a run
// that is still going server-side before giving up on WATCHING it (the run
// itself is unaffected). It is measured against WALL time since the drop, so
// a black-holed connection that hangs inside a poll still counts against it.
const offlineBudget = 5 * time.Minute

// pollWatchdog bounds a single poll Execute: polls normally finish in well
// under a second, so if one takes this long the connection is black-holed —
// close it and let the watch loop's reconnect ladder take over.
const pollWatchdog = 45 * time.Second

// deadPollGrace is how many consecutive "pid dead, no exit file yet" polls to
// tolerate before declaring the run dead — a process that just exited may not
// have flushed its exit file for a poll or two.
const deadPollGrace = 2

// ErrWatchLost: the client could not re-reach the VPS, but the detached run
// keeps going and finishes by itself.
var ErrWatchLost = errors.New("connection lost — the update keeps running on the server and finishes by itself; reconnect later and re-run to confirm")

type Auth struct {
	Password      string
	KeyPEM        string
	KeyPassphrase string
	// Agent signs with the keys already loaded in the user's ssh-agent
	// (SSH_AUTH_SOCK). It is the only way to use a key that is not a file:
	// a YubiKey, Secretive, or 1Password holds the private half in hardware
	// or an enclave and will never hand it over, so KeyPEM cannot exist.
	// It is also the safest option we offer, since nothing is read, copied
	// or stored by us at all.
	Agent bool
}

type Request struct {
	Host string
	Port int
	User string
	Auth Auth
	// AdminPassword seeds the server's admin account on first boot
	// (HYPERDROP_ADMIN_PASSWORD). The client logs in with it right after
	// provisioning to finish the setup; Server Management keeps the password
	// in memory for the run and writes it to no file on the client.
	AdminPassword string
	// AdminUser names the first administrator (HYPERDROP_ADMIN_USER); empty
	// leaves the server's default, "admin". With ResetAdmin it names which
	// admin to reset, or a new admin to create beside the existing ones.
	AdminUser string
	// ResetAdmin overwrites the admin password on a volume that ALREADY has an
	// admin account. Without it the script refuses such a volume in preflight,
	// because EnsureAdmin cannot re-seed one and the install would otherwise
	// succeed and then fail at login with a password nobody holds. Shares are
	// kept either way; only the password changes.
	ResetAdmin bool
	// AutoUpdate is the new server's automatic-update choice: true sends
	// HYPERDROP_AUTO_UPDATE=1, false HYPERDROP_AUTO_UPDATE=0, always one of
	// the two, since a server of contract 1.11 or older reads nothing as
	// off. The server records it only when it creates the volume's first
	// administrator, so a reinstall over an existing server keeps the switch
	// that server has.
	AutoUpdate bool
	// AuditLog is the new server's audit log choice: true sends
	// HYPERDROP_AUDIT_LOG=1, false HYPERDROP_AUDIT_LOG=0, and nil sends
	// nothing, which a server of contract 1.11 or later reads as on (an
	// older one as off). Like AutoUpdate, the server records it only when it
	// creates the volume's first administrator.
	AuditLog *bool
	// ResetDomain makes the script forget the domain and the free name the
	// volume stored, so HYPERDROP_DOMAIN seeds the server again: the stored
	// domain outranks the environment at boot (a runtime change survives a
	// restart), which would otherwise keep a re-install on its old name.
	ResetDomain bool
	// OnExistingAdmin is asked when the target already holds an admin account
	// and ResetAdmin was not set up front. It receives the domain the box
	// currently serves ("" when it has none), because replacing that domain
	// breaks every link already shared from it, and the names of the admin
	// accounts, so the owner is told which login the old password belongs
	// to. Nil means there is nobody to ask, and the run refuses rather than
	// guessing.
	OnExistingAdmin func(current ExistingInstall) (ExistingAdminAnswer, error)
	// OnExisting reports what the probe found on the box, on every run that
	// gets that far, whether or not a question follows, once the build to
	// upload is loaded. The caller learns the admin names from it: after a
	// reset, the sole existing admin is the account the new password belongs
	// to. An error it answers ends the run before anything is staged on the
	// box, which is where a caller refuses to replace the installed server.
	OnExisting func(ExistingInstall) error
	// PublicAddress is what the outside world uses to reach this server: what
	// goes in share links and what ACME is asked to certify.
	//
	// Deliberately separate from Host, which is only how this computer reached the
	// box to install it. A NAT'd NAS is installed over 192.168.1.50 and serves
	// at share.example.com; deriving one from the other asks for a certificate
	// that can never be issued. Empty = no public identity (plain HTTP).
	PublicAddress string
	// Domain is the custom domain the server serves on. REQUIRED unless
	// AllowPrivate: share pages are served on it and uploaded files on
	// files.<domain>, which is what keeps an uploaded page off the origin
	// holding the listings and the password form. It also needs its own DNS
	// A record alongside the apex one.
	Domain string
	// AllowPrivate is the development escape hatch (HYPERDROP_ALLOW_PRIVATE):
	// no domain, plain HTTP, one origin. Never set by the shipped flows.
	AllowPrivate bool
	AcmeCA       string
	// binarySHA256 is filled in by Provision once the payload is known; the
	// script re-hashes the uploaded file and refuses a mismatch.
	binarySHA256 string
}

type Event struct {
	Kind  string // "step" | "phase" | "output" | "done" | "reconnect"
	N     int
	Label string
	Line  string
	// Done/Total carry byte progress on "phase" events (the payload upload);
	// zero on every other kind.
	Done  int64
	Total int64
}

// Phase labels for the client-side work that happens BEFORE the remote script
// says anything. On a home uplink the ~5 MB payload upload is the longest
// single stretch of an install, while the script's own first four steps take
// under a second between them, so the upload is a step of its own rather than
// hidden inside "connecting", where the checklist would sit still and then
// jump.
const (
	PhaseConnect = "connect"
	PhaseUpload  = "upload"
)

// uploadProgressStep is how much must land before another progress event is
// emitted — the events are a UI feed, not a byte counter.
const uploadProgressStep = 256 << 10

type Session interface {
	Upload(data []byte, remotePath string) error
	Execute(cmd string, onLine func(string)) (exit int, err error)
	Close()
}

// ProgressUploader is the optional Session extension that reports bytes as
// they land. The real SSH session implements it; a Session without it just
// uploads silently (the phase still shows, without a percentage).
type ProgressUploader interface {
	UploadProgress(data []byte, remotePath string, onProgress func(done int64)) error
}

type Dialer interface {
	Connect(host string, port int, user string, auth Auth) (Session, error)
}

type ScriptError struct {
	Label string
	Tail  []string
}

func (e *ScriptError) Error() string { return fmt.Sprintf("provisioning failed at %s", e.Label) }

type Provisioner struct {
	// Ctx ends the client's part of a run: the dial, the upload, the
	// watch's polls and sleeps and its reconnect ladder all stop promptly
	// and Provision answers Ctx.Err(). A run already detached on the box
	// keeps going there and finishes by itself. Nil is context.Background().
	Ctx    context.Context
	Dialer Dialer
	// ServerBinary returns the GZIPPED static server binary for a Linux
	// GOARCH — called after the target's own architecture is probed, so
	// only the matching build ever goes over the wire.
	ServerBinary func(goarch string) ([]byte, error)
	// PollInterval between log polls (0 = 1 s). Sleep replaces the real
	// sleep in tests.
	PollInterval time.Duration
	Sleep        func(time.Duration)
	// Now replaces the real clock in tests (offline-budget accounting).
	Now func() time.Time
}

// prepareRemoteDir runs the staging-directory preflight within ctx and
// preflightTimeout and turns its refusal into a typed error, so a squatted
// path reads as what it is rather than as a mysterious upload failure.
func prepareRemoteDir(ctx context.Context, session Session) error {
	var out string
	exit, err := ExecuteContext(ctx, session, "the staging directory check", PrepareRemoteDirCommand(), func(line string) {
		out += strings.TrimSpace(line)
	})
	if err != nil {
		return err
	}
	if exit != 0 || strings.Contains(out, "UNSAFE") {
		return ErrRemoteDirUnsafe
	}
	if !strings.Contains(out, "READY") {
		return fmt.Errorf("could not prepare %s on the target", RemoteDir)
	}
	return nil
}

// asServiceFunction is provision.sh's own as_svc definition: an operator
// command drops to the service account whenever that account owns the data
// directory, so root never opens a file in a tree the service controls. The
// SSH commands below carry this same text, so the rule has one definition.
// It holds no single quote, so it nests inside a single-quoted sh -c.
var asServiceFunction = func() string {
	start := strings.Index(Script, "\nas_svc() {\n")
	end := strings.Index(Script[start+1:], "\n}\n")
	if start < 0 || end < 0 {
		panic("provision.sh defines no as_svc")
	}
	fn := Script[start+1 : start+1+end+3]
	if strings.Contains(fn, "'") {
		panic("provision.sh's as_svc holds a single quote")
	}
	return fn
}()

// AsServiceCommand is one sh -c command line that runs cmd through as_svc.
// cmd must hold no single quote. A caller that is not root runs it as
// itself.
func AsServiceCommand(cmd string) string {
	return "sh -c '" + asServiceFunction + "as_svc " + cmd + "'"
}

// ArchProbeCommand asks the target what it is. The e2e harness and tests use
// the exact command the provisioner runs.
// It also reports whether the volume already carries an admin account, in the
// SAME command rather than a second one: on a link with the 0.5 s RTT measured
// to a test VPS, a round trip is worth more than the tidiness of asking two
// questions separately.
//
// The probe answers five things on separate lines: the machine's
// architecture, the installed server's version, one marker line per admin
// the volume holds, the domain the box serves when it has one, and whether
// the data directory holds a database. The
// version and the admins come from the installed binary's own `version` and
// `admins` subcommands, so both are asked only when the binary is there: the
// probe is what picks the build to upload, which means it runs on boxes that
// have never held a server, and one with no binary has no version or admin
// to report. The version line is printed whenever the binary is there, empty
// when `version` answered nothing, so an installed server whose version
// cannot be read is told apart from a fresh box. The database line needs
// no binary: it is how a box whose server was removed with its shares kept
// is told apart from a fresh one. What it reads inside the data directory it
// reads through as_svc.
var ArchProbeCommand = asServiceFunction +
	"uname -m; if test -x " + remoteBin + "; then echo " + VersionMarker + "$(" + remoteBin + " version 2>/dev/null)" +
	"; as_svc env HYPERDROP_DATA=" + remoteDataDir + " " + remoteBin + " admins 2>/dev/null | sed 's/^/" + AdminMarker + "/'; fi" +
	"; test -f " + remoteDataDir + "/domain && echo " + DomainMarker + "$(as_svc cat " + remoteDataDir + "/domain 2>/dev/null) || true" +
	"; test -f " + remoteDataDir + "/hyperdrop.db && echo " + DataMarker + " || true"

// ArchProbeSudoCommand is the probe of a login other than root. The data
// directory is closed to such a login, so the probe runs under sudo, where it
// finds the admins, the domain and the database as root's does. Where sudo
// asks for a password it prints NoSudoMarker instead: nothing an install
// does next can work, so it stops before the upload.
var ArchProbeSudoCommand = "if " + SudoCheckCommand + " 2>/dev/null; then sudo -n sh -c " + shellQuote(ArchProbeCommand) +
	"; else echo " + NoSudoMarker + "; fi"

// NoSudoMarker is the line a sudo login's probe prints when sudo asks for a
// password.
const NoSudoMarker = "HYPERDROP-NOSUDO"

// NoSudoError refuses a login other than root whose sudo asks for a password.
type NoSudoError struct{ User string }

func (e *NoSudoError) Error() string {
	return fmt.Sprintf("user %q can't run sudo without a password: HyperDrop needs root privileges to install. "+
		"Add '%s ALL=(ALL) NOPASSWD:ALL' via visudo, or use the root user", e.User, e.User)
}

// ArchProbeFor answers the probe the SSH login user runs.
func ArchProbeFor(user string) string {
	if NeedsSudo(user) {
		return ArchProbeSudoCommand
	}
	return ArchProbeCommand
}

// VersionMarker prefixes what the installed server's `version` subcommand
// printed; the line is there only when /usr/local/bin/hyperdrop-server is.
const VersionMarker = "HYPERDROP-VERSION:"

// DataMarker is the line the probe prints when the data directory holds the
// server's database (/var/lib/hyperdrop/hyperdrop.db).
const DataMarker = "HYPERDROP-DATA:"

// DefaultAdminUser is the administrator name provision.sh and the server
// give the first admin when HYPERDROP_ADMIN_USER is empty.
const DefaultAdminUser = "admin"

// AdminMarker prefixes the name of each admin account already on the box.
const AdminMarker = "HYPERDROP-ADMIN:"

// DomainMarker prefixes the domain the box currently serves, when it has one.
//
// It rides the same probe because the answer changes the same decision: every
// share link EMBEDS the host, so replacing a domain kills every link already
// handed out, and the owner cannot judge that without being told which domain
// is already there.
const DomainMarker = "HYPERDROP-DOMAIN:"

// serverBinaryFor probes the target's architecture as the SSH login user,
// within ctx and preflightTimeout, and loads the matching gzipped build.
func (p *Provisioner) serverBinaryFor(ctx context.Context, session Session, user string) ([]byte, ExistingInstall, error) {
	if p.ServerBinary == nil {
		return nil, ExistingInstall{}, errors.New("no server binary source configured")
	}
	var arch strings.Builder
	var found ExistingInstall
	noSudo := false
	probe := ArchProbeFor(user)
	exit, err := ExecuteContext(ctx, session, "the architecture probe", probe, func(line string) {
		switch {
		case strings.TrimSpace(line) == NoSudoMarker:
			noSudo = true
		case strings.Contains(line, VersionMarker):
			found.Installed = true
			found.Version = strings.TrimSpace(strings.SplitN(line, VersionMarker, 2)[1])
		case strings.Contains(line, AdminMarker):
			if name := strings.TrimSpace(strings.SplitN(line, AdminMarker, 2)[1]); name != "" {
				found.Admins = append(found.Admins, name)
			}
		case strings.Contains(line, DomainMarker):
			found.Domain = strings.TrimSpace(strings.SplitN(line, DomainMarker, 2)[1])
		case strings.Contains(line, DataMarker):
			found.Data = true
		case arch.Len() == 0:
			arch.WriteString(line)
		}
	})
	if err != nil {
		return nil, ExistingInstall{}, err
	}
	if noSudo {
		return nil, ExistingInstall{}, &NoSudoError{User: user}
	}
	if exit != 0 {
		return nil, ExistingInstall{}, fmt.Errorf("could not read the server's CPU architecture (`%s` exited %d)", probe, exit)
	}
	goarch, err := ArchFor(arch.String())
	if err != nil {
		return nil, ExistingInstall{}, err
	}
	bin, err := p.ServerBinary(goarch)
	return bin, found, err
}

// ExistingAdminAnswer is what the owner decided about a box that already runs
// HyperDrop: whether to take over its admin account, and whether to keep the
// domain it already serves.
type ExistingAdminAnswer struct {
	Reset      bool
	KeepDomain bool
}

// ExistingInstall is what the probe learned about HyperDrop already on the
// box: the admin accounts it holds (none on a fresh box), the domain it
// serves ("" when it has none) and the server binary installed there.
type ExistingInstall struct {
	Admins []string
	Domain string
	// Installed is true when /usr/local/bin/hyperdrop-server is on the box,
	// and Version is what its `version` subcommand printed ("" when it
	// printed nothing).
	Installed bool
	Version   string
	// Data is true when the data directory holds the server's database.
	Data bool
}

// HasAdmin reports whether the volume already holds an admin account.
func (e ExistingInstall) HasAdmin() bool { return len(e.Admins) > 0 }

// AdminsUnknown reports a volume kept without a server binary to list its
// accounts (HyperDrop removed with its shares kept): its admins are taken
// to exist, since the server seeds an admin only on a volume that has none
// and the password an install hands back would not be theirs.
func (e ExistingInstall) AdminsUnknown() bool { return e.Data && !e.Installed }

func (p *Provisioner) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Provisioner) pollInterval() time.Duration {
	if p.PollInterval > 0 {
		return p.PollInterval
	}
	return time.Second
}

// uploadBinary sends the payload, reporting progress when the session can
// (the SSH one can). The events bracket the transfer even without progress
// support, so the checklist always shows the upload as its own phase.
func (p *Provisioner) uploadBinary(session Session, binary []byte, onEvent func(Event)) error {
	total := int64(len(binary))
	onEvent(Event{Kind: "phase", Label: PhaseUpload, Done: 0, Total: total})
	up, ok := session.(ProgressUploader)
	if !ok {
		return session.Upload(binary, RemoteBinaryPath+".new")
	}
	var reported int64
	err := up.UploadProgress(binary, RemoteBinaryPath+".new", func(done int64) {
		if done-reported < uploadProgressStep && done < total {
			return
		}
		reported = done
		onEvent(Event{Kind: "phase", Label: PhaseUpload, Done: done, Total: total})
	})
	return err
}

// ErrUnsafeRequest refuses a request whose values cannot be carried to the
// target's shell as single-line assignments.
var ErrUnsafeRequest = errors.New("the install request holds a value the server's shell cannot take")

// checkRequest refuses, before anything is dialled, a request the run
// wrapper cannot carry: every value becomes one single-quoted line of a shell
// file, and a line break inside one would end the wrapper's here-document
// and run what follows it as commands on the target.
func checkRequest(req Request) error {
	if req.AdminUser != "" && !accountrule.ValidUsername(req.AdminUser) {
		return fmt.Errorf("%w: %s", ErrUnsafeRequest, accountrule.UsernameRule)
	}
	for _, v := range []string{req.AdminPassword, req.AdminUser, req.PublicAddress, req.Domain, req.AcmeCA, req.binarySHA256} {
		if strings.ContainsAny(v, "\n\r\x00") {
			return fmt.Errorf("%w: a line break", ErrUnsafeRequest)
		}
	}
	return nil
}

func (p *Provisioner) Provision(req Request, onEvent func(Event)) error {
	if err := checkRequest(req); err != nil {
		return err
	}
	ctx := orBackground(p.Ctx)
	port := req.Port
	if port == 0 {
		port = 22
	}
	user := req.User
	if user == "" {
		user = "root"
	}
	script := Script
	onEvent(Event{Kind: "phase", Label: PhaseConnect})
	session, err := ConnectContext(ctx, p.Dialer, req.Host, port, user, req.Auth)
	if err != nil {
		return err
	}
	defer func() { session.Close() }()

	// Which build to send is the target's decision: ask before uploading
	// 5 MB, so a mismatch is a sentence about CPUs instead of an
	// exec-format error nobody can read.
	binary, existing, err := p.serverBinaryFor(ctx, session, user)
	if err != nil {
		return err
	}

	// A volume that already carries an admin account (listed, or kept with no
	// binary to list it) cannot have its password changed by re-installing,
	// because the server seeds one only on a FIRST boot. Settled HERE, before the upload: the answer cannot change, and
	// learning it afterwards costs the user the whole transfer (36 s on a home
	// uplink, measured) to be told a fixed fact.
	//
	// It is a QUESTION, not a refusal: both answers are reasonable, and only
	// the owner knows whether they still have the old password. OnExistingAdmin
	// nil means nobody can be asked, and then it IS a refusal, which is what
	// keeps a scripted run from silently overwriting a password.
	if req.OnExisting != nil {
		if err := req.OnExisting(existing); err != nil {
			return err
		}
	}
	if (existing.HasAdmin() || existing.AdminsUnknown()) && !req.ResetAdmin {
		if req.OnExistingAdmin == nil {
			return &ScriptError{Label: "admin-exists"}
		}
		answer, aerr := req.OnExistingAdmin(existing)
		if aerr != nil {
			return aerr
		}
		if !answer.Reset {
			return &ScriptError{Label: "admin-exists"}
		}
		req.ResetAdmin = true
		// Keeping the domain the box already serves is what stops a re-install
		// from killing every link already handed out: a link embeds the host.
		if answer.KeepDomain && existing.Domain != "" {
			req.Domain = existing.Domain
		} else {
			req.ResetDomain = true
		}
	}
	// A reset on a volume whose admins nobody could list names its account,
	// so the password seeded is the one that account signs in with: the
	// server's own choice (the sole admin) may be an account the caller
	// cannot know.
	if req.ResetAdmin && existing.AdminsUnknown() && req.AdminUser == "" {
		req.AdminUser = DefaultAdminUser
	}
	req.binarySHA256 = SHA256Hex(binary)
	if err := ctx.Err(); err != nil {
		return err
	}

	// Make the staging directory private BEFORE any payload lands — most of
	// all before the run wrapper, which carries the admin password.
	if err := prepareRemoteDir(ctx, session); err != nil {
		return err
	}

	// Stage everything under .new names so a still-running earlier run never
	// has its files truncated underneath it; the launcher mv's them into
	// place only when it actually starts a fresh run.
	// Progress stops reaching the caller once ctx ends, since the abandoned
	// upload may still report a chunk after Provision returned.
	progress := func(e Event) {
		if ctx.Err() == nil {
			onEvent(e)
		}
	}
	if err := runCtx(ctx, session, func() error {
		if err := p.uploadBinary(session, binary, progress); err != nil {
			return err
		}
		if err := session.Upload([]byte(script), RemoteScriptPath+".new"); err != nil {
			return err
		}
		return session.Upload([]byte(runScript(req)), RemoteRunPath+".new")
	}); err != nil {
		return err
	}

	mode, exit := "", 0
	if err := runCtx(ctx, session, func() error {
		var err error
		exit, err = session.Execute(LaunchCommand(), func(line string) {
			if line == "STARTED" || line == "ATTACHED" || line == "FAILED" {
				mode = line
			}
		})
		return err
	}); err != nil {
		return err
	}
	if mode == "FAILED" {
		return errors.New("the provisioning run died immediately on the server — check that /tmp is writable and sh works there")
	}
	if exit != 0 || mode == "" {
		return fmt.Errorf("provision launcher failed (exit %d)", exit)
	}

	// Watch phase: poll the log for new complete lines. Connection loss here
	// cannot hurt the run: reconnect and resume from the same line offset.
	sawDone := false
	failLabel := ""
	var tail []string
	handleLine := func(line string) {
		tail = append(tail, line)
		if len(tail) > 30 {
			tail = tail[1:]
		}
		switch {
		case line == "HYPERDROP-DONE":
			sawDone = true
			return
		case strings.HasPrefix(line, "HYPERDROP-FAIL:"):
			failLabel = strings.TrimPrefix(line, "HYPERDROP-FAIL:")
			return
		}
		if n, label, ok := parseStep(line); ok {
			onEvent(Event{Kind: "step", N: n, Label: label})
		} else {
			onEvent(Event{Kind: "output", Line: line})
		}
	}

	var after int64 // complete log lines already consumed
	var offlineStart time.Time
	attempt := 0
	deadPolls := 0
	for {
		total, status, alive := int64(-1), "", true
		exit, err := p.pollExecute(ctx, session, pollCommand(after), func(line string) {
			if t, s, a, ok := parsePoll(line); ok {
				total, status, alive = t, s, a
				return
			}
			handleLine(line)
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || exit != 0 || total < 0 {
			// Transport trouble: the run continues server-side. Reconnect
			// with backoff until the offline budget runs out (measured as
			// wall time so a hung poll still counts against it).
			session.Close()
			if offlineStart.IsZero() {
				offlineStart = p.now()
			}
			for {
				if p.now().Sub(offlineStart) >= offlineBudget {
					return ErrWatchLost
				}
				attempt++
				wait := retry.Backoff(attempt)
				onEvent(Event{Kind: "reconnect"})
				if err := p.sleepCtx(ctx, wait); err != nil {
					return err
				}
				s2, cerr := ConnectContext(ctx, p.Dialer, req.Host, port, user, req.Auth)
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if cerr == nil {
					session = s2
					break
				}
			}
			continue
		}
		offlineStart, attempt = time.Time{}, 0
		after = total
		if status == "running" {
			// The detached wrapper's pid is gone but no exit file appeared:
			// the run was killed (OOM, reboot) and will never finish. Allow a
			// couple of polls of grace in case it exited mid-write.
			if !alive {
				deadPolls++
				if deadPolls > deadPollGrace {
					return &ScriptError{Label: "the provisioning process was killed before it finished (out of memory?)", Tail: tail}
				}
			} else {
				deadPolls = 0
			}
			if err := p.sleepCtx(ctx, p.pollInterval()); err != nil {
				return err
			}
			continue
		}
		deadPolls = 0
		code, cerr := strconv.Atoi(status)
		if cerr != nil {
			return fmt.Errorf("provision run ended with unreadable exit %q", status)
		}
		if code != 0 || !sawDone {
			label := failLabel
			if label == "" {
				label = fmt.Sprintf("exit %d", code)
			}
			return &ScriptError{Label: label, Tail: tail}
		}
		onEvent(Event{Kind: "done"})
		// The run is over and its outcome has been read, so the staging
		// directory can go. Here and not in the script: the client polls the
		// log and exit files INSIDE that directory, so a script that removed
		// it would delete the channel it reports through.
		cleanupRemoteDir(session)
		return nil
	}
}

// cleanupRemoteDir removes the staging directory. Best effort: the install has
// already succeeded, and a leftover directory is tidiness, not correctness —
// the next run's preflight would refuse it only if someone else owned it.
func cleanupRemoteDir(session Session) {
	_, _ = session.Execute("rm -rf "+RemoteDir, func(string) {})
}

// pollExecute runs a short poll command under a watchdog: if the connection
// is black-holed the Execute never returns, so after pollWatchdog we close the
// session to unblock it and report the failure, letting the caller reconnect.
// ctx ending closes the session the same way and answers ctx.Err(). The
// onLine callback is fenced off after either, so a late line from the
// abandoned goroutine can't race the next iteration.
func (p *Provisioner) pollExecute(ctx context.Context, session Session, cmd string, onLine func(string)) (int, error) {
	var stopped atomic.Bool
	type result struct {
		exit int
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		exit, err := session.Execute(cmd, func(line string) {
			if !stopped.Load() {
				onLine(line)
			}
		})
		ch <- result{exit, err}
	}()
	timer := time.NewTimer(pollWatchdog)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r.exit, r.err
	case <-timer.C:
		stopped.Store(true)
		session.Close() // unblock the Execute; it drains into ch and exits
		return -1, errors.New("poll timed out — connection stalled")
	case <-ctx.Done():
		stopped.Store(true)
		session.Close()
		return -1, ctx.Err()
	}
}

// runScript is the detached wrapper uploaded beside provision.sh: env +
// script, all output to the log, exit code to the marker file — written via
// tmp+mv so a poll can never read a half-written exit file. On sudo targets
// the env rides in a 0600 file sourced by the root shell instead of an
// `env` argv, which would expose the token in /proc/*/cmdline for the whole
// run; the log/exit/pid bookkeeping stays with the SSH user either way.
//
// The wrapper holds the admin password in cleartext, so its first command
// removes its own file: the shell keeps reading it through the descriptor it
// opened. The root shell of a sudo run removes the env file as soon as it has
// read it. No outcome of the run (a failure, a cancel, a client that never
// reconnects to clean up) then leaves the password in the staging directory.
func runScript(req Request) string {
	removeSelf := "rm -f " + RemoteRunPath + "\n"
	writeExit := "echo $s >" + RemoteExitPath + ".tmp && mv -f " + RemoteExitPath + ".tmp " + RemoteExitPath + "\n"
	if NeedsSudo(req.User) {
		assigns := envAssigns(req)
		names := make([]string, len(assigns))
		for i, kv := range assigns {
			names[i], _, _ = strings.Cut(kv, "=")
		}
		return "#!/bin/sh\n" +
			removeSelf +
			"umask 077\n" +
			"cat >" + RemoteEnvPath + " <<'HYPERDROP_ENV'\n" +
			strings.Join(assigns, "\n") + "\n" +
			"export " + strings.Join(names, " ") + "\n" +
			"HYPERDROP_ENV\n" +
			// -n fails fast if sudo wants a password (the probe refuses
			// such a login with NoSudoError before anything is uploaded).
			"sudo -n sh -c '. " + RemoteEnvPath + " && rm -f " + RemoteEnvPath + " && exec sh " + RemoteScriptPath + "' >>" + RemoteLogPath + " 2>&1\n" +
			"s=$?\n" +
			"rm -f " + RemoteEnvPath + "\n" +
			writeExit
	}
	return "#!/bin/sh\n" +
		removeSelf +
		Command(req) + " >>" + RemoteLogPath + " 2>&1\n" +
		"s=$?\n" +
		writeExit
}

// LaunchCommand starts the detached run — or, when one is already going
// (pid alive, no exit file), leaves it alone and reports ATTACHED so the
// client resumes watching it instead of restarting. setsid and nohup are
// each used only when present (redirected fds alone keep a no-PTY exec
// session's children alive); a run that dies within its first second makes
// the launcher report FAILED so the client errors instead of polling a log
// that will never grow.
func LaunchCommand() string {
	return fmt.Sprintf(
		`sh -c 'if [ -f %[1]s ] && [ ! -f %[2]s ] && kill -0 "$(cat %[1]s)" 2>/dev/null; then `+
			`rm -f %[3]s.new %[4]s.new %[5]s.new; echo ATTACHED; else `+
			`mv -f %[3]s.new %[3]s; mv -f %[4]s.new %[4]s; mv -f %[5]s.new %[5]s; chmod 600 %[5]s; `+
			`rm -f %[6]s %[2]s; D=""; command -v setsid >/dev/null 2>&1 && D="setsid"; `+
			`command -v nohup >/dev/null 2>&1 && D="$D nohup"; `+
			`$D sh %[5]s </dev/null >/dev/null 2>&1 & echo $! >%[1]s; sleep 1; `+
			`if kill -0 $! 2>/dev/null || [ -f %[2]s ]; then echo STARTED; else echo FAILED; fi; fi'`,
		RemotePIDPath, RemoteExitPath, RemoteBinaryPath, RemoteScriptPath, RemoteRunPath, RemoteLogPath)
}

// pollCommand prints the log's complete lines after line `after` (capturing
// the line count FIRST so nothing is skipped by growth mid-poll, and never
// emitting a half-written final line), then a status marker:
// HYPERDROP-POLL:<total-lines>:<exit-code|running>:<alive|dead>. The liveness
// field (kill -0 on the recorded pid) lets the watcher notice a run that was
// killed without ever writing its exit file.
func pollCommand(after int64) string {
	return fmt.Sprintf(
		`sh -c 't=$(wc -l < %[1]s 2>/dev/null || echo 0); `+
			`awk -v a=%[2]d -v b="$t" "NR>a && NR<=b" %[1]s 2>/dev/null; `+
			`if kill -0 "$(cat %[4]s 2>/dev/null)" 2>/dev/null; then a=alive; else a=dead; fi; `+
			`if [ -f %[3]s ]; then echo "HYPERDROP-POLL:$t:$(cat %[3]s):$a"; else echo "HYPERDROP-POLL:$t:running:$a"; fi'`,
		RemoteLogPath, after, RemoteExitPath, RemotePIDPath)
}

// parsePoll extracts the poll status marker: total complete log lines,
// "running" or the run's exit code, and whether the run's pid is still alive.
func parsePoll(line string) (total int64, status string, alive bool, ok bool) {
	rest, found := strings.CutPrefix(line, "HYPERDROP-POLL:")
	if !found {
		return 0, "", false, false
	}
	totalStr, rest, found := strings.Cut(rest, ":")
	if !found {
		return 0, "", false, false
	}
	t, err := strconv.ParseInt(strings.TrimSpace(totalStr), 10, 64)
	if err != nil {
		return 0, "", false, false
	}
	status, aliveStr, found := strings.Cut(rest, ":")
	aliveStr = strings.TrimSpace(aliveStr)
	if !found || (aliveStr != "alive" && aliveStr != "dead") {
		return 0, "", false, false
	}
	return t, strings.TrimSpace(status), aliveStr != "dead", true
}

// InstalledServerBinary and InstalledDataDir are where provision.sh puts
// the server and its data.
const (
	InstalledServerBinary = remoteBin
	InstalledDataDir      = remoteDataDir
)

// ServerLogCommand reads the log's tail through the binary, as the service
// account, naming the data directory because the binary's own default is
// the container's /data.
var ServerLogCommand = AsServiceCommand("env HYPERDROP_DATA=" + InstalledDataDir + " " + InstalledServerBinary + " logs --tail 300")

// SudoCheckCommand verifies passwordless sudo without side effects; -n
// makes sudo fail instead of prompting (a prompt would hang a no-PTY exec).
const SudoCheckCommand = "sudo -n true"

// NeedsSudo reports whether provisioning as this SSH user requires
// privilege elevation (anyone but root; empty defaults to root).
func NeedsSudo(user string) bool { return user != "" && user != "root" }

// envAssigns builds the shell-quoted VAR='value' assignments provision.sh
// needs.
func envAssigns(req Request) []string {
	env := []string{"HYPERDROP_ADMIN_PASSWORD=" + shellQuote(req.AdminPassword)}
	if req.AdminUser != "" {
		env = append(env, "HYPERDROP_ADMIN_USER="+shellQuote(req.AdminUser))
	}
	if req.ResetAdmin {
		env = append(env, "HYPERDROP_RESET_ADMIN=1")
	}
	if req.ResetDomain {
		env = append(env, "HYPERDROP_RESET_DOMAIN=1")
	}
	if req.AutoUpdate {
		env = append(env, "HYPERDROP_AUTO_UPDATE=1")
	} else {
		env = append(env, "HYPERDROP_AUTO_UPDATE=0")
	}
	if req.AuditLog != nil {
		if *req.AuditLog {
			env = append(env, "HYPERDROP_AUDIT_LOG=1")
		} else {
			env = append(env, "HYPERDROP_AUDIT_LOG=0")
		}
	}
	if req.binarySHA256 != "" {
		env = append(env, "HYPERDROP_BIN_SHA256="+shellQuote(req.binarySHA256))
	}
	// The decision lives in ClassifyAddress; a second copy of the rule here
	// would be a place for the two to disagree.
	if req.PublicAddress != "" {
		env = append(env, "HYPERDROP_IP="+shellQuote(req.PublicAddress))
	}
	if req.Domain != "" {
		env = append(env, "HYPERDROP_DOMAIN="+shellQuote(req.Domain))
	}
	if req.AllowPrivate {
		env = append(env, "HYPERDROP_ALLOW_PRIVATE=1")
	}
	if req.AcmeCA != "" {
		env = append(env, "HYPERDROP_ACME_CA="+shellQuote(req.AcmeCA))
	}
	return env
}

// Command is the direct (root) invocation: prefix assignments never appear
// on an argv. Sudo targets don't use it — runScript routes their env
// through the 0600 env file instead.
func Command(req Request) string {
	return strings.Join(envAssigns(req), " ") + " sh " + RemoteScriptPath
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func parseStep(line string) (int, string, bool) {
	rest, ok := strings.CutPrefix(line, "HYPERDROP-STEP:")
	if !ok {
		return 0, "", false
	}
	numStr, label, ok := strings.Cut(rest, ":")
	if !ok {
		return 0, "", false
	}
	n, err := strconv.Atoi(numStr)
	if err != nil {
		return 0, "", false
	}
	return n, label, true
}
