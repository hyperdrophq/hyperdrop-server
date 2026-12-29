package cli

import (
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"hyperdrop/servermanagement/flow"
)

// sshFlags are the connection flags every SSH command takes.
type sshFlags struct {
	host          string
	port          int
	user          string
	key           string
	keyPassStdin  bool
	agent         bool
	passwordStdin bool
	hostKey       string
}

func addSSHFlags(fs *flag.FlagSet) *sshFlags {
	s := &sshFlags{}
	fs.StringVar(&s.host, "host", "", "the box's address (required)")
	fs.IntVar(&s.port, "port", 22, "the SSH port")
	fs.StringVar(&s.user, "user", "root", "the SSH user: root, or one with passwordless sudo")
	fs.StringVar(&s.key, "key", "", "log in with this private key file")
	fs.BoolVar(&s.keyPassStdin, "key-pass-stdin", false, "read the key's passphrase from one line of stdin")
	fs.BoolVar(&s.agent, "ssh-agent", false, "log in with a key held by ssh-agent")
	fs.BoolVar(&s.passwordStdin, "password-stdin", false, "read the SSH password from one line of stdin")
	fs.StringVar(&s.hostKey, "host-key", "", "the host key fingerprint (SHA256:...) the box must present")
	return s
}

// errPasswordNeeded is the refusal when nothing can supply the SSH password.
var errPasswordNeeded = noSource{needed("pass --password-stdin, --key or --ssh-agent: there is no terminal to ask for the SSH password")}

// noSource is a password-needed refusal because nothing on this command
// line can supply the secret: no stdin flag names it and there is no
// terminal to prompt on. The commands that run as jobs let the Server
// Management window ask for it instead (windowAvailable).
type noSource struct{ error }

func (e noSource) Unwrap() error { return e.error }

// validate checks the flags themselves, without reading any credential: the
// host, port, user, the host-key format and the exclusivity of --key,
// --ssh-agent and --password-stdin. A gate that must run ahead of a
// password, a passphrase or a --password-stdin read (the changed-server
// guard, remove's --confirm) calls this and target instead of form, so
// nothing is read from stdin or prompted for before the gate decides.
func (s *sshFlags) validate() error {
	if s.host == "" {
		return usagef("--host is required")
	}
	if s.port < 1 || s.port > 65535 {
		return usagef("--port must be between 1 and 65535")
	}
	if s.user == "" {
		return usagef("--user must not be empty")
	}
	if s.hostKey != "" && !strings.HasPrefix(s.hostKey, "SHA256:") {
		return usagef("--host-key takes a SHA256:... fingerprint")
	}
	chosen := 0
	for _, on := range []bool{s.key != "", s.agent, s.passwordStdin} {
		if on {
			chosen++
		}
	}
	if chosen > 1 {
		return usagef("pass only one of --key, --ssh-agent and --password-stdin")
	}
	if s.keyPassStdin && s.key == "" {
		return usagef("--key-pass-stdin needs --key")
	}
	return nil
}

// target is the connection's target and auth kind alone, once validate has
// passed: Host, Port, User, HostKey and Auth, with no credential read.
func (s *sshFlags) target() flow.ConnectForm {
	f := flow.ConnectForm{Host: s.host, Port: s.port, User: s.user, HostKey: s.hostKey}
	switch {
	case s.agent:
		f.Auth = "agent"
	case s.key != "":
		f.Auth, f.KeyPath = "key", s.key
	default:
		f.Auth = "password"
	}
	return f
}

// form checks the flags and gathers the credential they name into a
// connection form. A password or passphrase comes from one line of stdin
// when asked for, else from a no-echo prompt when stdin is a terminal;
// otherwise, and when the read fails or is empty, the answer is a
// password-needed refusal, before anything dials. The refusal for a secret
// nothing can supply is a noSource, which install, rescue, reset-2fa and remove
// answer by running as a job whose window asks. Every error is either a
// usage error or coded; formFailure reports it.
func (s *sshFlags) form(env Env) (flow.ConnectForm, error) {
	if err := s.validate(); err != nil {
		return flow.ConnectForm{}, err
	}
	f := s.target()
	switch f.Auth {
	case "key":
		phrase, err := s.passphrase(env)
		if err != nil {
			return flow.ConnectForm{}, err
		}
		f.KeyPassphrase = phrase
	case "password":
		pw, err := s.password(env)
		if err != nil {
			return flow.ConnectForm{}, err
		}
		f.Password = pw
	}
	return f, nil
}

// password is the SSH password: one line of stdin with --password-stdin,
// else a no-echo prompt on a terminal.
func (s *sshFlags) password(env Env) (string, error) {
	if s.passwordStdin {
		pw, err := stdinSecret(env, "SSH password for "+s.user+"@"+s.host+": ")
		if err != nil {
			return "", needed("--password-stdin could not read stdin: " + err.Error())
		}
		if pw == "" {
			return "", needed("--password-stdin read an empty line: write the SSH password to stdin")
		}
		return pw, nil
	}
	if !env.StdinTTY || env.ReadSecret == nil {
		return "", errPasswordNeeded
	}
	pw, err := env.ReadSecret("SSH password for " + s.user + "@" + s.host + ": ")
	if err != nil || pw == "" {
		return "", needed("no SSH password was entered")
	}
	return pw, nil
}

// passphrase is the key's passphrase: one line of stdin with
// --key-pass-stdin; otherwise empty for a key that has none, and for a key
// that has one a no-echo prompt on a terminal. A key file that cannot be
// read is left for the dial to report.
func (s *sshFlags) passphrase(env Env) (string, error) {
	if s.keyPassStdin {
		phrase, err := stdinSecret(env, "Passphrase for "+s.key+": ")
		if err != nil {
			return "", needed("--key-pass-stdin could not read stdin: " + err.Error())
		}
		if phrase == "" {
			return "", needed("--key-pass-stdin read an empty line: write the key's passphrase to stdin")
		}
		return phrase, nil
	}
	path := s.key
	if strings.HasPrefix(path, "~/") {
		path = filepath.Join(env.Home, path[2:])
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return "", nil
	}
	var missing *ssh.PassphraseMissingError
	if _, err := ssh.ParseRawPrivateKey(pem); !errors.As(err, &missing) {
		return "", nil
	}
	if !env.StdinTTY || env.ReadSecret == nil {
		return "", noSource{needed("pass --key-pass-stdin: the key " + s.key + " has a passphrase and there is no terminal to ask for it")}
	}
	phrase, err := env.ReadSecret("Passphrase for " + s.key + ": ")
	if err != nil || phrase == "" {
		return "", needed("no passphrase was entered for " + s.key)
	}
	return phrase, nil
}

// stdinSecret is the one line --password-stdin or --key-pass-stdin reads:
// through the no-echo prompt when stdin is a terminal, so what is typed is
// never echoed, else from stdin as it is.
func stdinSecret(env Env, prompt string) (string, error) {
	if env.StdinTTY && env.ReadSecret != nil {
		return env.ReadSecret(prompt)
	}
	return readLine(env.Stdin)
}

// readLine reads one line from r a byte at a time, so nothing after it is
// consumed, and drops the line ending. End of input ends the line.
func readLine(r io.Reader) (string, error) {
	var b strings.Builder
	buf := make([]byte, 1)
	for {
		n, err := r.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				break
			}
			b.WriteByte(buf[0])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return strings.TrimSuffix(b.String(), "\r"), nil
}

// formFailure reports an error from sshFlags.form and answers the exit
// code: 2 for a usage error, else 1 under the error's own code, or
// password-needed when it carries none (a credential that could not be
// read). Every SSH command turns form's errors into its failure here.
func formFailure(env Env, jsonMode bool, err error) int {
	return fail(env, jsonMode, "password-needed", err)
}

// needed is a password-needed refusal with message.
func needed(message string) error {
	return &flow.CodedError{Code: "password-needed", Message: message}
}
