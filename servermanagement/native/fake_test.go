package native

import (
	"fmt"
	"strings"

	"hyperdrop/core/provision"
)

// session speaks enough of the box for Check, the provisioner's detached run
// and the reset and uninstall scripts: each command answers from the first
// matching rule.
type session struct {
	cmds     []string
	uploads  map[string][]byte
	sudoExit int
	arch     string   // `uname -m`
	probe    []string // the whole arch probe's answer, when set
	lines    []string // the provisioning log a poll serves
	log      []string // the server log the check reads
	exit     int
}

func (s *session) Upload(data []byte, p string) error {
	if s.uploads == nil {
		s.uploads = map[string][]byte{}
	}
	s.uploads[p] = data
	return nil
}

// isProbe reports whether cmd is the install's probe, in root's form or a
// sudo login's.
func isProbe(cmd string) bool {
	return cmd == provision.ArchProbeCommand || cmd == provision.ArchProbeSudoCommand
}

func (s *session) Execute(cmd string, onLine func(string)) (int, error) {
	s.cmds = append(s.cmds, cmd)
	switch {
	case strings.Contains(cmd, "UNSAFE"):
		onLine("READY")
	case isProbe(cmd) && s.probe != nil:
		for _, l := range s.probe {
			onLine(l)
		}
	case isProbe(cmd):
		arch := s.arch
		if arch == "" {
			arch = "x86_64"
		}
		onLine(arch)
	case strings.HasPrefix(cmd, "uname"):
		onLine("Linux 6.1.0")
	case strings.HasPrefix(cmd, provision.SudoCheckCommand):
		return s.sudoExit, nil
	case strings.Contains(cmd, "logs --tail"):
		for _, l := range s.log {
			onLine(l)
		}
	case strings.Contains(cmd, "nohup"):
		onLine("STARTED")
	default:
		for _, l := range s.lines {
			onLine(l)
		}
		onLine(fmt.Sprintf("HYPERDROP-POLL:%d:%d:dead", len(s.lines), s.exit))
	}
	return 0, nil
}

func (s *session) Close() {}

// dialer hands out one session and records what it was asked to dial.
type dialer struct {
	s      *session
	err    error
	dials  []string
	auths  []provision.Auth
	learnt *provision.HostKeys
}

func (d *dialer) Connect(host string, port int, user string, auth provision.Auth) (provision.Session, error) {
	d.dials = append(d.dials, fmt.Sprintf("%s@%s:%d", user, host, port))
	d.auths = append(d.auths, auth)
	if d.err != nil {
		return nil, d.err
	}
	return d.s, nil
}

// withDialer is an Actions whose every dial goes to d.
func withDialer(t interface{ TempDir() string }, d *dialer) *Actions {
	a := New(t.TempDir(), t.TempDir(), 9)
	a.Dial = func(hk *provision.HostKeys) provision.Dialer { d.learnt = hk; return d }
	return a
}
