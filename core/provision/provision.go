// Package provision installs the HyperDrop server on a VPS over SSH: upload the
// server-source tarball + provision.sh, run it, translate the
// HYPERDROP-STEP/DONE/FAIL protocol into events (docs/api.md § Provisioning).
package provision

import (
	_ "embed"
	"fmt"
	"strconv"
	"strings"
)

//go:embed provision.sh
var Script string

const (
	RemoteTarballPath = "/tmp/hyperdrop-server-src.tar.gz"
	RemoteScriptPath  = "/tmp/hyperdrop-provision.sh"
)

type Auth struct {
	Password      string
	KeyPEM        string
	KeyPassphrase string
}

type Request struct {
	Host   string
	Port   int
	User   string
	Auth   Auth
	Token  string
	AcmeCA string
}

type Event struct {
	Kind  string
	N     int
	Label string
	Line  string
}

type Session interface {
	Upload(data []byte, remotePath string) error
	Execute(cmd string, onLine func(string)) (exit int, err error)
	Close()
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
	Dialer  Dialer
	Tarball []byte
	Script  string
}

func (p *Provisioner) Provision(req Request, onEvent func(Event)) error {
	port := req.Port
	if port == 0 {
		port = 22
	}
	user := req.User
	if user == "" {
		user = "root"
	}
	script := p.Script
	if script == "" {
		script = Script
	}
	session, err := p.Dialer.Connect(req.Host, port, user, req.Auth)
	if err != nil {
		return err
	}
	defer session.Close()
	if err := session.Upload(p.Tarball, RemoteTarballPath); err != nil {
		return err
	}
	if err := session.Upload([]byte(script), RemoteScriptPath); err != nil {
		return err
	}
	sawDone := false
	failLabel := ""
	var tail []string
	exit, err := session.Execute(Command(req), func(line string) {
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
	})
	if err != nil {
		return err
	}
	if exit != 0 || !sawDone {
		label := failLabel
		if label == "" {
			label = fmt.Sprintf("exit %d", exit)
		}
		return &ScriptError{Label: label, Tail: tail}
	}
	onEvent(Event{Kind: "done"})
	return nil
}

func Command(req Request) string {
	env := []string{"HYPERDROP_TOKEN=" + shellQuote(req.Token)}
	if IsPublicIPv4(req.Host) {
		env = append(env, "HYPERDROP_IP="+shellQuote(req.Host))
	}
	if req.AcmeCA != "" {
		env = append(env, "HYPERDROP_ACME_CA="+shellQuote(req.AcmeCA))
	}
	return strings.Join(env, " ") + " sh " + RemoteScriptPath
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
