package native

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"hyperdrop/core/provision"
	"hyperdrop/servermanagement/flow"
)

// SSHKeys lists the private key files in ~/.ssh: every regular file whose
// first bytes open a PEM block, public halves excluded.
func (a *Actions) SSHKeys(context.Context) []string {
	dir := filepath.Join(a.Home, ".ssh")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.Type().IsRegular() || strings.HasSuffix(e.Name(), ".pub") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		head := make([]byte, 16)
		n, _ := io.ReadFull(f, head)
		f.Close()
		if strings.HasPrefix(string(head[:n]), "-----BEGIN ") {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// auth is the SSH credential a connection form names.
func (a *Actions) auth(f flow.ConnectForm) (provision.Auth, error) {
	switch f.Auth {
	case "agent":
		return provision.Auth{Agent: true}, nil
	case "key":
		p := f.KeyPath
		if strings.HasPrefix(p, "~/") {
			p = filepath.Join(a.Home, p[2:])
		}
		pem, err := os.ReadFile(p)
		if err != nil {
			return provision.Auth{}, &flow.CodedError{Code: "ssh-key", Message: "cannot read the key file " + f.KeyPath}
		}
		return provision.Auth{KeyPEM: string(pem), KeyPassphrase: f.KeyPassphrase}, nil
	}
	return provision.Auth{Password: f.Password}, nil
}

// Check dials the box, reads `uname -sr` and, for a user other than root,
// requires passwordless sudo, which a detached install needs. A form with
// AdoptHostKey trusts its HostKey as the box's new key: the dial replaces
// the recorded one in known_hosts, and the listed row stores it once the
// check passes. A passing check also stores the key the box presented on
// a listed row that records none, so the row pins it from then on. The
// dial and each question are bounded, and when ctx ends the session is
// closed and Check answers ctx.Err() at once.
func (a *Actions) Check(ctx context.Context, f flow.ConnectForm) (flow.CheckResult, error) {
	res, _, err := a.check(ctx, f)
	return res, err
}

// check is Check that also answers the fingerprint of the key the box
// presented and the dial verified, which known_hosts holds once a dial
// passes ("" when a dialer records nothing).
func (a *Actions) check(ctx context.Context, f flow.ConnectForm) (flow.CheckResult, string, error) {
	res, fingerprint, err := a.dialCheck(ctx, f)
	if err != nil {
		return res, "", err
	}
	switch {
	case f.AdoptHostKey:
		if err := a.recordHostKey(f.Host, f.Port, f.HostKey, true); err != nil {
			return flow.CheckResult{}, "", &flow.CodedError{Code: "list-failed",
				Message: "the new host key is trusted, but the server list could not record it: " + err.Error()}
		}
	case fingerprint != "":
		if err := a.recordHostKey(f.Host, f.Port, fingerprint, false); err != nil {
			return flow.CheckResult{}, "", &flow.CodedError{Code: "list-failed",
				Message: "the check passed, but the server list could not record the host key: " + err.Error()}
		}
	}
	return res, fingerprint, nil
}

// dialCheck is check without the row update.
func (a *Actions) dialCheck(ctx context.Context, f flow.ConnectForm) (flow.CheckResult, string, error) {
	auth, err := a.auth(f)
	if err != nil {
		return flow.CheckResult{}, "", err
	}
	p, err := a.plan(f, nil, f.AdoptHostKey)
	if err != nil {
		return flow.CheckResult{}, "", err
	}
	s, err := provision.ConnectContext(ctx, a.dialer(p), f.Host, f.Port, f.User, auth)
	if err != nil {
		return flow.CheckResult{}, "", p.sshError(err)
	}
	defer s.Close()
	fingerprint, err := p.hk.Recorded(f.Host, f.Port)
	if err != nil {
		return flow.CheckResult{}, "", err
	}
	res, err := a.checkSession(ctx, s, f)
	return res, fingerprint, err
}

// checkSession asks the connected box for its kernel and, for a user other
// than root, whether sudo runs without a password.
func (a *Actions) checkSession(ctx context.Context, s provision.Session, f flow.ConnectForm) (flow.CheckResult, error) {
	uname := ""
	if _, err := provision.ExecuteContext(ctx, s, "uname", "uname -sr", func(l string) {
		if uname == "" {
			uname = l
		}
	}); err != nil {
		return flow.CheckResult{}, err
	}
	sudo := "root"
	if provision.NeedsSudo(f.User) {
		exit, err := provision.ExecuteContext(ctx, s, "the sudo check", provision.SudoCheckCommand, func(string) {})
		if err != nil {
			return flow.CheckResult{}, err
		}
		if exit != 0 {
			return flow.CheckResult{}, fmt.Errorf("user %q can't run sudo without a password: HyperDrop needs root privileges to install. Add '%s ALL=(ALL) NOPASSWD:ALL' via visudo, or use the root user", f.User, f.User)
		}
		sudo = "ok"
	}
	// The installed server's own log, for support: read with the binary
	// itself, which knows the rotated set, and only when one is installed.
	// Root reads it directly; anyone else through the sudo the check just
	// proved.
	var log strings.Builder
	cmd := provision.ServerLogCommand
	if provision.NeedsSudo(f.User) {
		cmd = "sudo -n " + cmd
	}
	if _, err := provision.ExecuteContext(ctx, s, "the server log", "test -x "+provision.InstalledServerBinary+" && "+cmd+" || true", func(l string) {
		log.WriteString(l)
		log.WriteByte('\n')
	}); err != nil {
		return flow.CheckResult{}, err
	}
	return flow.CheckResult{Uname: uname, Sudo: sudo, Log: log.String()}, nil
}

// numbered turns a provisioner's OnStep labels into numbered step events.
func numbered(labels []string, onEvent func(flow.Event)) func(string) {
	return func(label string) {
		for i, l := range labels {
			if l == label {
				onEvent(flow.Event{Kind: "step", N: i + 1, Of: len(labels), Label: label})
				return
			}
		}
	}
}

// ResetSecondFactor runs provision.Reset2FA on f's box. A box the server
// list holds is held to the identity its row recorded.
func (a *Actions) ResetSecondFactor(ctx context.Context, f flow.ConnectForm, account string, onEvent func(flow.Event)) (flow.ResetResult, error) {
	auth, err := a.auth(f)
	if err != nil {
		return flow.ResetResult{}, err
	}
	p, err := a.plan(f, nil, false)
	if err != nil {
		return flow.ResetResult{}, err
	}
	res, err := provision.Reset2FA(a.dialer(p), provision.Reset2FAOptions{Ctx: ctx,
		Host: f.Host, Port: f.Port, User: f.User, Auth: auth, Account: account,
		ExpectServerID: a.rowServerID(f.Host, f.Port),
		OnStep:         numbered([]string{"connect", "stop", "edit", "start", "verify"}, onEvent),
	})
	if err != nil {
		return flow.ResetResult{}, rescueError(p, err)
	}
	return flow.ResetResult{Account: account, AlreadyOff: res.AlreadyOff}, nil
}

func (a *Actions) Uninstall(ctx context.Context, f flow.ConnectForm, purge bool, onEvent func(flow.Event)) error {
	auth, err := a.auth(f)
	if err != nil {
		return err
	}
	p, err := a.plan(f, nil, false)
	if err != nil {
		return err
	}
	if err := p.sshError(provision.Uninstall(a.dialer(p), provision.UninstallOptions{Ctx: ctx,
		Host: f.Host, Port: f.Port, User: f.User, Auth: auth, Purge: purge,
		OnStep: numbered([]string{"connect", "remove"}, onEvent),
	})); err != nil {
		return err
	}
	a.forgetRow(onEvent, f.Host, f.Port)
	return nil
}
