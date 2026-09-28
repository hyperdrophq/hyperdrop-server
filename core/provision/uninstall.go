package provision

// Removing HyperDrop from a box is the provisioner script run in reverse:
// HYPERDROP_UNINSTALL=1 stops and removes the service, its update units, the
// binary and the configuration; HYPERDROP_PURGE=1 also deletes the data
// directory and the service user. Nothing here touches DNS, a free name or
// the box's own login.

import (
	"context"
	"fmt"
	"strings"
)

const remoteUninstallScript = "/tmp/hyperdrop-uninstall.sh"

type UninstallOptions struct {
	// Ctx ends the uninstall between its steps and while its script runs,
	// answering Ctx.Err(); a script already running on the box is not told
	// to stop. Nil is context.Background().
	Ctx  context.Context
	Host string
	Port int
	// User is the SSH login: root, or a user with passwordless sudo.
	User string
	Auth Auth
	// Purge also deletes the data directory and the service user.
	Purge bool
	// OnStep (optional) names each phase as it starts: connect, remove.
	OnStep func(label string)
}

// Uninstall uploads the provisioner script and runs it with the uninstall
// variables set inside the elevated shell: `sudo VAR=x cmd` is subject to
// the sudoers env policy, and a dropped HYPERDROP_UNINSTALL would make the
// script INSTALL the server instead of removing it.
func Uninstall(d Dialer, o UninstallOptions) error {
	ctx := orBackground(o.Ctx)
	step := o.OnStep
	if step == nil {
		step = func(string) {}
	}
	step("connect")
	session, err := ConnectContext(ctx, d, o.Host, o.Port, o.User, o.Auth)
	if err != nil {
		return err
	}
	defer session.Close()
	if err := runCtx(ctx, session, func() error { return session.Upload([]byte(Script), remoteUninstallScript) }); err != nil {
		if ctx.Err() != nil {
			return err
		}
		return fmt.Errorf("uploading the uninstall script: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	step("remove")
	env := "HYPERDROP_UNINSTALL=1"
	if o.Purge {
		env += " HYPERDROP_PURGE=1"
	}
	inner := env + " sh " + remoteUninstallScript
	cmd := inner
	if NeedsSudo(o.User) {
		// -n fails fast if sudo wants a password: a prompt would hang a
		// no-PTY exec forever.
		cmd = "sudo -n sh -c '" + inner + "'"
	}
	var lines []string
	exit := 0
	err = runCtx(ctx, session, func() error {
		var err error
		exit, err = session.Execute(cmd, func(l string) { lines = append(lines, l) })
		return err
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	session.Execute("rm -f "+remoteUninstallScript, func(string) {})
	if err != nil {
		return fmt.Errorf("removing HyperDrop: %w", err)
	}
	if exit != 0 || !hasLine(lines, "HYPERDROP-DONE") {
		return remoteFail("removing HyperDrop", lines, exit, nil)
	}
	return nil
}

// hasLine reports whether any output line, trimmed, equals want.
func hasLine(lines []string, want string) bool {
	for _, l := range lines {
		if strings.TrimSpace(l) == want {
			return true
		}
	}
	return false
}
