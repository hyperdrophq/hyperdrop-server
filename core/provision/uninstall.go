package provision

// Removing HyperDrop from a box is the provisioner script run in reverse:
// HYPERDROP_UNINSTALL=1 stops and removes the service, its update units, the
// binary and the configuration; HYPERDROP_PURGE=1 also deletes the data
// directory and the service user. Nothing here touches DNS, a free name or
// the box's own login.

import (
	"fmt"
	"strings"
)

const remoteUninstallScript = "/tmp/hyperdrop-uninstall.sh"

type UninstallOptions struct {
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
	step := o.OnStep
	if step == nil {
		step = func(string) {}
	}
	step("connect")
	session, err := d.Connect(o.Host, o.Port, o.User, o.Auth)
	if err != nil {
		return err
	}
	defer session.Close()
	if err := session.Upload([]byte(Script), remoteUninstallScript); err != nil {
		return fmt.Errorf("uploading the uninstall script: %w", err)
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
	exit, err := session.Execute(cmd, func(l string) { lines = append(lines, l) })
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
