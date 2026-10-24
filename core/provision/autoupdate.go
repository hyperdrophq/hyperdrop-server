package provision

// The automatic-update switch over SSH, for an owner who holds the box but
// no administrator's sign-in. Root on the box already outranks every
// administrator, so this does over SSH what an administrator's switch in
// the apps does over the API: the server's own auto-update subcommand,
// run as the service account beside the running server, then SIGUSR1 so a
// switch turned on checks for a release at once.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"hyperdrop/core/releasemanifest"
)

// AutoUpdateSince is the first server release whose binary knows the
// auto-update subcommand. An older binary reads an argument it does not
// know as "start a server", so its version is asked first and such a box is
// refused before the subcommand is ever run.
const AutoUpdateSince = "1.1.1"

// ErrAutoUpdateUnavailable: the box's server never installs an update on its
// own (a build that is not official), so it refuses to turn the switch.
var ErrAutoUpdateUnavailable = errors.New("this server cannot install updates on its own")

// ErrAutoUpdateTooOld: the box runs a server older than AutoUpdateSince.
var ErrAutoUpdateTooOld = errors.New("this server is too old to change automatic updates over SSH: update it first (Update Server in HyperDrop), or change the switch in HyperDrop signed in as an administrator")

type AutoUpdateOptions struct {
	// Ctx ends the run between its steps. Nil is context.Background().
	Ctx  context.Context
	Host string
	Port int
	// User is the SSH login: root, or a user with passwordless sudo.
	User string
	Auth Auth
	// Set turns the switch on or off; nil only reads it.
	Set *bool
	// ExpectServerID, when set, requires the box's derived identity to match
	// before anything is read or changed (ErrWrongServer otherwise).
	ExpectServerID string
	// OnStep (optional) names each phase as it starts: connect, check,
	// switch, notify.
	OnStep func(label string)
}

type AutoUpdateResult struct {
	// On is the switch as the box holds it after the run.
	On bool
	// Version is the installed server's version.
	Version string
	// Unavailable, when set, is why this server never installs an update on
	// its own whatever the switch says (a build that is not official); such a
	// server refuses to turn the switch, as its API does.
	Unavailable string
}

// AutoUpdate connects over SSH, checks the box (systemd, its identity, a
// server new enough), then reads or turns the automatic-update switch.
// The service keeps running throughout.
func AutoUpdate(d Dialer, o AutoUpdateOptions) (AutoUpdateResult, error) {
	ctx := orBackground(o.Ctx)
	step := o.OnStep
	if step == nil {
		step = func(string) {}
	}
	run := func(session Session, cmd string) (lines []string, exit int, err error) {
		wrapped := "sh -c '" + cmd + "'"
		if o.User != "root" {
			wrapped = "sudo -n " + wrapped
		}
		exit, err = session.Execute(wrapped, func(l string) { lines = append(lines, l) })
		return lines, exit, err
	}

	step("connect")
	session, err := ConnectContext(ctx, d, o.Host, o.Port, o.User, o.Auth)
	if err != nil {
		return AutoUpdateResult{}, err
	}
	defer session.Close()

	step("check")
	var pre []string
	if err := preflight(ctx, session, "the first check", func() error {
		var err error
		pre, _, err = run(session, `command -v systemctl >/dev/null 2>&1 || { echo AUTO-NO-SYSTEMD; exit 0; }; `+
			`test -x `+remoteBin+` && echo AUTO-VERSION:$(`+remoteBin+` version 2>/dev/null); `+
			asServiceFunction+`test -f `+remoteDataDir+`/secret && echo AUTO-SECRET:$(as_svc base64 `+remoteDataDir+`/secret | tr -d "\n") || true`)
		return err
	}); err != nil {
		return AutoUpdateResult{}, err
	}
	version, secretB64 := "", ""
	for _, l := range pre {
		l = strings.TrimSpace(l)
		if l == "AUTO-NO-SYSTEMD" {
			return AutoUpdateResult{}, errors.New("this server does not run under systemd: a NAS is updated in Package Center, and its server never installs an update on its own")
		}
		if rest, ok := strings.CutPrefix(l, "AUTO-VERSION:"); ok {
			version = strings.TrimSpace(rest)
		}
		if rest, ok := strings.CutPrefix(l, "AUTO-SECRET:"); ok {
			secretB64 = rest
		}
	}
	if o.ExpectServerID != "" {
		secret, derr := base64.StdEncoding.DecodeString(secretB64)
		if secretB64 == "" || derr != nil {
			return AutoUpdateResult{}, fmt.Errorf("could not read this machine's HyperDrop identity to verify it is %s: refusing to change anything", o.Host)
		}
		if got := DeriveServerID(secret); got != o.ExpectServerID {
			return AutoUpdateResult{}, fmt.Errorf("%w: %s reports identity %s, expected %s",
				ErrWrongServer, o.Host, got, o.ExpectServerID)
		}
	}
	if !releasemanifest.Valid(version) {
		return AutoUpdateResult{}, fmt.Errorf("no HyperDrop server is installed at %s on this machine", remoteBin)
	}
	if releasemanifest.Less(version, AutoUpdateSince) {
		return AutoUpdateResult{Version: version}, ErrAutoUpdateTooOld
	}
	if err := ctx.Err(); err != nil {
		return AutoUpdateResult{}, err
	}

	arg := ""
	if o.Set != nil {
		step("switch")
		arg = " off"
		if *o.Set {
			arg = " on"
		}
	}
	lines, exit, err := run(session, asServiceFunction+"as_svc env HYPERDROP_DATA="+remoteDataDir+" "+remoteBin+" auto-update"+arg)
	switch {
	case err != nil:
		return AutoUpdateResult{}, remoteFail("reading the automatic-update switch", lines, exit, err)
	case exit == 3:
		return AutoUpdateResult{Version: version}, fmt.Errorf("%w: %s", ErrAutoUpdateUnavailable, strings.TrimPrefix(lastLine(lines), "auto-update: "))
	case exit != 0:
		return AutoUpdateResult{}, remoteFail("reading the automatic-update switch", lines, exit, nil)
	}
	res, state := AutoUpdateResult{Version: version}, ""
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if rest, ok := strings.CutPrefix(l, "unavailable: "); ok {
			res.Unavailable = rest
		} else if l == "on" || l == "off" {
			state = l
		}
	}
	switch state {
	case "on":
		res.On = true
	case "off":
	default:
		return AutoUpdateResult{}, remoteFail("reading the automatic-update switch", lines, exit, nil)
	}
	if o.Set != nil && res.On {
		// The running server checks at once on SIGUSR1; one that is not
		// running checks at its next boot anyway.
		step("notify")
		run(session, "systemctl kill --kill-whom=main --signal=SIGUSR1 "+remoteUnit+" 2>/dev/null || true")
	}
	return res, nil
}

func lastLine(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return lines[len(lines)-1]
}
