package provision

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"hyperdrop/core/compatwindow"
	"hyperdrop/core/releasemanifest"
)

// autoUpdateBox answers the first check as a box running version, with the
// volume secret secret, and the subcommand with state.
func autoUpdateBox(version, secret, state string) *resetSession {
	s := &resetSession{}
	s.answer("AUTO-NO-SYSTEMD", 0, "AUTO-VERSION:"+version, "AUTO-SECRET:"+base64.StdEncoding.EncodeToString([]byte(secret)))
	s.answer(" auto-update", 0, state)
	return s
}

func (s *resetSession) ran(substr string) bool {
	for _, c := range s.execs {
		if strings.Contains(c, substr) {
			return true
		}
	}
	return false
}

func TestAutoUpdateTurnsTheSwitchAndSignalsOnlyWhenOn(t *testing.T) {
	on, off := true, false
	s := autoUpdateBox(AutoUpdateSince, "k", "on")
	res, err := AutoUpdate(resetDialer{s}, AutoUpdateOptions{Host: "h", User: "root", Set: &on,
		ExpectServerID: DeriveServerID([]byte("k"))})
	if err != nil || !res.On || res.Version != AutoUpdateSince {
		t.Fatalf("on: %+v, %v", res, err)
	}
	if !s.ran("auto-update on") || !s.ran("as_svc env HYPERDROP_DATA=/var/lib/hyperdrop") {
		t.Errorf("the subcommand did not run as the service account: %q", s.execs)
	}
	if !s.ran("--signal=SIGUSR1 hyperdrop") {
		t.Error("a switch turned on did not signal the running server")
	}
	if s.ran("systemctl stop") {
		t.Error("the service was stopped")
	}

	s = autoUpdateBox(AutoUpdateSince, "k", "off")
	res, err = AutoUpdate(resetDialer{s}, AutoUpdateOptions{Host: "h", User: "root", Set: &off})
	if err != nil || res.On || !s.ran("auto-update off") || s.ran("SIGUSR1") {
		t.Fatalf("off: %+v, %v, %q", res, err, s.execs)
	}

	s = autoUpdateBox(AutoUpdateSince, "k", "on")
	res, err = AutoUpdate(resetDialer{s}, AutoUpdateOptions{Host: "h", User: "root"})
	if err != nil || !res.On || s.ran("auto-update on") || s.ran("auto-update off") || s.ran("SIGUSR1") {
		t.Fatalf("read: %+v, %v, %q", res, err, s.execs)
	}
}

// An older server reads the unknown subcommand as "start a server", so it is
// refused on its version before the subcommand is run at all.
func TestAutoUpdateRefusesAServerTooOldBeforeRunningTheSubcommand(t *testing.T) {
	on := true
	s := autoUpdateBox("1.1.0", "k", "on")
	_, err := AutoUpdate(resetDialer{s}, AutoUpdateOptions{Host: "h", User: "root", Set: &on})
	if !errors.Is(err, ErrAutoUpdateTooOld) {
		t.Fatalf("err = %v", err)
	}
	if s.ran(" auto-update") {
		t.Errorf("the subcommand ran on a server that does not know it: %q", s.execs)
	}
	s = autoUpdateBox("", "k", "on")
	if _, err := AutoUpdate(resetDialer{s}, AutoUpdateOptions{Host: "h", User: "root"}); err == nil || s.ran(" auto-update") {
		t.Fatalf("a box with no server: %v, %q", err, s.execs)
	}
}

// A build that is not official reports why next to the switch, and refuses
// to turn it.
func TestAutoUpdateCarriesWhyAServerCannotUpdateItself(t *testing.T) {
	s := autoUpdateBox(AutoUpdateSince, "k", "on")
	s.answers[1].lines = []string{"on", "unavailable: this server is not an official HyperDrop build, so it does not install updates on its own"}
	res, err := AutoUpdate(resetDialer{s}, AutoUpdateOptions{Host: "h", User: "root"})
	if err != nil || !res.On || !strings.Contains(res.Unavailable, "not an official") {
		t.Fatalf("read: %+v, %v", res, err)
	}
	on := true
	s = &resetSession{}
	s.answer("AUTO-NO-SYSTEMD", 0, "AUTO-VERSION:"+AutoUpdateSince)
	s.answer(" auto-update", 3, "auto-update: this server is not an official HyperDrop build, so it does not install updates on its own")
	_, err = AutoUpdate(resetDialer{s}, AutoUpdateOptions{Host: "h", User: "root", Set: &on})
	if !errors.Is(err, ErrAutoUpdateUnavailable) || !strings.Contains(err.Error(), "not an official") || s.ran("SIGUSR1") {
		t.Fatalf("set: %v, %q", err, s.execs)
	}
}

// Server Management refuses every server older than AutoUpdateSince over SSH,
// so it is never above the server this tree releases.
func TestAutoUpdateSinceIsNoNewerThanTheReleasedServer(t *testing.T) {
	if releasemanifest.Less(compatwindow.Contract, AutoUpdateSince) {
		t.Fatalf("AutoUpdateSince %s is above the server this tree releases, %s", AutoUpdateSince, compatwindow.Contract)
	}
}

func TestAutoUpdateRefusesTheWrongServer(t *testing.T) {
	on := true
	s := autoUpdateBox(AutoUpdateSince, "another", "on")
	_, err := AutoUpdate(resetDialer{s}, AutoUpdateOptions{Host: "h", User: "root", Set: &on,
		ExpectServerID: DeriveServerID([]byte("k"))})
	if !errors.Is(err, ErrWrongServer) || s.ran(" auto-update") {
		t.Fatalf("err = %v, execs %q", err, s.execs)
	}
}

func TestAutoUpdateUsesSudoForNonRootAndRefusesNonSystemd(t *testing.T) {
	s := autoUpdateBox(AutoUpdateSince, "k", "on")
	if _, err := AutoUpdate(resetDialer{s}, AutoUpdateOptions{Host: "h", User: "deploy"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range s.execs {
		if !strings.HasPrefix(c, "sudo -n ") {
			t.Errorf("not through sudo: %q", c)
		}
	}
	s = &resetSession{}
	s.answer("AUTO-NO-SYSTEMD", 0, "AUTO-NO-SYSTEMD")
	if _, err := AutoUpdate(resetDialer{s}, AutoUpdateOptions{Host: "h", User: "root"}); err == nil || !strings.Contains(err.Error(), "systemd") {
		t.Fatalf("err = %v", err)
	}
}
