package provision

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A login other than root cannot read the service's data directory, so its
// probe asks through sudo: the admins, the domain and the database of an
// existing install are found before anything is uploaded, as for root.
func TestASudoLoginProbesThroughSudo(t *testing.T) {
	if got := ArchProbeFor("root"); got != ArchProbeCommand {
		t.Fatalf("root's probe is %q", got)
	}
	if got := ArchProbeFor(""); got != ArchProbeCommand {
		t.Fatalf("the default login's probe is %q", got)
	}
	if got := ArchProbeFor("ubuntu"); got != ArchProbeSudoCommand {
		t.Fatalf("a sudo login's probe is %q", got)
	}

	probe := "aarch64\n" + VersionMarker + "1.9.0\n" + AdminMarker + "carol\n" + DataMarker + "\n"
	v := &fakeVPS{uploads: map[string][]byte{}, sudoProbeOutput: probe}
	err := newProv(v).Provision(Request{Host: "203.0.113.9", User: "ubuntu", Auth: Auth{Password: "pw"}, AdminPassword: "pw"}, func(Event) {})
	var se *ScriptError
	if !errors.As(err, &se) || se.Label != "admin-exists" {
		t.Fatalf("an install by a sudo login over an existing admin: %v", err)
	}
	if len(v.uploadOrder) != 0 {
		t.Fatalf("staged %v before the admin question", v.uploadOrder)
	}
	if len(v.execs) == 0 || v.execs[0] != ArchProbeSudoCommand {
		t.Fatalf("the first command was %q", v.execs)
	}
}

// A login whose sudo asks for a password is refused before anything is
// uploaded, with the sentence that says what to change.
func TestASudoThatAsksForAPasswordIsRefusedBeforeTheUpload(t *testing.T) {
	v := &fakeVPS{uploads: map[string][]byte{}, sudoProbeOutput: NoSudoMarker + "\n"}
	err := newProv(v).Provision(Request{Host: "203.0.113.9", User: "deploy", Auth: Auth{Password: "pw"}, AdminPassword: "pw"}, func(Event) {})
	var refused *NoSudoError
	if !errors.As(err, &refused) || refused.User != "deploy" {
		t.Fatalf("an install by a login whose sudo asks for a password: %v", err)
	}
	if !strings.Contains(err.Error(), "can't run sudo without a password") || !strings.Contains(err.Error(), "deploy ALL=(ALL) NOPASSWD:ALL") {
		t.Fatalf("the refusal says %q", err)
	}
	if len(v.uploadOrder) != 0 {
		t.Fatalf("staged %v for a login that cannot become root", v.uploadOrder)
	}
}

// The sudo form is one command line a real shell runs: under a sudo that
// answers without a password the probe runs inside it, and where sudo asks
// for one it prints NoSudoMarker and nothing else.
func TestTheSudoProbeRunsInARealShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a POSIX shell command")
	}
	for name, sudo := range map[string]string{
		"sudo answers": "#!/bin/sh\n[ \"$1\" = -n ] || exit 9\nshift\necho \"SUDO:$1\" >>\"$SUDO_LOG\"\nexec \"$@\"\n",
		"sudo refuses": "#!/bin/sh\necho \"SUDO-REFUSED\" >>\"$SUDO_LOG\"\nexit 1\n",
	} {
		t.Run(name, func(t *testing.T) {
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte(sudo), 0o755); err != nil {
				t.Fatal(err)
			}
			log := filepath.Join(t.TempDir(), "sudo.log")
			cmd := exec.Command("sh", "-c", ArchProbeSudoCommand)
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "SUDO_LOG="+log)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("the probe: %v\n%s", err, out)
			}
			calls, _ := os.ReadFile(log)
			ran := strings.Contains(string(calls), "SUDO:sh")
			if name == "sudo refuses" {
				if ran || strings.TrimSpace(string(out)) != NoSudoMarker {
					t.Fatalf("under a sudo that refused the probe printed %q (sudo saw %q)", out, calls)
				}
				return
			}
			want, _ := exec.Command("uname", "-m").Output()
			first, _, _ := strings.Cut(string(out), "\n")
			if first != strings.TrimSpace(string(want)) {
				t.Fatalf("the probe's first line is %q, want %q\n%s", first, strings.TrimSpace(string(want)), out)
			}
			if !ran {
				t.Fatalf("the probe did not run inside sudo: %s", calls)
			}
		})
	}
}
