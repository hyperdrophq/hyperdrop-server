package provision

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// sandboxRunStub is systemd-run on a box where the update service's sandbox
// works: it records its arguments in LOG, one a line, and runs the command
// after its options here, as the transient unit would.
const sandboxRunStub = `#!/bin/sh
printf '%s\n' "$@" >> LOG
while [ $# -gt 0 ]; do
    case "$1" in
    -p) shift 2 ;;
    -*) shift ;;
    *) break ;;
    esac
done
exec "$@"
`

// refusingRunStub is systemd-run on a box whose systemd refuses the sandbox.
const refusingRunStub = "#!/bin/sh\necho 'Unknown assignment' >&2\nexit 1\n"

// probeTools is a directory for the PATH of an install or a render under dir:
// systemd-run is systemdRun and systemctl answers every query, so neither
// reaches this machine's systemd.
func probeTools(t *testing.T, dir, systemdRun string) string {
	t.Helper()
	tools := filepath.Join(dir, "probe-tools")
	if err := os.MkdirAll(tools, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"systemd-run": strings.ReplaceAll(systemdRun, "LOG", filepath.Join(tools, "systemd-run.log")),
		"systemctl":   "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(tools, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return tools
}

// sandboxedLines are the update service's sandbox, in the order it writes
// them under [Service].
var sandboxedLines = []string{
	"NoNewPrivileges=yes",
	"ProtectHome=yes",
	"PrivateTmp=yes",
	"ProtectSystem=strict",
	"ReadWritePaths=/usr/local/bin /usr/local/lib/hyperdrop /etc/systemd/system /var/lib/hyperdrop",
}

// unsandboxedUpdateService is the update service a box keeps where the
// sandbox does not work.
const unsandboxedUpdateService = `[Unit]
Description=Install a staged HyperDrop server binary
[Service]
Type=oneshot
ExecStart=/usr/local/lib/hyperdrop/update.sh
TimeoutStartSec=30min
`

// renderUpdateService prints the update service, with its sandbox or
// without.
func renderUpdateService(t *testing.T, sandboxed bool) string {
	t.Helper()
	program := prelude(t, Script)
	if sandboxed {
		program += "update_sandbox=yes\n"
	}
	out, err := exec.Command("sh", "-c", program+"render_update_service\n").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return string(out)
}

// section answers the lines of one section of a unit.
func section(unit, name string) []string {
	var lines []string
	in := false
	for _, line := range strings.Split(unit, "\n") {
		if strings.HasPrefix(line, "[") {
			in = line == "["+name+"]"
			continue
		}
		if in && line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func contains(lines []string, want string) bool {
	for _, line := range lines {
		if line == want {
			return true
		}
	}
	return false
}

// The update service writes only what the updater writes, and where the
// sandbox does not work it carries neither the sandbox nor the start limit.
func TestTheUpdateServiceIsSandboxed(t *testing.T) {
	service := section(renderUpdateService(t, true), "Service")
	for _, want := range sandboxedLines {
		if !contains(service, want) {
			t.Errorf("the update service has no %q under [Service]:\n%s", want, strings.Join(service, "\n"))
		}
	}
	if got := renderUpdateService(t, false); got != unsandboxedUpdateService {
		t.Errorf("the unsandboxed update service is\n%s", got)
	}
}

// A path unit whose service has hit its start limit stops watching, and no
// update reaches the box until someone logs in, so the limit outlasts any
// run of honest triggers.
func TestTheUpdateServiceStartLimitIsGenerous(t *testing.T) {
	unit := section(renderUpdateService(t, true), "Unit")
	for _, want := range []string{"StartLimitIntervalSec=1h", "StartLimitBurst=20"} {
		if !contains(unit, want) {
			t.Errorf("the update service has no %q under [Unit]:\n%s", want, strings.Join(unit, "\n"))
		}
	}
}

// probeProgram runs update_sandbox_works on the box under dir and prints
// what failed, or "works".
func probeProgram(t *testing.T, dir string) string {
	t.Helper()
	return boxPaths(prelude(t, Script), dir) +
		"if update_sandbox_works; then echo works; else echo \"failed: $sandbox_failed\"; fi\n"
}

// A box without systemd-run cannot prove the sandbox, so it keeps the unit
// without one.
func TestTheSandboxProbeNeedsSystemdRun(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command("/bin/sh", "-c", probeProgram(t, dir))
	cmd.Env = []string{"PATH=" + filepath.Join(dir, "nothing")}
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "failed: systemd-run" {
		t.Fatalf("%v: %s", err, out)
	}
}

// The probe runs under exactly the properties the unit carries, writes and
// removes a file in each path the unit lets the updater write, and leaves
// nothing behind.
func TestTheSandboxProbeRunsUnderTheUnitsProperties(t *testing.T) {
	b := newUpdaterBox(t, fakeServer("1.0.0", true))
	cmd := exec.Command("sh", "-c", probeProgram(t, b.dir))
	cmd.Env = append(os.Environ(), "PATH="+b.tools+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "works" {
		t.Fatalf("%v: %s", err, out)
	}
	args := strings.Split(b.read("systemd-run"), "\n")
	var props []string
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-p" {
			props = append(props, args[i+1])
		}
	}
	want := boxPaths(strings.Join(sandboxedLines, "\n"), b.dir)
	if got := strings.Join(props, "\n"); got != want {
		t.Errorf("the probe ran under\n%s\nthe unit carries\n%s", got, want)
	}
	if got := strings.Join(args[:3], " "); got != "--wait --pipe --quiet" || !strings.HasPrefix(args[3], "--unit=hyperdrop-sandbox-probe-") {
		t.Errorf("systemd-run %s", strings.Join(args[:4], " "))
	}
	if !strings.Contains(b.read("calls"), "reset-failed "+strings.TrimPrefix(args[3], "--unit=")+"\n") {
		t.Errorf("the probe's unit was not reset:\n%s", b.read("calls"))
	}
	for _, d := range []string{"bin", "lib", "systemd", "."} {
		if left, _ := filepath.Glob(filepath.Join(b.dir, d, ".hyperdrop-sandbox-probe.*")); len(left) != 0 {
			t.Errorf("the probe left %v", left)
		}
	}
	if !strings.Contains(b.read("calls"), "show -p Version\n") {
		t.Errorf("the probe asked systemd nothing:\n%s", b.read("calls"))
	}
}

// sandboxBox is a refresh box whose installed update service is the one
// without the sandbox.
func sandboxBox(t *testing.T) *updaterBox {
	t.Helper()
	b := refreshBox(t)
	b.write("systemd/hyperdrop-update.service", boxPaths(unsandboxedUpdateService, b.dir), 0o644)
	return b
}

// Where the probe passes, the refresh installs the sandboxed update service
// beside the other files, and nothing is recorded.
func TestTheRefreshInstallsTheSandboxedUnitWhenTheProbePasses(t *testing.T) {
	b := sandboxBox(t)
	out := b.run(b.releaseWith("1.0.1", Script))
	if !strings.Contains(out, "system files refreshed: hyperdrop.service hyperdrop-update.service") ||
		!strings.Contains(out, "update complete: 1.0.1 is serving") {
		t.Fatalf("output:\n%s", out)
	}
	if got, want := b.read("systemd/hyperdrop-update.service"), boxPaths(renderUpdateService(t, true), b.dir); got != want {
		t.Errorf("the update service is\n%s\nwant\n%s", got, want)
	}
	if refused := b.read("lib/refused"); refused != "" {
		t.Errorf("recorded: %q", refused)
	}
	b.noLeftovers()
}

// Where the probe fails, whatever failed, the box keeps the update service
// it has, the refusal record names what failed, and the other files are
// refreshed as before.
func TestTheRefreshKeepsTheOldUpdateUnitWhenTheProbeFails(t *testing.T) {
	realMktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		setup  func(b *updaterBox)
		failed string
	}{
		"systemd refuses a property": {
			setup:  func(b *updaterBox) { b.write("tools/systemd-run", refusingRunStub, 0o755) },
			failed: "systemd-run",
		},
		"systemd-run runs nothing": {
			setup:  func(b *updaterBox) { b.write("tools/systemd-run", "#!/bin/sh\nexit 0\n", 0o755) },
			failed: "systemd-run",
		},
		"the probe says ok but its unit fails": {
			setup:  func(b *updaterBox) { b.write("tools/systemd-run", "#!/bin/sh\necho ok\nexit 1\n", 0o755) },
			failed: "systemd-run",
		},
		"a path it must write is read-only": {
			setup: func(b *updaterBox) {
				// mktemp fails in dir/systemd alone, as on a read-only mount.
				b.write("tools/mktemp", "#!/bin/sh\nfor a; do t=$a; done\n[ \"${t%/*}\" != "+
					shellQuote(filepath.Join(b.dir, "systemd"))+" ] || exit 1\nexec "+shellQuote(realMktemp)+" \"$@\"\n", 0o755)
			},
			failed: "SYSTEMD",
		},
		"systemd does not answer": {
			setup: func(b *updaterBox) {
				if err := os.Rename(filepath.Join(b.tools, "systemctl"), filepath.Join(b.tools, "systemctl.real")); err != nil {
					t.Fatal(err)
				}
				b.write("tools/systemctl", "#!/bin/sh\n[ \"$*\" != 'show -p Version' ] || exit 1\nexec "+
					shellQuote(filepath.Join(b.tools, "systemctl.real"))+" \"$@\"\n", 0o755)
			},
			failed: "systemctl",
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := sandboxBox(t)
			c.setup(b)
			failed := strings.ReplaceAll(c.failed, "SYSTEMD", filepath.Join(b.dir, "systemd"))
			before := b.read("systemd/hyperdrop-update.service")
			out := b.run(b.releaseWith("1.0.1", Script))
			if !strings.Contains(out, "hyperdrop-update.service runs without its sandbox: under it, "+failed+" failed") ||
				!strings.Contains(out, "system files refreshed: hyperdrop.service hyperdrop-update.path update.sh") ||
				!strings.Contains(out, "update complete: 1.0.1 is serving") {
				t.Fatalf("output:\n%s", out)
			}
			if got := b.read("systemd/hyperdrop-update.service"); got != before {
				t.Errorf("the update service changed:\n%s", got)
			}
			if refused := b.read("lib/refused"); refused != "update-sandbox: "+failed+"\n" {
				t.Errorf("recorded: %q", refused)
			}
			b.noLeftovers()

			// The next update probes again and records the same failure once.
			out = b.runUpdater(b.read("lib/update.sh"), b.releaseWith("1.0.2", Script))
			if !strings.Contains(out, "update complete: 1.0.2 is serving") {
				t.Fatalf("the box did not take its next update:\n%s", out)
			}
			if refused := b.read("lib/refused"); refused != "update-sandbox: "+failed+"\n" {
				t.Errorf("recorded: %q", refused)
			}
		})
	}
}

// A first install probes the same way: the sandboxed unit where the probe
// passes, and the unsandboxed one, saying why, where it fails.
func TestTheFirstInstallFallsBackToTheUnsandboxedUnit(t *testing.T) {
	dir := t.TempDir()
	out := installSystemFilesWith(t, Script, dir, "000001ffffffffff", "1024000", refusingRunStub)
	if !strings.Contains(out, "hyperdrop-update.service runs without its sandbox: under it, systemd-run failed") {
		t.Errorf("the install did not say why:\n%s", out)
	}
	got, err := os.ReadFile(filepath.Join(dir, "systemd", "hyperdrop-update.service"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != boxPaths(unsandboxedUpdateService, dir) {
		t.Errorf("the install wrote\n%s", got)
	}

	dir = t.TempDir()
	out = installSystemFilesWith(t, Script, dir, "000001ffffffffff", "1024000", sandboxRunStub)
	if strings.Contains(out, "without its sandbox") {
		t.Errorf("output:\n%s", out)
	}
	got, err = os.ReadFile(filepath.Join(dir, "systemd", "hyperdrop-update.service"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != boxPaths(renderUpdateService(t, true), dir) {
		t.Errorf("the install wrote\n%s", got)
	}
}

// The first update to carry the sandbox is refreshed by the updater the box
// already has, which knows nothing of it: the probe runs in the new binary's
// render, so that updater keeps the unsandboxed unit as well.
func TestAnUpdaterThatPredatesTheSandboxKeepsTheOldUpdateUnit(t *testing.T) {
	b := sandboxBox(t)
	b.write("tools/systemd-run", refusingRunStub, 0o755)
	updater := updaterScript(t, b.dir)
	start := strings.Index(updater, "    # The render names what failed under the update service's sandbox")
	end := strings.Index(updater, "    changed=\"\"\n")
	if start < 0 || end < start {
		t.Fatal("the updater does not record a failed sandbox probe")
	}
	older := updater[:start] + updater[end:]
	before := b.read("systemd/hyperdrop-update.service")
	out := b.runUpdater(older, b.releaseWith("1.0.1", Script))
	if !strings.Contains(out, "system files refreshed: hyperdrop.service hyperdrop-update.path update.sh") ||
		!strings.Contains(out, "update complete: 1.0.1 is serving") {
		t.Fatalf("output:\n%s", out)
	}
	if got := b.read("systemd/hyperdrop-update.service"); got != before {
		t.Errorf("the update service changed:\n%s", got)
	}
	b.noLeftovers()
}
