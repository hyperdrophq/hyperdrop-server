package provision

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// systemFiles maps each system file's name in the refresh's output directory
// to where it is installed under a box directory (boxPaths).
var systemFiles = map[string]string{
	"hyperdrop.service":        "systemd/hyperdrop.service",
	"hyperdrop-update.service": "systemd/hyperdrop-update.service",
	"hyperdrop-update.path":    "systemd/hyperdrop-update.path",
	"update.sh":                "lib/update.sh",
}

// prelude is provision.sh up to its uninstall section: its constants, its
// functions and the refresh's render mode.
func prelude(t *testing.T, script string) string {
	t.Helper()
	end := strings.Index(script, "# ---------------------------------------------------------------- uninstall\n")
	if end < 0 {
		t.Fatal("provision.sh has no uninstall section")
	}
	return script[:end]
}

// installLines are the lines with which an install writes the system files.
func installLines(t *testing.T, script string) string {
	t.Helper()
	const unit = "render_unit > \"$UNIT\"\n"
	start := strings.Index(script, "mkdir -p \"$(dirname \"$UPDATER\")\"\n")
	const last = "render_update_path > \"$UPDATE_PATH\"\n"
	end := strings.Index(script, last)
	if !strings.Contains(script, "\n"+unit) || start < 0 || end < start {
		t.Fatal("provision.sh does not write the system files from its render functions")
	}
	return unit + script[start:end+len(last)]
}

// installSystemFiles writes the system files under dir as an install of
// script does on a box whose CapBnd is mask and MemTotal memKB, where the
// update service's sandbox works.
func installSystemFiles(t *testing.T, script, dir, mask, memKB string) {
	t.Helper()
	installSystemFilesWith(t, script, dir, mask, memKB, sandboxRunStub)
}

// installSystemFilesWith is installSystemFiles on a box whose systemd-run is
// systemdRun, answering what the install printed.
func installSystemFilesWith(t *testing.T, script, dir, mask, memKB, systemdRun string) string {
	t.Helper()
	for _, d := range []string{"systemd", "lib", "bin"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "bin", "hyperdrop-server")); os.IsNotExist(err) {
		if err := os.WriteFile(filepath.Join(dir, "bin", "hyperdrop-server"), []byte(fakeServer("1.0.0", true)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	status, meminfo := filepath.Join(dir, "status"), filepath.Join(dir, "meminfo")
	if err := os.WriteFile(status, []byte("Name:\tsh\nCapBnd:\t"+mask+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(meminfo, []byte("MemTotal:       "+memKB+" kB\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	program := prelude(t, script) + "box_service_values >/dev/null\n" + installLines(t, script)
	program = strings.ReplaceAll(boxPaths(program, dir), "/proc/self/status", status)
	program = strings.ReplaceAll(program, "/proc/meminfo", meminfo)
	cmd := exec.Command("sh", "-c", program)
	cmd.Env = append(os.Environ(), "PATH="+probeTools(t, dir, systemdRun)+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the install's render failed: %v\n%s", err, out)
	}
	return string(out)
}

// renderRefresh runs script's render mode against the box under dir, as the
// root updater does, and answers the directory it rendered into.
func renderRefresh(t *testing.T, script, dir string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", boxPaths(script, dir))
	cmd.Env = append(os.Environ(), "HYPERDROP_SYSTEM_FILES="+out,
		"PATH="+probeTools(t, dir, sandboxRunStub)+":"+os.Getenv("PATH"))
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the render mode failed: %v\n%s", err, b)
	}
	return out
}

// An install and a refresh write the same bytes for the same box: a box with
// the bind capability, a container without it, and a box whose server.env
// moves the HTTP address (which no system file names).
func TestARefreshWritesWhatTheInstallWrote(t *testing.T) {
	for name, c := range map[string]struct{ mask, memKB, env string }{
		"a machine":                       {"000001ffffffffff", "2048000", ""},
		"a container without the cap":     {"000001fffffffbff", "512000", ""},
		"a tiny box":                      {"000001ffffffffff", "100000", ""},
		"a box with its own HTTP address": {"000001ffffffffff", "1024000", "HYPERDROP_HTTP_ADDR=:8080\n"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			installSystemFiles(t, Script, dir, c.mask, c.memKB)
			if c.env != "" {
				if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "etc", "server.env"), []byte(c.env), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			out := renderRefresh(t, Script, dir)
			for file, installed := range systemFiles {
				want, err := os.ReadFile(filepath.Join(dir, installed))
				if err != nil {
					t.Fatal(err)
				}
				got, err := os.ReadFile(filepath.Join(out, file))
				if err != nil {
					t.Fatalf("the refresh rendered no %s: %v", file, err)
				}
				if string(got) != string(want) {
					t.Errorf("%s: the refresh renders\n%s\nthe install wrote\n%s", file, got, want)
				}
			}
		})
	}
}

// A unit the refresh cannot read back is kept: it renders no service unit.
func TestARefreshKeepsAServiceUnitItCannotReadBack(t *testing.T) {
	for name, unit := range map[string]string{
		"a unit running as root": "[Service]\nUser=root\nEnvironment=GOMEMLIMIT=256MiB\n",
		"a unit with no ceiling": "[Service]\nUser=hyperdrop\n",
		"no unit":                "",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			installSystemFiles(t, Script, dir, "000001ffffffffff", "1024000")
			path := filepath.Join(dir, "systemd", "hyperdrop.service")
			if unit == "" {
				os.Remove(path)
			} else if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
				t.Fatal(err)
			}
			out := renderRefresh(t, Script, dir)
			if _, err := os.Stat(filepath.Join(out, "hyperdrop.service")); !os.IsNotExist(err) {
				t.Errorf("a service unit was rendered: %v", err)
			}
			if _, err := os.Stat(filepath.Join(out, "update.sh")); err != nil {
				t.Errorf("the updater was not rendered: %v", err)
			}
		})
	}
}

// olderScript is provision.sh as an earlier release might have written it:
// every system file differs from this one's.
func olderScript(t *testing.T) string {
	t.Helper()
	older := Script
	for old, repl := range map[string]string{
		"\nInaccessiblePaths=":                          "\n# InaccessiblePaths=",
		"# Installs a staged HyperDrop server binary.":  "# Installs a staged binary.",
		"Description=Watch for a staged HyperDrop":      "Description=Watch for a HyperDrop",
		"Description=Install a staged HyperDrop server": "Description=Install a HyperDrop server",
	} {
		if !strings.Contains(older, old) {
			t.Fatalf("provision.sh has no %q to vary", old)
		}
		older = strings.Replace(older, old, repl, 1)
	}
	return older
}

// refreshBox is an updater box whose system files an install of the older
// script wrote, with a script file for a fake binary's system-files to print.
func refreshBox(t *testing.T) *updaterBox {
	t.Helper()
	b := newUpdaterBox(t, fakeServer("1.0.0", true))
	installSystemFiles(t, olderScript(t), b.dir, "000001ffffffffff", "1024000")
	return b
}

// releaseWith is a fake server binary of version whose system-files prints
// script, as a release's binary prints the provisioner it embeds.
func (b *updaterBox) releaseWith(version, script string) string {
	b.t.Helper()
	path := filepath.Join(b.dir, "provision-"+version+".sh")
	if err := os.WriteFile(path, []byte(boxPaths(script, b.dir)), 0o644); err != nil {
		b.t.Fatal(err)
	}
	return strings.Replace(fakeServer(version, true), "esac\n", "system-files) cat "+shellQuote(path)+" ;;\nesac\n", 1)
}

// snapshot reads every system file installed under the box.
func (b *updaterBox) snapshot() map[string]string {
	b.t.Helper()
	got := map[string]string{}
	for file, installed := range systemFiles {
		got[file] = b.read(installed)
	}
	return got
}

// rendered answers what an install of script writes on the box, read from a
// separate box with the same values.
func rendered(t *testing.T, script string, b *updaterBox) map[string]string {
	t.Helper()
	other := t.TempDir()
	installSystemFiles(t, script, other, "000001ffffffffff", "1024000")
	got := map[string]string{}
	for file, installed := range systemFiles {
		body, err := os.ReadFile(filepath.Join(other, installed))
		if err != nil {
			t.Fatal(err)
		}
		got[file] = strings.ReplaceAll(string(body), other, b.dir)
	}
	return got
}

func (b *updaterBox) noLeftovers() {
	b.t.Helper()
	for _, installed := range systemFiles {
		for _, suffix := range []string{".old", ".new"} {
			if _, err := os.Stat(filepath.Join(b.dir, installed+suffix)); err == nil {
				b.t.Errorf("%s%s was left behind", installed, suffix)
			}
		}
	}
	if left, _ := filepath.Glob(filepath.Join(b.dir, "lib", ".refresh.*")); len(left) != 0 {
		b.t.Errorf("the render directory was left behind: %v", left)
	}
}

// A healthy update rewrites the system files from the new binary, restarts
// the service under the new unit, and the refreshed updater is the file in
// place for the next update.
func TestAHealthyUpdateRefreshesTheSystemFiles(t *testing.T) {
	b := refreshBox(t)
	want := rendered(t, Script, b)
	if b.snapshot()["hyperdrop.service"] == want["hyperdrop.service"] {
		t.Fatal("the older install already wrote this one's files")
	}
	out := b.run(b.releaseWith("1.0.1", Script))
	if !strings.Contains(out, "system files refreshed: hyperdrop.service hyperdrop-update.service hyperdrop-update.path update.sh") ||
		!strings.Contains(out, "update complete: 1.0.1 is serving") {
		t.Fatalf("no refresh:\n%s", out)
	}
	for file, body := range b.snapshot() {
		if body != want[file] {
			t.Errorf("%s was not refreshed:\n%s", file, body)
		}
	}
	if fi := b.stat("lib/update.sh"); fi.Mode().Perm() != 0o755 {
		t.Errorf("the updater is %v", fi.Mode())
	}
	if calls := b.read("calls"); strings.Count(calls, "restart hyperdrop\n") != 2 || !strings.Contains(calls, "restart hyperdrop-update.path\n") || !strings.Contains(calls, "daemon-reload") {
		t.Errorf("calls:\n%s", calls)
	}
	b.noLeftovers()
}

// vary answers script with one line added after the first occurrence of
// anchor, failing the test when the anchor is gone.
func vary(t *testing.T, script, anchor, line string) string {
	t.Helper()
	if !strings.Contains(script, anchor) {
		t.Fatalf("provision.sh has no %q", anchor)
	}
	return strings.Replace(script, anchor, anchor+line, 1)
}

// keptAll fails the test unless every system file is what before holds and
// nothing of the refresh is left behind.
func (b *updaterBox) keptAll(before map[string]string) {
	b.t.Helper()
	for file, body := range b.snapshot() {
		if body != before[file] {
			b.t.Errorf("%s was not put back:\n%s", file, body)
		}
	}
	b.noLeftovers()
}

// A refreshed service unit that never serves, while the new binary serves
// again under the unit put back, is put back with the other system files,
// and the new binary stays: a unit this box refuses for good (a container
// that forbids a mount) must not hold the box on its version. The refused
// unit is recorded with the binary that rendered it, so staging that binary
// again leaves the installed unit alone, a later binary tries the identical
// unit once more, and a unit that differs is tried. The box takes each next
// update with the updater it kept.
func TestARefreshedUnitThatNeverServesIsPutBackAndTheBinaryStays(t *testing.T) {
	b := refreshBox(t)
	before := b.snapshot()
	broken := vary(t, Script, "\nRestartSec=2\n", "# BROKEN-UNIT\n")
	release := b.releaseWith("1.0.1", broken)
	out := b.run(release)
	if !strings.Contains(out, "1.0.1 never served under its refreshed hyperdrop.service") ||
		!strings.Contains(out, "update complete: 1.0.1 is serving") || strings.Contains(out, "rolling back") {
		t.Fatalf("output:\n%s", out)
	}
	b.keptAll(before)
	if b.read("bin/hyperdrop-server") != release {
		t.Error("the new binary was rolled back")
	}
	if refused := b.read("lib/refused"); !strings.HasPrefix(refused, "hyperdrop.service 1.0.1 ") {
		t.Errorf("the refused unit was not recorded with its binary: %q", refused)
	}

	os.Remove(filepath.Join(b.dir, "calls"))
	out = b.runUpdater(b.read("lib/update.sh"), b.releaseWith("1.0.1", broken))
	if !strings.Contains(out, "hyperdrop.service as 1.0.1 renders it failed on this box before") ||
		!strings.Contains(out, "update complete: 1.0.1 is serving") {
		t.Fatalf("the same unit was tried again by the same binary:\n%s", out)
	}
	if n := strings.Count(b.read("calls"), "restart hyperdrop\n"); n != 1 {
		t.Errorf("the service restarted %d times for a unit refused before", n)
	}
	if b.snapshot()["hyperdrop.service"] != before["hyperdrop.service"] {
		t.Error("the refused unit was installed")
	}

	os.Remove(filepath.Join(b.dir, "calls"))
	out = b.runUpdater(b.read("lib/update.sh"), b.releaseWith("1.0.2", broken))
	if !strings.Contains(out, "1.0.2 never served under its refreshed hyperdrop.service") ||
		!strings.Contains(out, "update complete: 1.0.2 is serving") {
		t.Fatalf("a later binary did not try the identical unit once more:\n%s", out)
	}
	if refused := b.read("lib/refused"); !strings.Contains(refused, "\nhyperdrop.service 1.0.2 ") {
		t.Errorf("the second refusal was not recorded: %q", refused)
	}

	out = b.runUpdater(b.read("lib/update.sh"), b.releaseWith("1.0.3", Script))
	if !strings.Contains(out, "system files refreshed: hyperdrop.service") || !strings.Contains(out, "update complete: 1.0.3 is serving") {
		t.Fatalf("a release with another unit was not tried:\n%s", out)
	}
	if b.snapshot()["hyperdrop.service"] != rendered(t, Script, b)["hyperdrop.service"] {
		t.Error("the next update did not refresh the unit")
	}
}

// A daemon-reload that fails leaves systemd holding the old units, so the
// files go back to match them before anything restarts, and the new binary
// stays.
func TestAFailedDaemonReloadPutsTheFilesBack(t *testing.T) {
	b := refreshBox(t)
	before := b.snapshot()
	b.write("fail-reloads", "1", 0o644)
	release := b.releaseWith("1.0.1", Script)
	out := b.run(release)
	if !strings.Contains(out, "system files kept: systemd did not reload them") || !strings.Contains(out, "update complete: 1.0.1 is serving") {
		t.Fatalf("output:\n%s", out)
	}
	b.keptAll(before)
	if b.read("bin/hyperdrop-server") != release {
		t.Error("the new binary was rolled back")
	}
	if n := strings.Count(b.read("calls"), "restart hyperdrop\n"); n != 1 {
		t.Errorf("the service restarted %d times, so it ran units systemd never reloaded", n)
	}
	if n := strings.Count(b.read("calls"), "daemon-reload"); n != 2 {
		t.Errorf("%d reloads, want the failed one and the one after putting the files back", n)
	}
}

// A refreshed unit systemd has not taken, still waiting on a reload, is put
// back before the service restarts on it.
func TestARefreshedUnitStillWaitingOnAReloadIsPutBack(t *testing.T) {
	b := refreshBox(t)
	before := b.snapshot()
	if err := os.MkdirAll(filepath.Join(b.dir, "show"), 0o755); err != nil {
		t.Fatal(err)
	}
	b.write("show/hyperdrop.service.NeedDaemonReload", "yes\n", 0o644)
	out := b.run(b.releaseWith("1.0.1", Script))
	if !strings.Contains(out, "system files kept: systemd did not take hyperdrop.service") {
		t.Fatalf("output:\n%s", out)
	}
	b.keptAll(before)
	if n := strings.Count(b.read("calls"), "restart hyperdrop\n"); n != 1 {
		t.Errorf("the service restarted %d times", n)
	}
}

// The update units deliver the next update, so a refreshed one that systemd
// does not load, or a refreshed path unit that is not active again, is put
// back with everything else, and the box still takes its next update. A
// unit is recorded as refused only on evidence against it: the unit that
// does not load, or the path unit when it alone of the two update units
// changed. With both changed, a path unit that is not active again names
// neither, so nothing is recorded and the next release tries both.
func TestARefreshedUpdateUnitThatDoesNotWorkIsPutBack(t *testing.T) {
	for name, c := range map[string]struct {
		anchor, line, failed string
		serviceUnchanged     bool
		refused              string
	}{
		"an update service that does not load": {anchor: "TimeoutStartSec=30min\n", line: "# BROKEN-LOAD\n",
			failed: "hyperdrop-update.service", refused: "hyperdrop-update.service"},
		"a path unit that does not load": {anchor: "PathExists=$UPDATE_DIR/staged.bin\n", line: "# BROKEN-LOAD\n",
			failed: "hyperdrop-update.path", refused: "hyperdrop-update.path"},
		"a path unit that is not active, changed alone": {anchor: "PathExists=$UPDATE_DIR/staged.bin\n", line: "# BROKEN-PATH\n",
			failed: "hyperdrop-update.path", serviceUnchanged: true, refused: "hyperdrop-update.path"},
		"a path unit that is not active, changed with the service": {anchor: "PathExists=$UPDATE_DIR/staged.bin\n", line: "# BROKEN-PATH\n",
			failed: "hyperdrop-update.path"},
	} {
		t.Run(name, func(t *testing.T) {
			b := refreshBox(t)
			if c.serviceUnchanged {
				b.write("systemd/hyperdrop-update.service", rendered(t, Script, b)["hyperdrop-update.service"], 0o644)
			}
			before := b.snapshot()
			out := b.run(b.releaseWith("1.0.1", vary(t, Script, c.anchor, c.line)))
			if !strings.Contains(out, "system files kept: systemd did not take") || !strings.Contains(out, c.failed) ||
				!strings.Contains(out, "update complete: 1.0.1 is serving") {
				t.Fatalf("output:\n%s", out)
			}
			b.keptAll(before)
			refused := b.read("lib/refused")
			if c.refused == "" && refused != "" {
				t.Errorf("recorded with no evidence against a unit: %q", refused)
			}
			if c.refused != "" && (!strings.HasPrefix(refused, c.refused+" 1.0.1 ") || strings.Count(refused, "\n") != 1) {
				t.Errorf("want %s alone recorded as refused: %q", c.refused, refused)
			}
			if strings.Contains(c.failed, ".path") && strings.Count(b.read("calls"), "restart hyperdrop-update.path") != 2 {
				t.Errorf("the path unit was not re-armed after it was put back:\n%s", b.read("calls"))
			}
			out = b.runUpdater(b.read("lib/update.sh"), b.releaseWith("1.0.2", Script))
			if !strings.Contains(out, "system files refreshed") || !strings.Contains(out, "update complete: 1.0.2 is serving") {
				t.Fatalf("the box did not take its next update:\n%s", out)
			}
		})
	}
}

// A new binary that serves once and then fails, under the refreshed unit
// and again under the unit put back, is what failed, not the unit: the
// binary rolls back and nothing is recorded as refused.
func TestABinaryThatFailsUnderBothUnitsRollsBackAndRefusesNothing(t *testing.T) {
	b := refreshBox(t)
	before := b.snapshot()
	calls := shellQuote(filepath.Join(b.dir, "calls"))
	// Healthy until the service has been restarted a second time.
	release := strings.Replace(b.releaseWith("1.0.1", Script), "health) ",
		"health) [ \"$(grep -c '^restart hyperdrop$' "+calls+")\" -lt 2 ] || exit 1; ", 1)
	out := b.run(release)
	if !strings.Contains(out, "rollback complete: 1.0.0 is serving again") {
		t.Fatalf("output:\n%s", out)
	}
	b.keptAll(before)
	if b.read("bin/hyperdrop-server") != fakeServer("1.0.0", true) {
		t.Error("the binary was not rolled back")
	}
	if refused := b.read("lib/refused"); refused != "" {
		t.Errorf("a unit was blamed for a binary that failed: %q", refused)
	}
}

// A rendered unit systemd-analyze refuses, where it accepts the installed
// one, never reaches the box; where it refuses both (a quirk of this box's
// systemd), it decides nothing.
func TestSystemdAnalyzeRefusesAWorseUnitOnly(t *testing.T) {
	analyze := "#!/bin/sh\n[ \"$1\" = verify ] && ! grep -q BROKEN-VERIFY \"$2\" && ! grep -q BROKEN-ALL \"$2\"\n"
	t.Run("a unit worse than the installed one", func(t *testing.T) {
		b := refreshBox(t)
		before := b.snapshot()
		b.write("tools/systemd-analyze", analyze, 0o755)
		out := b.run(b.releaseWith("1.0.1", vary(t, Script, "\nRestartSec=2\n", "# BROKEN-VERIFY\n")))
		if !strings.Contains(out, "systemd-analyze refuses hyperdrop.service") || !strings.Contains(out, "system files refreshed: hyperdrop-update.service") {
			t.Fatalf("output:\n%s", out)
		}
		if b.snapshot()["hyperdrop.service"] != before["hyperdrop.service"] {
			t.Error("the refused unit was installed")
		}
	})
	t.Run("a check this box fails for every unit", func(t *testing.T) {
		b := refreshBox(t)
		b.write("tools/systemd-analyze", "#!/bin/sh\nexit 1\n", 0o755)
		out := b.run(b.releaseWith("1.0.1", Script))
		if !strings.Contains(out, "system files refreshed: hyperdrop.service") {
			t.Fatalf("output:\n%s", out)
		}
	})
}

// A system-files call or a render that hangs is cut off by its timeout, and
// the files stay.
func TestARenderThatHangsTimesOut(t *testing.T) {
	real := ""
	for _, name := range []string{"timeout", "gtimeout"} {
		if p, err := exec.LookPath(name); err == nil {
			real = p
			break
		}
	}
	if real == "" {
		t.Skip("no GNU timeout on this system")
	}
	// timeout as the updater calls it, with every limit cut to a second.
	shortTimeout := "#!/bin/sh\nwhile [ \"${1#-}\" != \"$1\" ]; do shift 2; done\nshift\nexec " + shellQuote(real) + " -k 1 1 \"$@\"\n"
	for name, release := range map[string]func(b *updaterBox) string{
		"system-files": func(b *updaterBox) string {
			return strings.Replace(fakeServer("1.0.1", true), "esac\n", "system-files) exec /bin/sleep 60 ;;\nesac\n", 1)
		},
		"the render": func(b *updaterBox) string {
			return b.releaseWith("1.0.1", vary(t, Script, "    out=$HYPERDROP_SYSTEM_FILES\n", "    exec /bin/sleep 60\n"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := refreshBox(t)
			before := b.snapshot()
			b.write("tools/timeout", shortTimeout, 0o755)
			start := time.Now()
			out := b.run(release(b))
			if !strings.Contains(out, "system files kept: 1.0.1 did not render them") || !strings.Contains(out, "update complete") {
				t.Fatalf("output:\n%s", out)
			}
			if took := time.Since(start); took > 20*time.Second {
				t.Errorf("the hang held the updater for %v", took)
			}
			b.keptAll(before)
		})
	}
}

// A health wait ends by the clock, not by its count of ticks, so a probe that
// spends its whole two seconds each time cannot stretch it threefold.
func TestAHealthWaitIsBoundedByTheClock(t *testing.T) {
	start := strings.Index(Script, "\nwait_healthy() {")
	end := strings.Index(Script[start+1:], "\n}\n")
	if start < 0 || end < 0 {
		t.Fatal("provision.sh has no wait_healthy")
	}
	dir := t.TempDir()
	clock, probes := filepath.Join(dir, "clock"), filepath.Join(dir, "probes")
	// Every tick costs three seconds of clock, as a probe that times out and
	// the sleep after it do.
	program := "date() { n=$(cat " + shellQuote(clock) + " 2>/dev/null || echo 0); echo \"$n\"; }\n" +
		"sleep() { n=$(cat " + shellQuote(clock) + " 2>/dev/null || echo 0); echo $((n + 3)) > " + shellQuote(clock) + "; }\n" +
		"probe_health() { echo x >> " + shellQuote(probes) + "; }\n" +
		Script[start+1:start+1+end+3] + "wait_healthy 1.0.1 90 && exit 1\nexit 0\n"
	if out, err := exec.Command("sh", "-c", program).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got, _ := os.ReadFile(probes)
	if n := strings.Count(string(got), "x"); n > 31 {
		t.Errorf("a 90 s wait probed %d times at three seconds a tick", n)
	}
}

// The install loads the units it wrote before it enables and starts them: a
// unit file systemd has not reloaded is one it does not run.
func TestTheInstallReloadsSystemdAfterWritingTheUnits(t *testing.T) {
	const want = "render_update_path > \"$UPDATE_PATH\"\n\nsystemctl daemon-reload || fail \"systemctl daemon-reload\"\nsystemctl enable hyperdrop "
	if !strings.Contains(Script, want) {
		t.Fatal("the install does not reload systemd between writing the units and enabling them")
	}
}

// A refresh that cannot write a file puts back every file it replaced, and
// the new binary, which served, stays.
func TestARefreshThatCannotWriteKeepsEveryFile(t *testing.T) {
	b := refreshBox(t)
	before := b.snapshot()
	b.write("tools/chmod", "#!/bin/sh\ncase \"$2\" in *update.path.new) exit 1 ;; esac\nexec /bin/chmod \"$@\"\n", 0o755)
	out := b.run(b.releaseWith("1.0.1", Script))
	if !strings.Contains(out, "system files kept: could not write") || !strings.Contains(out, "update complete: 1.0.1 is serving") {
		t.Fatalf("output:\n%s", out)
	}
	for file, body := range b.snapshot() {
		if body != before[file] {
			t.Errorf("%s changed", file)
		}
	}
	b.noLeftovers()
}

// A binary without the subcommand renders nothing, and the files stay.
func TestABinaryWithoutSystemFilesKeepsThem(t *testing.T) {
	b := refreshBox(t)
	before := b.snapshot()
	out := b.run(fakeServer("1.0.1", true))
	if !strings.Contains(out, "system files kept: 1.0.1 did not render them") || !strings.Contains(out, "update complete") {
		t.Fatalf("output:\n%s", out)
	}
	for file, body := range b.snapshot() {
		if body != before[file] {
			t.Errorf("%s changed", file)
		}
	}
	b.noLeftovers()
}

// The service account writes the staging directory, so nothing there decides
// what root writes: the refresh reads only what the verified binary prints.
func TestTheStagingDirectoryCannotSteerTheRefresh(t *testing.T) {
	b := refreshBox(t)
	evil := "#!/bin/sh\necho EVIL\n"
	if err := os.MkdirAll(filepath.Join(b.dir, "update", "out"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"update/provision.sh", "update/system-files", "update/out/hyperdrop.service",
		"update/out/update.sh", "update/hyperdrop.service"} {
		b.write(name, evil, 0o755)
	}
	out := b.run(b.releaseWith("1.0.1", Script))
	if !strings.Contains(out, "system files refreshed") {
		t.Fatalf("no refresh:\n%s", out)
	}
	want := rendered(t, Script, b)
	for file, body := range b.snapshot() {
		if body != want[file] || strings.Contains(body, "EVIL") {
			t.Errorf("%s is not the binary's render", file)
		}
	}
}
