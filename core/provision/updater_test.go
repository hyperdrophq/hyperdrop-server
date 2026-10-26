package provision

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeServer is a server binary for the updater's runs: it answers version,
// verify-update and, when healthy, the health document the curl stub serves.
func fakeServer(version string, healthy bool) string {
	health := "exit 1"
	if healthy {
		health = `printf '{"status":"ok","version":"` + version + `"}'`
	}
	return "#!/bin/sh\ncase \"$1\" in\nversion) echo " + version + " ;;\nverify-update) exit 0 ;;\nhealth) " + health + " ;;\nesac\n"
}

// updaterBox is a box for a whole run of the root updater: dir/bin holds the
// installed binary, dir/update the staged pair, dir/etc server.env, and the
// tools directory stubs what the run would otherwise do to the machine.
// systemctl records its calls, sleep returns at once, od reads every file as
// an ELF (the fake binaries are scripts), and curl records the URL it was
// asked and answers what the installed binary's health answers.
type updaterBox struct {
	t     *testing.T
	dir   string
	tools string
}

func newUpdaterBox(t *testing.T, installed string) *updaterBox {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"bin", "update", "etc"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	b := &updaterBox{t: t, dir: dir, tools: updaterTools(t, dir)}
	bin := filepath.Join(dir, "bin", "hyperdrop-server")
	stubs := map[string]string{
		"systemctl": "#!/bin/sh\necho \"$@\" >> " + shellQuote(filepath.Join(dir, "calls")) + "\n",
		"sleep":     "#!/bin/sh\n:\n",
		"od":        "#!/bin/sh\ncat > /dev/null\necho ' 7f 45 4c 46'\n",
		"curl": "#!/bin/sh\nfor a; do url=$a; done\necho \"$url\" >> " + shellQuote(filepath.Join(dir, "urls")) +
			"\nexec " + shellQuote(bin) + " health\n",
	}
	for name, body := range stubs {
		b.write(filepath.Join("tools", name), body, 0o755)
	}
	b.write("bin/hyperdrop-server", installed, 0o755)
	return b
}

func (b *updaterBox) write(rel, body string, mode os.FileMode) {
	b.t.Helper()
	if err := os.WriteFile(filepath.Join(b.dir, rel), []byte(body), mode); err != nil {
		b.t.Fatal(err)
	}
}

func (b *updaterBox) read(rel string) string {
	b.t.Helper()
	got, err := os.ReadFile(filepath.Join(b.dir, rel))
	if err != nil && !os.IsNotExist(err) {
		b.t.Fatal(err)
	}
	return string(got)
}

func (b *updaterBox) stat(rel string) os.FileInfo {
	b.t.Helper()
	fi, err := os.Stat(filepath.Join(b.dir, rel))
	if err != nil {
		b.t.Fatal(err)
	}
	return fi
}

// run stages binary and runs the updater, answering its output.
func (b *updaterBox) run(staged string) string {
	b.t.Helper()
	b.write("update/staged.sig", "a signature", 0o600)
	b.write("update/staged.bin", staged, 0o600)
	cmd := exec.Command("sh", "-c", updaterScript(b.t, b.dir))
	cmd.Env = append(os.Environ(), "PATH="+b.tools+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		b.t.Fatalf("the updater failed: %v\n%s", err, out)
	}
	return string(out)
}

// The outgoing binary is kept as a hard link, the same file rather than a
// copy, so a full disk cannot leave a truncated one to roll back to.
func TestTheUpdaterKeepsTheOldBinaryAsAHardLink(t *testing.T) {
	old, next := fakeServer("1.0.0", true), fakeServer("1.0.1", true)
	b := newUpdaterBox(t, old)
	was := b.stat("bin/hyperdrop-server")
	out := b.run(next)
	if !strings.Contains(out, "update complete: 1.0.1 is serving") {
		t.Fatalf("the update did not complete:\n%s", out)
	}
	if b.read("bin/hyperdrop-server") != next || b.read("bin/hyperdrop-server.old") != old {
		t.Fatalf("installed %q, kept %q", b.read("bin/hyperdrop-server"), b.read("bin/hyperdrop-server.old"))
	}
	if !os.SameFile(b.stat("bin/hyperdrop-server.old"), was) {
		t.Error("the kept binary is a copy, not the file that was serving")
	}
}

// An updater that cannot keep the outgoing binary abandons the update before
// touching the installed one or the service.
func TestTheUpdaterAbandonsAnUpdateItCannotKeepTheOldBinaryFor(t *testing.T) {
	old := fakeServer("1.0.0", true)
	b := newUpdaterBox(t, old)
	b.write("tools/ln", "#!/bin/sh\necho 'ln: No space left on device' >&2\nexit 1\n", 0o755)
	b.write("tools/cp", "#!/bin/sh\n"+`case "$1" in /dev/stdin) exec /bin/cp "$@" ;; esac`+"\nexit 1\n", 0o755)
	was := b.stat("bin/hyperdrop-server")
	out := b.run(fakeServer("1.0.1", true))
	if !strings.Contains(out, "could not keep the installed binary") {
		t.Errorf("the updater gave no reason:\n%s", out)
	}
	if b.read("bin/hyperdrop-server") != old || !os.SameFile(b.stat("bin/hyperdrop-server"), was) {
		t.Error("the installed binary changed")
	}
	if strings.Contains(b.read("calls"), "restart") {
		t.Errorf("the service was restarted: %s", b.read("calls"))
	}
	if left, _ := os.ReadDir(filepath.Join(b.dir, "update")); len(left) != 0 {
		t.Errorf("the staging directory still holds %v", left)
	}
}

// A new binary that never serves is rolled back to the kept one, and only
// when the kept one runs: a kept binary that does not would leave the box
// crash-looping, so the new one, which at least runs, stays.
func TestTheUpdaterRollsBackOnlyToAKeptBinaryThatRuns(t *testing.T) {
	old, next := fakeServer("1.0.0", true), fakeServer("1.0.1", false)

	t.Run("a kept binary that runs", func(t *testing.T) {
		b := newUpdaterBox(t, old)
		out := b.run(next)
		if !strings.Contains(out, "rollback complete: 1.0.0 is serving again") {
			t.Fatalf("no rollback:\n%s", out)
		}
		if b.read("bin/hyperdrop-server") != old {
			t.Error("the old binary was not restored")
		}
	})
	t.Run("a kept binary that does not run", func(t *testing.T) {
		b := newUpdaterBox(t, old)
		// An ln that leaves a broken file where the kept binary belongs.
		b.write("tools/ln", "#!/bin/sh\nprintf '#!/bin/sh\\nexit 1\\n' > \"$2\"\nchmod 755 \"$2\"\n", 0o755)
		out := b.run(next)
		if !strings.Contains(out, "does not run") || strings.Contains(out, "rollback complete") {
			t.Fatalf("the updater rolled back to a binary that does not run:\n%s", out)
		}
		if b.read("bin/hyperdrop-server") != next {
			t.Errorf("installed %q, want the new binary", b.read("bin/hyperdrop-server"))
		}
	})
}

// The health probe asks the address the server listens on, which server.env
// may move off :80.
func TestTheUpdaterProbesTheConfiguredHTTPAddress(t *testing.T) {
	b := newUpdaterBox(t, fakeServer("1.0.0", true))
	b.write("etc/server.env", "HYPERDROP_DATA=/var/lib/hyperdrop\nHYPERDROP_HTTP_ADDR=:8080\n", 0o600)
	out := b.run(fakeServer("1.0.1", true))
	if !strings.Contains(out, "update complete") {
		t.Fatalf("the update did not complete:\n%s", out)
	}
	for _, u := range strings.Fields(b.read("urls")) {
		if u != "http://127.0.0.1:8080/api/health" {
			t.Errorf("probed %s", u)
		}
	}
}

// healthURLFunctions answers every health_url definition in provision.sh:
// the updater carries its own copy, and the two must be the same.
func healthURLFunctions(t *testing.T) []string {
	t.Helper()
	var fns []string
	for rest := Script; ; {
		start := strings.Index(rest, "\nhealth_url() {\n")
		if start < 0 {
			break
		}
		end := strings.Index(rest[start+1:], "\n}\n")
		if end < 0 {
			t.Fatal("health_url never ends")
		}
		fns = append(fns, rest[start+1:start+1+end+3])
		rest = rest[start+1+end+3:]
	}
	return fns
}

func TestHealthURLReadsTheHTTPAddressServerEnvSets(t *testing.T) {
	fns := healthURLFunctions(t)
	if len(fns) != 2 || fns[0] != fns[1] {
		t.Fatalf("provision.sh carries %d health_url definitions, which must be two identical ones", len(fns))
	}
	if !strings.Contains(Script, `curl -fsS --max-time 2 "$(health_url)"`) ||
		!strings.Contains(Script, `curl -fsS --max-time 2 "$(health_url)" >/dev/null 2>&1`) {
		t.Error("a health probe does not ask health_url")
	}
	if strings.Contains(Script, "127.0.0.1:80/") || strings.Contains(Script, "http://127.0.0.1/api") {
		t.Error("a health probe still names port 80")
	}
	dir := t.TempDir()
	env := filepath.Join(dir, "server.env")
	for line, want := range map[string]string{
		"":                                 "http://127.0.0.1:80/api/health",
		"HYPERDROP_HTTP_ADDR=":             "http://127.0.0.1:80/api/health",
		"HYPERDROP_HTTP_ADDR=:80":          "http://127.0.0.1:80/api/health",
		"HYPERDROP_HTTP_ADDR=:8080":        "http://127.0.0.1:8080/api/health",
		"HYPERDROP_HTTP_ADDR=0.0.0.0:8081": "http://127.0.0.1:8081/api/health",
		"HYPERDROP_HTTP_ADDR=10.0.0.5:82":  "http://10.0.0.5:82/api/health",
		"HYPERDROP_HTTP_ADDR=[::]:8082":    "http://127.0.0.1:8082/api/health",
		"HYPERDROP_HTTP_ADDR=[::1]:8083":   "http://[::1]:8083/api/health",
		`HYPERDROP_HTTP_ADDR=":8084"`:      "http://127.0.0.1:8084/api/health",
		"HYPERDROP_HTTP_ADDR=8085":         "http://127.0.0.1:80/api/health",
		"HYPERDROP_HTTP_ADDR=:http":        "http://127.0.0.1:80/api/health",
	} {
		if err := os.WriteFile(env, []byte("HYPERDROP_DATA=/x\n"+line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("sh", "-c", "set -eu\nENV_FILE="+shellQuote(env)+"\n"+fns[0]+"health_url").CombinedOutput()
		if got := strings.TrimSpace(string(out)); err != nil || got != want {
			t.Errorf("%q: %q (%v), want %q", line, got, err, want)
		}
	}
	out, err := exec.Command("sh", "-c", "set -eu\nENV_FILE="+shellQuote(filepath.Join(dir, "missing"))+"\n"+fns[0]+"health_url").CombinedOutput()
	if got := strings.TrimSpace(string(out)); err != nil || got != "http://127.0.0.1:80/api/health" {
		t.Errorf("no server.env: %q (%v)", got, err)
	}
}

// renderUnit runs provision.sh's choice of service user and capabilities
// against a status file whose CapBnd is mask, then writes the unit it would
// install, and answers that unit.
func renderUnit(t *testing.T, mask string) string {
	t.Helper()
	start := strings.Index(Script, "bind_cap_bounded() {")
	end := strings.Index(Script, "\nif ! id -u \"$SVC_USER\"")
	open := strings.Index(Script, "cat > \"$UNIT\" <<EOF\n")
	close := strings.Index(Script[open:], "\nEOF\n")
	if start < 0 || end < start || open < 0 || close < 0 {
		t.Fatal("provision.sh has no service user choice or unit")
	}
	dir := t.TempDir()
	status := filepath.Join(dir, "status")
	if err := os.WriteFile(status, []byte("Name:\tsh\nCapBnd:\t"+mask+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	unit := filepath.Join(dir, "unit")
	choice := strings.ReplaceAll(Script[start:end+1], "/proc/self/status", status)
	script := "set -eu\nSVC_USER=hyperdrop BIN=/bin/x ENV_FILE=/etc/x DATA_DIR=/var/x gomemlimit_mib=256 UNIT=" +
		shellQuote(unit) + "\n" + choice + Script[open:open+close+5]
	if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	got, err := os.ReadFile(unit)
	if err != nil {
		t.Fatal(err)
	}
	return string(got)
}

// A box whose bounding set lacks CAP_NET_BIND_SERVICE runs the service as
// the service account too, without the ambient capability: root there holds
// no capability either, so it binds the low ports only where any account
// may, and as root it would pass the owner checks on root's sockets and
// files. Every unit hides the host's control sockets.
func TestTheServiceNeverRunsAsRoot(t *testing.T) {
	const hidden = "InaccessiblePaths=-/run/dbus -/run/systemd/private -/var/run/docker.sock -/run/docker.sock -/run/containerd -/run/podman\n"
	for mask, ambient := range map[string]bool{
		"000001ffffffffff": true,
		"000001fffffffbff": false,
	} {
		unit := renderUnit(t, mask)
		if !strings.Contains(unit, "\nUser=hyperdrop\n") || strings.Contains(unit, "User=root") {
			t.Errorf("CapBnd %s: the unit does not run as the service account:\n%s", mask, unit)
		}
		if strings.Contains(unit, "AmbientCapabilities=CAP_NET_BIND_SERVICE") != ambient {
			t.Errorf("CapBnd %s: ambient capability = %v, want %v", mask, !ambient, ambient)
		}
		if !strings.Contains(unit, "\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n") {
			t.Errorf("CapBnd %s: no bounding set", mask)
		}
		if !strings.Contains(unit, "\n"+hidden) {
			t.Errorf("CapBnd %s: the unit does not hide the control sockets:\n%s", mask, unit)
		}
	}
	if strings.Contains(Script, "svc_user=root") {
		t.Error("provision.sh still chooses root for the service")
	}
}
