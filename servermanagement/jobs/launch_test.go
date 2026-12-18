package jobs

import (
	"errors"
	"os"
	"os/exec"
	"testing"
)

// writeTestRecord writes a record file directly, the way Serve would, so a
// test can drive Launch without starting a real job or server.
func writeTestRecord(t *testing.T, configDir string, r Record) {
	t.Helper()
	if err := writeRecord(configDir, r); err != nil {
		t.Fatalf("writeRecord: %v", err)
	}
}

func TestRecordURLCarriesOnlyThePortAndToken(t *testing.T) {
	r := Record{Port: 4242, Token: "abc123"}
	if got, want := r.URL(), "http://127.0.0.1:4242/#t=abc123"; got != want {
		t.Fatalf("URL() = %q, want %q", got, want)
	}
}

func TestLaunchRefusesAnUnknownID(t *testing.T) {
	dir := t.TempDir()
	var spawned bool
	restore := stubLaunch(t, true, func(string, []string) error { spawned = true; return nil }, nil)
	defer restore()
	if err := Launch(dir, "0000000000000000"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Launch on an unknown id = %v, want fs.ErrNotExist", err)
	}
	if spawned {
		t.Fatal("Launch spawned a process for a job with no record")
	}
}

func TestLaunchSpawnsTheRunningExecutableWithWebview(t *testing.T) {
	dir := t.TempDir()
	writeTestRecord(t, dir, Record{ID: "1111111111111111", Port: 5555, Token: "tok"})
	var gotExe string
	var gotArgs []string
	var openedBrowser bool
	restore := stubLaunch(t, true, func(exe string, args []string) error {
		gotExe, gotArgs = exe, args
		return nil
	}, func(string) error { openedBrowser = true; return nil })
	defer restore()
	if err := Launch(dir, "1111111111111111"); err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if gotExe == "" {
		t.Fatal("Launch never spawned a process")
	}
	if len(gotArgs) != 2 || gotArgs[0] != "--job" || gotArgs[1] != "1111111111111111" {
		t.Fatalf("spawn args = %v, want [--job 1111111111111111]", gotArgs)
	}
	if openedBrowser {
		t.Fatal("a webview build must not open the browser directly")
	}
}

func TestLaunchOpensTheBrowserWithoutAWebview(t *testing.T) {
	dir := t.TempDir()
	writeTestRecord(t, dir, Record{ID: "2222222222222222", Port: 6666, Token: "tok2"})
	var spawned bool
	var gotURL string
	restore := stubLaunch(t, false, func(string, []string) error { spawned = true; return nil }, func(u string) error {
		gotURL = u
		return nil
	})
	defer restore()
	if err := Launch(dir, "2222222222222222"); err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if spawned {
		t.Fatal("a build with no webview must not spawn a new process")
	}
	if want := "http://127.0.0.1:6666/#t=tok2"; gotURL != want {
		t.Fatalf("browser opened %q, want %q", gotURL, want)
	}
}

// stubLaunch replaces Launch's webview-availability check, its process
// spawner and its browser opener for the life of the calling test.
func stubLaunch(t *testing.T, webview bool, spawn func(string, []string) error, openBrowser func(string) error) func() {
	t.Helper()
	prevAvailable, prevSpawn, prevOpen := launchWebviewAvailable, launchSpawn, launchOpenBrowser
	launchWebviewAvailable = func() bool { return webview }
	if spawn != nil {
		launchSpawn = spawn
	}
	if openBrowser != nil {
		launchOpenBrowser = openBrowser
	}
	return func() {
		launchWebviewAvailable, launchSpawn, launchOpenBrowser = prevAvailable, prevSpawn, prevOpen
	}
}

func TestSpawnDetachedStartsWithoutWaiting(t *testing.T) {
	exe, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go on PATH to spawn")
	}
	if err := spawnDetached(exe, []string{"version"}); err != nil {
		t.Fatalf("spawnDetached: %v", err)
	}
}

func TestLaunchExecutableFailure(t *testing.T) {
	dir := t.TempDir()
	writeTestRecord(t, dir, Record{ID: "3333333333333333", Port: 7777, Token: "tok3"})
	restore := stubLaunch(t, true, func(string, []string) error { return nil }, nil)
	defer restore()
	prevExe := launchExecutable
	launchExecutable = func() (string, error) { return "", errors.New("no executable") }
	defer func() { launchExecutable = prevExe }()
	if err := Launch(dir, "3333333333333333"); err == nil {
		t.Fatal("Launch must fail when it cannot find its own executable")
	}
}

// A window can open on macOS and Windows; elsewhere it needs a display
// (X11 or Wayland) and xdg-open, the command a window's links and the
// browser fallback go through.
func TestCanOpenWindow(t *testing.T) {
	env := func(vars map[string]string) func(string) string {
		return func(k string) string { return vars[k] }
	}
	found := func(string) (string, error) { return "/usr/bin/xdg-open", nil }
	missing := func(string) (string, error) { return "", exec.ErrNotFound }
	var looked []string
	record := func(name string) (string, error) { looked = append(looked, name); return found(name) }
	for _, c := range []struct {
		name string
		goos string
		env  map[string]string
		look func(string) (string, error)
		want bool
	}{
		{"darwin", "darwin", nil, missing, true},
		{"windows", "windows", nil, missing, true},
		{"linux x11", "linux", map[string]string{"DISPLAY": ":0"}, found, true},
		{"linux wayland", "linux", map[string]string{"WAYLAND_DISPLAY": "wayland-0"}, found, true},
		{"linux no display", "linux", nil, found, false},
		{"linux no xdg-open", "linux", map[string]string{"DISPLAY": ":0"}, missing, false},
		{"linux empty display", "linux", map[string]string{"DISPLAY": "", "WAYLAND_DISPLAY": ""}, found, false},
	} {
		if got := CanOpenWindow(c.goos, env(c.env), c.look); got != c.want {
			t.Errorf("%s: CanOpenWindow = %v, want %v", c.name, got, c.want)
		}
	}
	CanOpenWindow("linux", env(map[string]string{"DISPLAY": ":0"}), record)
	if len(looked) != 1 || looked[0] != "xdg-open" {
		t.Fatalf("looked up %v, want xdg-open", looked)
	}
}
