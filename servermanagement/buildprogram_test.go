package servermanagement

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// runBuildProgram runs build-program.sh with dir first on PATH when dir is
// not empty, and answers its exit status and what it wrote to stderr.
func runBuildProgram(t *testing.T, pathFirst string, args ...string) (int, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("build-program.sh is a POSIX shell script")
	}
	cmd := exec.Command("sh", append([]string{"build-program.sh"}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if pathFirst != "" {
		cmd.Env = append(os.Environ(), "PATH="+pathFirst+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, stderr.String()
	case errors.As(err, &exit):
		return exit.ExitCode(), stderr.String()
	}
	t.Fatalf("build-program.sh did not run: %v", err)
	return 0, ""
}

// A program built by another Go has other bytes, so the script builds
// nothing rather than something nobody can compare.
func TestTheBuildScriptRefusesAnotherGo(t *testing.T) {
	fake := t.TempDir()
	script := "#!/bin/sh\nif [ \"$1 $2\" = \"env GOVERSION\" ]; then echo go1.0; exit 0; fi\necho \"the fake go was asked to $*\" >&2\nexit 97\n"
	if err := os.WriteFile(filepath.Join(fake, "go"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	mod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	var want string
	for _, line := range strings.Split(string(mod), "\n") {
		if v, ok := strings.CutPrefix(line, "go "); ok {
			want = "go" + strings.TrimSpace(v)
		}
	}
	if want == "" {
		t.Fatal("go.mod has no go line")
	}
	out := t.TempDir()
	status, stderr := runBuildProgram(t, fake, out, "linux-amd64")
	if status == 0 || status == 97 {
		t.Fatalf("exit status %d, stderr %q: the script went on with go1.0", status, stderr)
	}
	if !strings.Contains(stderr, "go1.0") || !strings.Contains(stderr, want) {
		t.Fatalf("stderr %q names neither go1.0 nor %s", stderr, want)
	}
	left, _ := os.ReadDir(out)
	if len(left) != 0 {
		t.Fatalf("the refused build left %d files in its output folder", len(left))
	}
}

func TestTheBuildScriptRefusesAnUnknownTarget(t *testing.T) {
	out := t.TempDir()
	status, stderr := runBuildProgram(t, "", out, "linux-amd64", "linux-riscv64")
	if status != 2 {
		t.Fatalf("exit status %d, want 2 (stderr %q)", status, stderr)
	}
	if !strings.Contains(stderr, "linux-riscv64") {
		t.Fatalf("stderr %q does not name the target", stderr)
	}
	left, _ := os.ReadDir(out)
	if len(left) != 0 {
		t.Fatalf("a refused run built %d files before it refused", len(left))
	}
}

// The Windows and Linux programs open the wizard in a window:
// build-program.sh builds them without the nowebview tag, which would leave
// only the browser.
func TestTheStandaloneProgramsAreWindowed(t *testing.T) {
	script, err := os.ReadFile("build-program.sh")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(script), "nowebview") {
		t.Fatal("build-program.sh builds with -tags nowebview, which never opens a window")
	}
}

// scriptLists checks that re finds wantLists lists in file, each in one of
// its groups, and that every one, its words separated by spaces or ", ", is
// ProgramKeys in order.
func scriptLists(t *testing.T, file string, re *regexp.Regexp, wantLists int) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	found := re.FindAllStringSubmatch(string(b), -1)
	if len(found) != wantLists {
		t.Fatalf("%s: %d lists of the programs, want %d", file, len(found), wantLists)
	}
	want := strings.Join(ProgramKeys, " ")
	for _, m := range found {
		if got := strings.ReplaceAll(strings.Join(m[1:], ""), ", ", " "); got != want {
			t.Errorf("%s names %q, ProgramKeys are %q", file, got, want)
		}
	}
}

// The scripts anyone with the source runs name the seven programs as
// ProgramKeys does: build-program.sh's default and its refusal, and
// verify-release.sh's list and its refusal.
func TestThePublicScriptsNameEveryProgram(t *testing.T) {
	scriptLists(t, "build-program.sh", regexp.MustCompile(`set -- (windows-amd64[a-z0-9 -]*)\n|unknown target \$target \(([^)]*)\)`), 2)
	scriptLists(t, "verify-release.sh", regexp.MustCompile(`\nall="([^"]*)"|unknown target \$target \(([^)]*)\)`), 2)
}
