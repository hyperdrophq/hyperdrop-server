package servermanagement

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

// runVerifyRelease runs verify-release.sh for this checkout's own release
// against base, and answers its exit status, stdout and stderr.
func runVerifyRelease(t *testing.T, base string, targets ...string) (int, string, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("verify-release.sh is a POSIX shell script")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	args := append([]string{"verify-release.sh", "--base", base, fmt.Sprintf("%s-%d", Version, Build)}, targets...)
	cmd := exec.Command("sh", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, stdout.String(), stderr.String()
	case errors.As(err, &exit):
		return exit.ExitCode(), stdout.String(), stderr.String()
	}
	t.Fatalf("verify-release.sh did not run: %v", err)
	return 0, "", ""
}

// "This release cannot be checked" is a statement about the release. A site
// that could not be reached, or that answered an error, says nothing about
// it, and is reported as a failed fetch with a status of its own.
func TestTheReleaseCheckTellsAFailedFetchFromAReleaseWithoutSignatures(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusNotFound)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "answer", int(status.Load()))
	}))
	defer site.Close()

	code, _, stderr := runVerifyRelease(t, site.URL, "linux-amd64")
	if code != 1 || !strings.Contains(stderr, "no program signature published") {
		t.Errorf("a release with no signatures: exit %d, %q", code, stderr)
	}

	status.Store(http.StatusInternalServerError)
	code, _, stderr = runVerifyRelease(t, site.URL, "linux-amd64")
	if code != 3 || !strings.Contains(stderr, "could not fetch") || !strings.Contains(stderr, "500") ||
		strings.Contains(stderr, "cannot be checked") {
		t.Errorf("a site answering 500: exit %d, %q", code, stderr)
	}

	site.Close()
	code, _, stderr = runVerifyRelease(t, site.URL, "linux-amd64")
	if code != 3 || !strings.Contains(stderr, "could not fetch") || strings.Contains(stderr, "cannot be checked") {
		t.Errorf("a site that is not there: exit %d, %q", code, stderr)
	}

	code, _, stderr = runVerifyRelease(t, "file://"+t.TempDir(), "linux-amd64")
	if code != 1 || !strings.Contains(stderr, "no program signature published") {
		t.Errorf("an empty folder: exit %d, %q", code, stderr)
	}
}

// The script names what a run leaves unchecked: every target it was not
// asked for, and the Mac app, which it can never compare.
func TestTheReleaseCheckSaysWhatItDoesNotCheck(t *testing.T) {
	_, stdout, _ := runVerifyRelease(t, "file://"+t.TempDir(), "linux-amd64", "windows-amd64")
	for _, target := range []string{"linux-arm64", "linux-amd64-deb", "linux-arm64-deb", "linux-amd64-rpm", "linux-arm64-rpm"} {
		if !strings.Contains(stdout, target+": not checked (not asked for)\n") {
			t.Errorf("no line says %s is not checked:\n%s", target, stdout)
		}
	}
	for _, target := range []string{"linux-amd64", "windows-amd64"} {
		if strings.Contains(stdout, target+": not checked") {
			t.Errorf("%s was asked for and is called not checked:\n%s", target, stdout)
		}
	}
	if !strings.Contains(stdout, "macos: not checked (") {
		t.Errorf("no line says the Mac app is not checked:\n%s", stdout)
	}
	_, stdout, _ = runVerifyRelease(t, "file://"+t.TempDir())
	if strings.Contains(stdout, "not asked for") || !strings.Contains(stdout, "macos: not checked (") {
		t.Errorf("a run over every target:\n%s", stdout)
	}
}
