package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The Apple check tests the bundle against the release team, a Developer ID
// Application leaf (so a development certificate of the same team is
// refused) and the bundle id; codesign itself is replaced.
func TestAppleSignatureTestsTheTeamRequirement(t *testing.T) {
	var got []string
	runCodesign = func(args ...string) error { got = args; return nil }
	defer func() { runCodesign = codesign }()
	if err := checkAppleSignature("/tmp/S.app"); err != nil {
		t.Fatal(err)
	}
	want := []string{"--verify", "--deep", "--strict", "-R",
		`=anchor apple generic and certificate leaf[subject.OU] = "MG4RZ3LTJ2" and identifier "com.gethyperdrop.server-management" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists`,
		"/tmp/S.app"}
	if !slices.Equal(got, want) {
		t.Fatalf("codesign %q\nwant     %q", got, want)
	}
	runCodesign = func(args ...string) error { return errors.New("failed") }
	if err := checkAppleSignature("/tmp/S.app"); err == nil {
		t.Fatal("a failed codesign passed")
	}
}

func TestRelaunchOpensTheBundle(t *testing.T) {
	cmd, err := relaunchCommand("/Applications/S.app/Contents/MacOS/hyperdrop-server-management")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/usr/bin/open", "-n", "/Applications/S.app"}; !slices.Equal(cmd.Args, want) {
		t.Fatalf("%q", cmd.Args)
	}
	cmd, _ = relaunchCommand("/Applications/S.app/Contents/MacOS/hyperdrop-server-management", "--x")
	if want := []string{"/usr/bin/open", "-n", "/Applications/S.app", "--args", "--x"}; !slices.Equal(cmd.Args, want) {
		t.Fatalf("%q", cmd.Args)
	}
	if _, err := relaunchCommand("/tmp/hyperdrop-server-management"); codeOf(err) != "not-bundled" {
		t.Fatalf("%v", err)
	}
}

// A bundle whose own directory cannot be written cannot be renamed aside:
// refused not-writable before any download.
func TestApplyRefusesABundleItCannotWrite(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("directory permissions do not bind for root")
	}
	f := newFixture(t)
	p := f.publish("s-11.zip", 11, archive(t, "new"))
	if err := os.Chmod(f.target, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(f.target, 0o755)
	before := f.listing()
	err := Apply(context.Background(), f.srv.Client(), p, f.exe, nil)
	if codeOf(err) != "not-writable" {
		t.Fatalf("err = %v", err)
	}
	if f.hits.Load() != 0 || !mapsEqual(before, f.listing()) {
		t.Fatal("a bundle it cannot write was downloaded for or changed")
	}
}

// A binary outside an app bundle (a dev build) is refused not-bundled,
// naming the download page, before any download.
func TestApplyRefusesAnUnbundledBinary(t *testing.T) {
	f := newFixture(t)
	p := f.publish("s-11.zip", 11, archive(t, "new"))
	plain := filepath.Join(f.dir, "hyperdrop-server-management")
	writeFile(t, plain, "dev", 0o755)
	err := Apply(context.Background(), f.srv.Client(), p, plain, nil)
	if codeOf(err) != "not-bundled" || !strings.Contains(err.Error(), "https://gethyperdrop.com/downloads/server-management/") {
		t.Fatalf("err = %v", err)
	}
	if f.hits.Load() != 0 {
		t.Fatal("an unbundled binary downloaded")
	}
}

// The new bundle and the running one are exchanged in one step on the
// temp filesystem (APFS): the target path never stops naming a whole
// bundle, nothing is renamed aside, and the old copy is removed.
func TestInstallExchangesTheBundlesInOneStep(t *testing.T) {
	dir := t.TempDir()
	target, next := filepath.Join(dir, "S.app"), filepath.Join(dir, "stage", "N.app")
	writeFile(t, filepath.Join(target, "Contents", "MacOS", bundleProgram), "old", 0o755)
	writeFile(t, filepath.Join(next, "Contents", "MacOS", bundleProgram), "new", 0o755)
	rename = func(from, to string) error { t.Errorf("renamed %s to %s", from, to); return os.Rename(from, to) }
	defer func() { rename = os.Rename }()
	if err := install(next, target); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(target, "Contents", "MacOS", bundleProgram)); string(got) != "new" {
		t.Fatalf("the target holds %q", got)
	}
	if _, err := os.Lstat(next); !os.IsNotExist(err) {
		t.Fatalf("the old copy was left at %s: %v", next, err)
	}
	if _, err := os.Lstat(target + ".old"); !os.IsNotExist(err) {
		t.Fatalf(".old: %v", err)
	}
}

// A filesystem that cannot exchange falls back to the two renames.
func TestInstallFallsBackWhenTheFilesystemCannotExchange(t *testing.T) {
	for _, errno := range []error{unix.ENOTSUP, unix.EOPNOTSUPP, unix.EINVAL} {
		dir := t.TempDir()
		target, next := filepath.Join(dir, "S.app"), filepath.Join(dir, "stage", "N.app")
		writeFile(t, filepath.Join(target, "x"), "old", 0o644)
		writeFile(t, filepath.Join(next, "x"), "new", 0o644)
		exchange = func(string, string) error { return &os.LinkError{Op: "renamex_np", Err: errno} }
		err := install(next, target)
		exchange = exchangePaths
		if err != nil {
			t.Fatalf("%v: %v", errno, err)
		}
		if got, _ := os.ReadFile(filepath.Join(target, "x")); string(got) != "new" {
			t.Fatalf("%v: the target holds %q", errno, got)
		}
		if _, err := os.Lstat(target + ".old"); !os.IsNotExist(err) {
			t.Fatalf("%v: .old: %v", errno, err)
		}
	}
}

// Any other failure of the exchange leaves the running bundle in place and
// renames nothing.
func TestInstallKeepsTheBundleWhenTheExchangeFails(t *testing.T) {
	dir := t.TempDir()
	target, next := filepath.Join(dir, "S.app"), filepath.Join(dir, "stage", "N.app")
	writeFile(t, filepath.Join(target, "x"), "old", 0o644)
	writeFile(t, filepath.Join(next, "x"), "new", 0o644)
	exchange = func(string, string) error { return &os.LinkError{Op: "renamex_np", Err: unix.EACCES} }
	defer func() { exchange = exchangePaths }()
	rename = func(from, to string) error { t.Errorf("renamed %s to %s", from, to); return os.Rename(from, to) }
	defer func() { rename = os.Rename }()
	if err := install(next, target); !errors.Is(err, unix.EACCES) {
		t.Fatalf("err = %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(target, "x")); string(got) != "old" {
		t.Fatalf("the target holds %q", got)
	}
}

// cannotExchange makes the exchange unsupported for the rest of t, so an
// Apply test drives the two renames.
func cannotExchange(t *testing.T) {
	exchange = func(string, string) error { return &os.LinkError{Op: "renamex_np", Err: unix.ENOTSUP} }
	t.Cleanup(func() { exchange = exchangePaths })
}
