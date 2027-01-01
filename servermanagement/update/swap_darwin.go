package update

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"hyperdrop/servermanagement"
)

// appleTeam is the Apple team whose Developer ID signs Server Management.
const appleTeam = "MG4RZ3LTJ2"

// developerIDLeaf is the certificate extension OID Apple puts only on a
// Developer ID Application certificate's leaf.
const developerIDLeaf = "1.2.840.113635.100.6.1.13"

// appleRequirement is the code requirement an unpacked bundle must
// satisfy: Apple-anchored, the release team's, Server Management's bundle id,
// and signed with a Developer ID Application certificate, so a development
// certificate of the same team is refused.
var appleRequirement = fmt.Sprintf(`anchor apple generic and certificate leaf[subject.OU] = %q and identifier %q and certificate leaf[field.%s] exists`, appleTeam, servermanagement.BundleID, developerIDLeaf)

// runCodesign runs codesign(1); tests replace it.
var runCodesign = codesign

func codesign(args ...string) error {
	out, err := exec.Command("/usr/bin/codesign", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// checkAppleSignature verifies app's whole signature strictly and tests it
// against appleRequirement.
func checkAppleSignature(app string) error {
	return runCodesign("--verify", "--deep", "--strict", "-R", "="+appleRequirement, app)
}

// installTarget is the .app bundle holding exe.
func installTarget(exe string) (string, error) {
	b := bundleDir(exe)
	if b == "" || filepath.Ext(b) != ".app" {
		return "", notBundled(exe)
	}
	return b, nil
}

// targetWritable answers why the bundle directory itself cannot be written:
// renaming a directory rewrites its "..".
func targetWritable(target string) error {
	if err := syscall.Access(target, 0x2); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(target), err)
	}
	return nil
}

// installedAt reads the version and build of the bundle at target from its
// Contents/Info.plist (plistRelease), never from the running process, which
// may predate the bundle now there.
func installedAt(target string) (string, int, error) {
	data, err := os.ReadFile(filepath.Join(target, "Contents", "Info.plist"))
	if err != nil {
		return "", 0, err
	}
	return plistRelease(data)
}

// unpacked is the one .app bundle at the top of stage, holding its
// executable and signed by the release team.
func unpacked(stage string) (string, error) {
	entries, err := os.ReadDir(stage)
	if err != nil {
		return "", refuse("bad-archive", err, "the unpacked archive cannot be read: %v", err)
	}
	var app string
	for _, e := range entries {
		if !e.IsDir() || filepath.Ext(e.Name()) != ".app" {
			continue
		}
		if app != "" {
			return "", refuse("bad-archive", nil, "the archive holds more than one app bundle")
		}
		app = filepath.Join(stage, e.Name())
	}
	if app == "" || !complete(app) {
		return "", refuse("bad-archive", nil, "the archive does not hold a Server Management app bundle")
	}
	if err := appleSignature(app); err != nil {
		return "", refuse("bad-apple-signature", err, "the downloaded app is not signed with HyperDrop's Developer ID (team %s): %v", appleTeam, err)
	}
	return app, nil
}

// exchange swaps the entries at two paths in one step; tests replace it.
var exchange = exchangePaths

// exchangePaths is renamex_np(2) with RENAME_SWAP.
func exchangePaths(a, b string) error {
	if err := unix.RenamexNp(a, b, unix.RENAME_SWAP); err != nil {
		return &os.LinkError{Op: "renamex_np", Old: a, New: b, Err: err}
	}
	return nil
}

// install exchanges the new bundle with the running one in one step
// (exchange), so the target path names a whole bundle at every instant,
// then removes the old one, now at next's path. On a filesystem that
// cannot exchange (ENOTSUP, EOPNOTSUPP or EINVAL) it falls back to moving
// the running bundle aside and the new one into place (swapAside); any
// other failure of the exchange leaves both where they were.
func install(next, target string) error {
	err := exchange(next, target)
	if err == nil {
		os.RemoveAll(next)
		return nil
	}
	if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
		return swapAside(next, target, true)
	}
	return err
}

// recoverFor is the bundle Recover checks for exe: the bundle holding it,
// or the bundle its .app.old copy belongs to; "" outside a bundle.
func recoverFor(exe string) string {
	b := bundleDir(exe)
	if strings.HasSuffix(b, ".app.old") {
		return strings.TrimSuffix(b, ".old")
	}
	return b
}

// relaunchCommand opens a new instance of the bundle holding exe.
func relaunchCommand(exe string, args ...string) (*exec.Cmd, error) {
	b := bundleDir(exe)
	if b == "" || filepath.Ext(b) != ".app" {
		return nil, notBundled(exe)
	}
	argv := []string{"-n", b}
	if len(args) > 0 {
		argv = append(append(argv, "--args"), args...)
	}
	return exec.Command("/usr/bin/open", argv...), nil
}

// recoverTarget restores or removes the .app.old bundle the swap moved
// aside.
func recoverTarget(target string) { recoverAside(target) }
