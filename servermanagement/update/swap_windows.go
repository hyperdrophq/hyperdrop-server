package update

import (
	"errors"
	"os/exec"
	"strings"
)

// archiveProgram is the program at the top of a Windows archive.
const archiveProgram = "hyperdrop-server-management.exe"

// checkAppleSignature refuses: a Windows archive holds no Apple bundle.
func checkAppleSignature(string) error {
	return errors.New("there is no Apple signature on Windows")
}

// installTarget is exe itself.
func installTarget(exe string) (string, error) { return exe, nil }

// targetWritable is nil: renaming a file needs only its directory.
func targetWritable(string) error { return nil }

// installedAt reads the version and build of the program at target by
// running it with --version (versionOf), never from the running process,
// which may predate the program now there.
func installedAt(target string) (string, int, error) { return versionOf(target) }

// unpacked is the program at the top of stage.
func unpacked(stage string) (string, error) { return unpackedProgram(stage, archiveProgram) }

// install renames the running program to <exe>.old, which Windows allows
// while it runs but not deleting it, and the new one into place; Recover
// removes the .old copy at the next start. The program's own signature
// follows it (placeProgramSignature).
func install(next, target string) error {
	if err := swapAside(next, target, false); err != nil {
		return err
	}
	placeProgramSignature(next+programSignatureSuffix, target+programSignatureSuffix)
	return nil
}

// recoverFor is exe, or the program its .old copy belongs to.
func recoverFor(exe string) string { return strings.TrimSuffix(exe, ".old") }

// relaunchCommand runs exe with args.
func relaunchCommand(exe string, args ...string) (*exec.Cmd, error) {
	return exec.Command(exe, args...), nil
}

// recoverTarget restores or removes the .old copy the swap moved aside.
func recoverTarget(target string) { recoverAside(target) }
