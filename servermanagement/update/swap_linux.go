package update

import (
	"errors"
	"os/exec"
	"strings"
)

// archiveProgram is the program at the top of a Linux archive.
const archiveProgram = "hyperdrop-server-management"

// checkAppleSignature refuses: a Linux archive holds no Apple bundle.
func checkAppleSignature(string) error {
	return errors.New("there is no Apple signature on Linux")
}

// installTarget is exe itself.
func installTarget(exe string) (string, error) { return exe, nil }

// targetWritable is nil: renaming over a file needs only its directory.
func targetWritable(string) error { return nil }

// installedAt reads the version and build of the program at target by
// running it with --version (versionOf), never from the running process,
// which may predate the program now there.
func installedAt(target string) (string, int, error) { return versionOf(target) }

// unpacked is the program at the top of stage.
func unpacked(stage string) (string, error) { return unpackedProgram(stage, archiveProgram) }

// install renames the new program over the running one in one step.
func install(next, target string) error { return swapOver(next, target) }

// recoverFor is exe, or the program its .old copy belongs to.
func recoverFor(exe string) string { return strings.TrimSuffix(exe, ".old") }

// relaunchCommand runs exe with args.
func relaunchCommand(exe string, args ...string) (*exec.Cmd, error) {
	return exec.Command(exe, args...), nil
}

// recoverTarget does nothing: the Linux swap is one rename and keeps no
// .old copy, so a file of that name beside the binary is not ours.
func recoverTarget(string) {}
