package update

import (
	"os"

	"hyperdrop/core/pqsig"
)

// programSignatureSuffixes name a Windows program's own signatures beside it
// (serversig.SignManagementProgram, and the ML-DSA one of core/pqsig), which
// the HyperDrop app checks before it launches the program through its scheme.
//
//lint:ignore U1000 only the Windows swap reads it
var programSignatureSuffixes = []string{".sig", pqsig.Suffix}

// placeProgramSignatures puts the archive's signatures for the program just
// installed (next) beside it (target), and removes one there that the archive
// does not carry, so a signature beside a program is always that program's or
// absent. It is best effort: a missing signature only makes the app open Server
// Management's steps instead of the program itself.
func placeProgramSignatures(next, target string) {
	for _, suffix := range programSignatureSuffixes {
		if _, err := os.Stat(next + suffix); err == nil && os.Rename(next+suffix, target+suffix) == nil {
			continue
		}
		_ = os.Remove(target + suffix)
	}
}
