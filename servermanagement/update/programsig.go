package update

import "os"

// programSignatureSuffix names a Windows program's own signature beside it
// (serversig.SignManagementProgram), which the HyperDrop app checks before it
// launches the program through its scheme.
//
//lint:ignore U1000 only the Windows swap reads it
const programSignatureSuffix = ".sig"

// placeProgramSignature puts the archive's signature for the program just
// installed (staged) beside it (installed), or removes the one there when the
// archive carries none, so the signature beside a program is always that
// program's or absent. It is best effort: a missing signature only makes the
// app open Server Management's steps instead of the program itself.
func placeProgramSignature(staged, installed string) {
	if _, err := os.Stat(staged); err == nil {
		if os.Rename(staged, installed) == nil {
			return
		}
	}
	_ = os.Remove(installed)
}
