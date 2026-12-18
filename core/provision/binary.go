package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// ArchFor maps `uname -m` output to a Go GOARCH. The error names what the
// target reported, because "unsupported architecture" alone tells the user
// nothing they can act on.
func ArchFor(unameM string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(unameM)) {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64", "armv8l":
		return "arm64", nil
	case "":
		return "", fmt.Errorf("could not read the server's CPU architecture (`uname -m` returned nothing)")
	default:
		return "", fmt.Errorf("unsupported CPU architecture %q — HyperDrop ships 64-bit x86 (x86_64) and ARM (aarch64) builds", strings.TrimSpace(unameM))
	}
}

// SHA256Hex is the integrity check the script re-runs on the uploaded file:
// a truncated transfer then fails loudly instead of producing a binary that
// won't exec for reasons nobody can read.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
