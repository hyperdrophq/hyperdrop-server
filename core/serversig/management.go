package serversig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// A Server Management release archive carries a detached signature with its own
// key, separate from the server binaries' key. The signed statement is four
// lines, newlines included:
//
//	hyperdrop-server-management
//	<archive file name>
//	<build>
//	<64 hex digits of the archive's SHA-256>
//
// and the archive's .sig file holds the base64 Ed25519 signature over it
// and a newline. The name and build in the statement stop a signed archive
// from being served under another name or as another build.
// servermanagement/update.Verify is the verifying half; it builds its statement
// with ManagementStatement, and a shared test vector (TestTheManagementVectorIsStable
// here, TestTheCoreManagementVectorVerifies there) pins the format.

// ManagementHeader is the first line of a Server Management archive's statement.
const ManagementHeader = "hyperdrop-server-management"

// ManagementKeys are the Server Management release public keys, base64
// Ed25519: servermanagement/update installs an archive, and the Windows app
// launches a program, only when one of them signed it. The private half lives
// on the release Mac (DefaultManagementKeyPath).
var ManagementKeys = []string{
	"mPHXBvtcFFpOzM9yIUwKMBjlLWAtwkg4ACp9j0zgozM=",
}

// ManagementKeyEnv names a Server Management signing key file other than
// DefaultManagementKeyPath's.
const ManagementKeyEnv = "HYPERDROP_SERVER_MANAGEMENT_SIGNING_KEY"

// DefaultManagementKeyPath is where the release Mac keeps the Server Management
// private key: ~/.config/hyperdrop/release/server-management-update-ed25519.key.
func DefaultManagementKeyPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "hyperdrop", "release", "server-management-update-ed25519.key")
}

// ErrNoManagementKey reports that no Server Management signing key is on this machine.
var ErrNoManagementKey = errors.New("no Server Management signing key on this machine")

// LoadManagementKey reads the Server Management private key from ManagementKeyEnv's path,
// else DefaultManagementKeyPath. ErrNoManagementKey when neither holds a file.
func LoadManagementKey(getenv func(string) string) (ed25519.PrivateKey, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	path := getenv(ManagementKeyEnv)
	if path == "" {
		path = DefaultManagementKeyPath()
	}
	return loadKeyFile(path, ErrNoManagementKey)
}

// ManagementStatement is the four lines a Server Management archive's signature
// covers. name is the archive's bare file name and build a positive build
// number; anything else is refused.
func ManagementStatement(name string, build int, archive []byte) (string, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\n\r") {
		return "", fmt.Errorf("archive name %q is not a bare file name", name)
	}
	if build <= 0 {
		return "", fmt.Errorf("build %d is not a positive build number", build)
	}
	sum := sha256.Sum256(archive)
	return ManagementHeader + "\n" +
		name + "\n" +
		strconv.Itoa(build) + "\n" +
		hex.EncodeToString(sum[:]) + "\n", nil
}

// SignManagement returns the .sig file for a Server Management archive: the base64
// Ed25519 signature over ManagementStatement and a newline.
func SignManagement(key ed25519.PrivateKey, name string, build int, archive []byte) ([]byte, error) {
	st, err := ManagementStatement(name, build, archive)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(key, []byte(st))
	return []byte(base64.StdEncoding.EncodeToString(sig) + "\n"), nil
}
