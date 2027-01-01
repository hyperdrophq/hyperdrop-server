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

// ManagementKeysMLDSA are the ML-DSA-65 halves of ManagementKeys
// (core/pqsig), base64.
var ManagementKeysMLDSA = []string{
	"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",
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
