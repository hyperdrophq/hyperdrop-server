package serversig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// A Server Management program built without cgo (the Windows program and the
// Linux ones, in a zip, a .deb or an .rpm) has a detached signature made with
// the Server Management release key. A release publishes each beside its
// downloads, and a program rebuilt from the release's source is checked
// against it: the downloads' own bytes differ from build to build, the
// program inside does not. The Windows zip also carries its program's
// signature inside, <program>.sig: no Windows program here is
// Authenticode-signed, so the app that opens Server Management's scheme
// checks the registered program against it before launching it. The signed
// statement is two lines, newlines included:
//
//	hyperdrop-server-management-program
//	<64 hex digits of the program's SHA-256>
//
// and the .sig holds the base64 Ed25519 signature over it and a newline. Its
// first line differs from ManagementHeader's, so an archive's signature never
// verifies a program, nor a program's an archive. testdata/management-program
// holds a vector the Windows app's verifier reads.

// ManagementProgramHeader is the first line of a Server Management program's
// statement.
const ManagementProgramHeader = "hyperdrop-server-management-program"

// ErrProgramSignature is every refusal VerifyManagementProgram answers.
var ErrProgramSignature = errors.New("the Server Management program's signature does not verify")

// maxProgramSignature bounds a program's .sig file; a real one is 89 bytes.
const maxProgramSignature = 1 << 10

// ManagementProgramStatement is the two lines a program's signature covers.
func ManagementProgramStatement(program []byte) string {
	sum := sha256.Sum256(program)
	return ManagementProgramHeader + "\n" + hex.EncodeToString(sum[:]) + "\n"
}

// SignManagementProgram returns a program's .sig file: the base64 Ed25519
// signature over ManagementProgramStatement and a newline.
func SignManagementProgram(key ed25519.PrivateKey, program []byte) []byte {
	sig := ed25519.Sign(key, []byte(ManagementProgramStatement(program)))
	return []byte(base64.StdEncoding.EncodeToString(sig) + "\n")
}

// VerifyManagementProgram checks sig, the content of a program's .sig file,
// against program under keys (base64 Ed25519, ManagementKeys in production).
// ASCII whitespace around the signature is ignored. Every refusal wraps
// ErrProgramSignature.
func VerifyManagementProgram(keys []string, sig, program []byte) error {
	if len(sig) > maxProgramSignature {
		return fmt.Errorf("%w: the signature file is malformed", ErrProgramSignature)
	}
	text := strings.Trim(string(sig), " \t\r\n")
	if text == "" {
		return fmt.Errorf("%w: the program is not signed", ErrProgramSignature)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || strings.ContainsAny(text, "\r\n") || len(raw) != ed25519.SignatureSize {
		return fmt.Errorf("%w: the signature file is malformed", ErrProgramSignature)
	}
	statement := []byte(ManagementProgramStatement(program))
	for _, k := range keys {
		pub, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(ed25519.PublicKey(pub), statement, raw) {
			return nil
		}
	}
	return fmt.Errorf("%w: no Server Management release key signed it", ErrProgramSignature)
}
