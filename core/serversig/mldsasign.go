package serversig

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"slices"

	"hyperdrop/core/pqsig"
)

// SignMLDSA makes the raw ML-DSA signature that goes beside the Ed25519 one
// ed makes over statement, with the key beside edPath (MLDSAKeyPath).
//
// A release key never signs alone: when ed's public half is in releaseEd,
// the key beside it must be there and be the other half of the same pair, at
// the same place in releaseMLDSA. Any
// other key, a throwaway or a development one, may have no ML-DSA key, and
// the answer is then nil.
func SignMLDSA(edPath string, ed ed25519.PrivateKey, releaseEd, releaseMLDSA []string, ctx pqsig.Context, statement []byte) ([]byte, error) {
	pair := slices.Index(releaseEd, PublicKey(ed))
	release := pair >= 0
	key, err := LoadMLDSASibling(edPath)
	if errors.Is(err, ErrNoMLDSAKey) && !release {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if release && (pair >= len(releaseMLDSA) || releaseMLDSA[pair] != pqsig.PublicKey(key)) {
		return nil, fmt.Errorf("%s is not the ML-DSA release key that goes with the Ed25519 one", MLDSAKeyPath(edPath))
	}
	return pqsig.Sign(key, ctx, statement)
}

// WriteMLDSA writes raw as artifact's ML-DSA signature file. With no raw it
// removes the file, so a signature of an earlier artifact at that path never
// stays beside a new one.
func WriteMLDSA(artifact string, raw []byte) error {
	path := artifact + pqsig.Suffix
	if raw == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return os.WriteFile(path, pqsig.File(raw), 0o644)
}

// ReadMLDSA reads artifact's ML-DSA signature file and answers the raw
// signature, nil when there is no file.
func ReadMLDSA(artifact string) ([]byte, error) {
	path := artifact + pqsig.Suffix
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Size() > pqsig.MaxFile {
		return nil, fmt.Errorf("%s: %w", path, pqsig.ErrMalformed)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := pqsig.ParseFile(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return raw, nil
}

// mldsaMode is what a server binary, or a Server Management archive or
// program, with no ML-DSA signature means.
const mldsaMode = pqsig.Checked

// SignedStatement is the statement a signature file Sign wrote is over: its
// first four lines.
func SignedStatement(sig []byte) []byte {
	i := bytes.LastIndex(sig, []byte("\nsignature "))
	if i < 0 {
		return nil
	}
	return sig[:i+1]
}

// CheckMLDSA holds raw, a server binary's raw ML-DSA signature or nothing, to
// the statement of sig, the signature file VerifyReader accepted for that
// binary: VerifyReader is what ties the statement to the binary's bytes.
// present is false for a missing one that is accepted (pqsig.Check).
func CheckMLDSA(keys []string, raw, sig []byte) (present bool, err error) {
	return pqsig.Check(mldsaMode, keys, pqsig.ServerBinary, SignedStatement(sig), raw)
}

// CheckManagementMLDSA is CheckMLDSA for a Server Management archive, over
// ManagementStatement.
func CheckManagementMLDSA(keys []string, raw []byte, name string, build int, archive []byte) (present bool, err error) {
	st, err := ManagementStatement(name, build, archive)
	if err != nil {
		return false, err
	}
	return pqsig.Check(mldsaMode, keys, pqsig.ManagementArchive, []byte(st), raw)
}

// CheckManagementProgramMLDSA is CheckMLDSA for a Server Management program,
// over ManagementProgramStatement.
func CheckManagementProgramMLDSA(keys []string, raw, program []byte) (present bool, err error) {
	return pqsig.Check(mldsaMode, keys, pqsig.ManagementProgram, []byte(ManagementProgramStatement(program)), raw)
}
