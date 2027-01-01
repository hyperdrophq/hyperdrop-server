package webbundle

import (
	"slices"

	"hyperdrop/core/pqsig"
)

// Keys are the public keys a bundle's signatures are held to.
type Keys struct {
	// Ed25519 are the keys Verify takes, and MLDSA those CheckMLDSA takes.
	Ed25519, MLDSA []string
}

// ReleaseKeys are the keys of a HyperDrop release, the caller's own copy.
func ReleaseKeys() Keys {
	return Keys{Ed25519: slices.Clone(TrustedKeys), MLDSA: slices.Clone(TrustedKeysMLDSA)}
}

// Signatures are the two signatures a bundle travels with.
type Signatures struct {
	// File is the signature file Sign wrote.
	File []byte
	// MLDSA is the raw ML-DSA signature of the same statement (core/pqsig),
	// nil when the release has none.
	MLDSA []byte
}

// Check holds both of a bundle's signatures to keys: File must verify, and
// MLDSA must when the bundle came with one. present is false for a missing
// ML-DSA signature that is accepted.
func Check(keys Keys, s Signatures, version string, build int, contract string, archive []byte) (present bool, err error) {
	if err := Verify(keys.Ed25519, s.File, version, build, contract, archive); err != nil {
		return false, err
	}
	return CheckMLDSA(keys.MLDSA, s.MLDSA, version, build, contract, archive)
}

// Signatures reads the signatures the pin holds.
func (p Pin) Signatures() (Signatures, error) {
	s := Signatures{File: []byte(p.Signature)}
	if p.SignatureMLDSA == "" {
		return s, nil
	}
	raw, err := pqsig.ParseFile([]byte(p.SignatureMLDSA))
	if err != nil {
		return Signatures{}, err
	}
	s.MLDSA = raw
	return s, nil
}
