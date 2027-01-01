package updatesig

import (
	"bytes"
	"errors"

	"hyperdrop/core/pqsig"
)

// The root updater hands verify-update one signature file of at most MaxSize
// bytes, staged.sig. It holds the release's signature file alone, or, when
// the release has an ML-DSA signature too, both (Seal):
//
//	<the signature file, five lines>
//	mldsa65 3309
//	<the 3,309 raw bytes>
//
// The raw bytes, not their base64, are what keeps the two under MaxSize.

const envelopeMark = "mldsa65 3309\n"

// mldsaMode is what a server binary with no ML-DSA signature means.
const mldsaMode = pqsig.Checked

// ErrEnvelope is a staged signature file whose ML-DSA part is not one
// signature.
var ErrEnvelope = errors.New("the staged ML-DSA signature is malformed")

// Seal is the staged signature file for sig, a release's signature file, and
// raw, its raw ML-DSA signature or nothing. The mark needs a line of its own,
// so a signature file without its last newline gets one.
func Seal(sig, raw []byte) []byte {
	if len(raw) == 0 {
		return sig
	}
	var newline []byte
	if !bytes.HasSuffix(sig, []byte("\n")) {
		newline = []byte("\n")
	}
	return bytes.Join([][]byte{sig, newline, []byte(envelopeMark), raw}, nil)
}

// Open splits what Seal joined. Only the first mark counts: the signature
// file before it is text that Verify holds to its five lines, and everything
// after it is the raw signature.
func Open(file []byte) (sig, raw []byte, err error) {
	i := bytes.Index(file, []byte("\n"+envelopeMark))
	if i < 0 {
		return file, nil, nil
	}
	sig, raw = file[:i+1], file[i+1+len(envelopeMark):]
	if len(raw) != pqsig.SignatureSize {
		return nil, nil, ErrEnvelope
	}
	return sig, raw, nil
}

// CheckMLDSA holds raw, the binary's raw ML-DSA signature or nothing, to the
// statement in sig, a signature file Verify accepted for that binary: Verify
// is what ties the statement to the binary's bytes. present is false for a
// missing one that is accepted (pqsig.Check).
func CheckMLDSA(keys []string, raw, sig []byte) (present bool, err error) {
	_, signed, _, err := parse(sig)
	if err != nil {
		return false, err
	}
	return pqsig.Check(mldsaMode, keys, pqsig.ServerBinary, signed, raw)
}
