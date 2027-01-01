package serversig

import (
	"context"
	"errors"
	"fmt"
	"time"

	"hyperdrop/core/pqsig"
)

// Signatures are the two release signatures a server binary travels with.
type Signatures struct {
	// File is the signature file Sign wrote.
	File []byte
	// MLDSA is the raw ML-DSA signature of the same statement (core/pqsig),
	// nil when the release has none.
	MLDSA []byte
}

// fetchTimeout bounds the download of an ML-DSA signature file, which is a few
// kilobytes: an answer that stalls never holds up the install it belongs to.
var fetchTimeout = 30 * time.Second

// FetchMLDSA is the raw ML-DSA signature in name's signature file, which fetch
// downloads, or nil when the download failed: a signature that cannot be had
// is a missing one, which the product's own check judges. A file that came and
// is not a signature is refused, and a ctx that ended is its own error, never
// a missing signature.
func FetchMLDSA(ctx context.Context, name string, fetch func(context.Context) ([]byte, error)) ([]byte, error) {
	bounded, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	file, fetchErr := fetch(bounded)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if fetchErr != nil {
		return nil, nil
	}
	raw, err := pqsig.ParseFile(file)
	if err != nil {
		return nil, fmt.Errorf("%s%s: %w", name, pqsig.Suffix, err)
	}
	return raw, nil
}

// Check holds s.MLDSA to the statement in s.File, which VerifyReader has
// accepted for the binary.
func (s Signatures) Check(mldsaKeys []string) error {
	if len(s.File) == 0 {
		return errors.New("the server binary is not signed")
	}
	_, err := CheckMLDSA(mldsaKeys, s.MLDSA, s.File)
	return err
}
