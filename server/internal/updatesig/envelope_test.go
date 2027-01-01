package updatesig

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"testing"

	"hyperdrop/core/pqsig"
)

func TestTheEnvelopeHoldsBothSignatures(t *testing.T) {
	// A raw signature holding the mark and newlines is still one signature.
	raw := bytes.Repeat([]byte{'\n'}, pqsig.SignatureSize)
	copy(raw[50:], "\n"+envelopeMark)
	file := Seal([]byte(vectorFile), raw)
	if len(file) > MaxSize {
		t.Fatalf("the staged file is %d bytes, over the updater's %d", len(file), MaxSize)
	}
	sig, got, err := Open(file)
	if err != nil || string(sig) != vectorFile || !bytes.Equal(got, raw) {
		t.Fatalf("Open: %q, %d bytes, %v", sig, len(got), err)
	}
	if sig, got, err := Open(Seal([]byte(vectorFile), nil)); err != nil || got != nil || string(sig) != vectorFile {
		t.Fatalf("the signature file alone: %q, %d bytes, %v", sig, len(got), err)
	}
	// The API takes a signature file without its last newline, so the root
	// updater has to read it too.
	sig, got, err = Open(Seal([]byte(vectorFile[:len(vectorFile)-1]), raw))
	if err != nil || string(sig) != vectorFile || !bytes.Equal(got, raw) {
		t.Fatalf("no last newline: %q, %d bytes, %v", sig, len(got), err)
	}
	for name, bad := range map[string][]byte{"cut by a byte": file[:len(file)-1], "a byte more": append(bytes.Clone(file), 0),
		"nothing after the mark": file[:len(file)-len(raw)]} {
		if _, _, err := Open(bad); !errors.Is(err, ErrEnvelope) {
			t.Errorf("%s: %v, want ErrEnvelope", name, err)
		}
	}
	// A mark cut in half is no mark, and the signature file it leaves has a
	// line too many.
	sig, _, err = Open(file[:len(vectorFile)+5])
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := parse(sig); err == nil {
		t.Error("a file cut inside the mark still parses")
	}
}

func TestCheckMLDSA(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{pqsig.PublicKey(key)}
	_, signed, _, err := parse([]byte(vectorFile))
	if err != nil {
		t.Fatal(err)
	}
	good, err := pqsig.Sign(key, pqsig.ServerBinary, signed)
	if err != nil {
		t.Fatal(err)
	}
	if present, err := CheckMLDSA(keys, good, []byte(vectorFile)); !present || err != nil {
		t.Errorf("a good one: %v, %v", present, err)
	}
	if present, err := CheckMLDSA(keys, nil, []byte(vectorFile)); present || err != nil {
		t.Errorf("a missing one: %v, %v", present, err)
	}
	if _, err := CheckMLDSA(TrustedKeysMLDSA, good, []byte(vectorFile)); !errors.Is(err, pqsig.ErrUntrusted) {
		t.Errorf("under the release keys: %v", err)
	}
}
