package serversig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/core/pqsig"
)

// managementProgramVectorSig is the shared Windows Server Management program
// vector: the .sig SignManagementProgram writes with vectorSeed over
// managementProgramVector. testdata/management-program holds the same bytes
// for the Windows app's verifier.
const managementProgramVectorSig = "d470pS5HfqX9r0sxpOcv7DpQkZ6vW7+n0zUnqlhtZjdZktlXI57nyEnKh1fJElxdQXz0ZOwPw14ZoPuVjkPMBg==\n"

var managementProgramVector = []byte("hyperdrop server management test program\n")

func vectorPublicKey() string {
	return base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(vectorSeed).Public().(ed25519.PublicKey))
}

func TestTheManagementProgramVectorIsStable(t *testing.T) {
	got := SignManagementProgram(ed25519.NewKeyFromSeed(vectorSeed), managementProgramVector)
	if string(got) != managementProgramVectorSig {
		t.Fatalf("the Server Management program signature format moved; update the vector and testdata:\n%s", got)
	}
}

func TestManagementProgramStatementIsTheTwoLines(t *testing.T) {
	want := "hyperdrop-server-management-program\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"
	if got := ManagementProgramStatement([]byte("abc")); got != want {
		t.Fatalf("statement = %q", got)
	}
}

// A program verifies only under a trusted key, unchanged, with a well-formed
// signature; an archive's signature never stands in for it.
func TestVerifyManagementProgram(t *testing.T) {
	key := ed25519.NewKeyFromSeed(vectorSeed)
	keys := []string{vectorPublicKey()}
	sig := SignManagementProgram(key, managementProgramVector)
	if err := VerifyManagementProgram(keys, sig, managementProgramVector); err != nil {
		t.Fatalf("a signed program was refused: %v", err)
	}
	if err := VerifyManagementProgram(keys, []byte("  "+strings.TrimSpace(string(sig))+"\r\n"), managementProgramVector); err != nil {
		t.Fatalf("whitespace around the signature was refused: %v", err)
	}
	other := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	archiveSig, _ := SignManagement(key, "hyperdrop-server-management.exe", 1, managementProgramVector)
	for name, c := range map[string]struct {
		keys         []string
		sig, program []byte
	}{
		"changed byte":         {keys, sig, append([]byte("X"), managementProgramVector[1:]...)},
		"untrusted key":        {[]string{base64.StdEncoding.EncodeToString(other.Public().(ed25519.PublicKey))}, sig, managementProgramVector},
		"no signature":         {keys, nil, managementProgramVector},
		"not base64":           {keys, []byte("not a signature\n"), managementProgramVector},
		"archive signature":    {keys, archiveSig, managementProgramVector},
		"oversized signature":  {keys, []byte(strings.Repeat("A", 2048)), managementProgramVector},
		"CR inside the base64": {keys, []byte(string(sig[:10]) + "\r" + string(sig[10:])), managementProgramVector},
		"no keys":              {nil, sig, managementProgramVector},
	} {
		err := VerifyManagementProgram(c.keys, c.sig, c.program)
		if !errors.Is(err, ErrProgramSignature) {
			t.Errorf("%s: err = %v, want ErrProgramSignature", name, err)
		}
	}
}

// testdata/management-program is the vector as files the Windows app's tests
// read: key.pub, program, program.sig, and refused/ (each a program whose .sig
// beside it must be refused). HYPERDROP_WRITE_MANAGEMENT_PROGRAM_FIXTURES=1
// writes them.
func TestTheManagementProgramFixturesAreCurrent(t *testing.T) {
	key := ed25519.NewKeyFromSeed(vectorSeed)
	sig := SignManagementProgram(key, managementProgramVector)
	second, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{7}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"key.pub":               []byte(vectorPublicKey() + "\n"),
		"program":               managementProgramVector,
		"program.sig":           sig,
		"refused/changed":       append([]byte("X"), managementProgramVector[1:]...),
		"refused/changed.sig":   sig,
		"refused/empty-sig":     managementProgramVector,
		"refused/empty-sig.sig": nil,
		"key.mldsa.pub":         []byte(pqsig.PublicKey(second) + "\n"),
	}
	dir := filepath.Join("testdata", "management-program")
	if os.Getenv("HYPERDROP_WRITE_MANAGEMENT_PROGRAM_FIXTURES") == "1" {
		for name, b := range files {
			p := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		raw, err := pqsig.Sign(second, pqsig.ManagementProgram, []byte(ManagementProgramStatement(managementProgramVector)))
		if err != nil {
			t.Fatal(err)
		}
		if err := WriteMLDSA(filepath.Join(dir, "program"), raw); err != nil {
			t.Fatal(err)
		}
	}
	// An ML-DSA signature differs each time it is made, so the file is checked
	// rather than compared.
	raw, err := ReadMLDSA(filepath.Join(dir, "program"))
	if err != nil {
		t.Fatal(err)
	}
	if present, err := CheckManagementProgramMLDSA([]string{pqsig.PublicKey(second)}, raw, managementProgramVector); !present || err != nil {
		t.Errorf("program.mldsa.sig is not current: %v", err)
	}
	for name, want := range files {
		got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil || string(got) != string(want) {
			t.Errorf("%s is not current (run with HYPERDROP_WRITE_MANAGEMENT_PROGRAM_FIXTURES=1): %v", name, err)
		}
	}
}
