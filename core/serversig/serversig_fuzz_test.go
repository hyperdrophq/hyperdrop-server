package serversig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

// A server binary's signature file arrives with the download. Verify accepts
// only the file the key writes for exactly this binary and architecture, its
// final newline aside, and a refusal names no version.
func FuzzVerify(f *testing.F) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize))
	keys := []string{"", base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	raw := []byte("a server binary\n")
	sig, err := Sign(key, "1.8.1", "amd64", raw)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sig, raw, "amd64")
	f.Add(sig, raw, "arm64")
	f.Add(sig[:len(sig)-1], raw, "amd64")
	f.Add(append(bytes.Clone(sig), '\n'), raw, "amd64")
	f.Add(bytes.Replace(sig, []byte("1.8.1"), []byte("1.8.2"), 1), raw, "amd64")
	f.Add(bytes.ReplaceAll(sig, []byte("\n"), []byte("\r\n")), raw, "amd64")
	f.Add([]byte{}, raw, "amd64")
	f.Fuzz(func(t *testing.T, sig, raw []byte, arch string) {
		v, err := Verify(keys, sig, raw, arch)
		if err != nil {
			if v != (Verified{}) {
				t.Fatalf("a refused signature answered %+v", v)
			}
			return
		}
		st, err := Statement(v.Version, arch, raw)
		if err != nil {
			t.Fatalf("verified %+v, which has no statement: %v", v, err)
		}
		line, ok := bytes.CutPrefix(sig, []byte(st+"signature "))
		got, _ := base64.StdEncoding.DecodeString(string(line))
		if !ok || v.Arch != arch || !bytes.Equal(got, ed25519.Sign(key, []byte(st))) {
			t.Fatalf("verified %q, which is not the key's signature over %q", sig, st)
		}
	})
}

// A Server Management program's signature is read from beside the program.
// Verify accepts only the signature the key makes over exactly that program.
func FuzzVerifyManagementProgram(f *testing.F) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, ed25519.SeedSize))
	keys := []string{base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	program := []byte("MZ a program")
	sig := SignManagementProgram(key, program)
	f.Add(sig, program)
	f.Add(sig, []byte("MZ another"))
	f.Add(sig[:8], program)
	f.Add(bytes.Repeat([]byte("A"), maxProgramSignature+1), program)
	f.Fuzz(func(t *testing.T, sig, program []byte) {
		if VerifyManagementProgram(keys, sig, program) != nil {
			return
		}
		got, _ := base64.StdEncoding.DecodeString(string(bytes.Trim(sig, " \t\r\n")))
		if !bytes.Equal(got, ed25519.Sign(key, []byte(ManagementProgramStatement(program)))) {
			t.Fatalf("verified %q, which is not the key's signature over the program", sig)
		}
	})
}
