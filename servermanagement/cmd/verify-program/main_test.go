package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/core/pqsig"
	"hyperdrop/core/serversig"
	"hyperdrop/servermanagement/programfile/fixture"
)

func TestVerifyProgram(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{base64.StdEncoding.EncodeToString(pub)}
	second, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	program := []byte("the program")
	sum := sha256.Sum256(program)
	good := write("program", program)
	sig := write("program.sig", serversig.SignManagementProgram(priv, program))
	call := func(args ...string) (int, string, string) {
		var out, errs bytes.Buffer
		status := run(args, keys, []string{pqsig.PublicKey(second)}, &out, &errs)
		return status, out.String(), errs.String()
	}

	status, out, errs := call(good, sig)
	if want := good + ": signature valid (sha256 " + hex.EncodeToString(sum[:]) + ")\n"; status != 0 || out != want {
		t.Fatalf("a signed program: status %d, stdout %q, stderr %q; want %q", status, out, errs, want)
	}

	// The ML-DSA signature beside the signature file is checked too.
	both := write("both.sig", serversig.SignManagementProgram(priv, program))
	for _, c := range []struct {
		context pqsig.Context
		status  int
		out     string
	}{
		{pqsig.ManagementProgram, 0, good + ": both signatures valid (sha256 " + hex.EncodeToString(sum[:]) + ")\n"},
		{pqsig.ManagementArchive, 1, ""},
	} {
		raw, err := pqsig.Sign(second, c.context, []byte(serversig.ManagementProgramStatement(program)))
		if err != nil {
			t.Fatal(err)
		}
		write("both"+pqsig.Suffix, pqsig.File(raw))
		if status, out, errs := call(good, both); status != c.status || out != c.out {
			t.Fatalf("an ML-DSA signature for %s: status %d, stdout %q, stderr %q", c.context, status, out, errs)
		}
	}

	tampered := write("tampered", []byte("the program!"))
	if status, out, errs := call(tampered, sig); status != 1 || out != "" || !strings.Contains(errs, "does not verify") {
		t.Fatalf("a changed program: status %d, stdout %q, stderr %q", status, out, errs)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	otherSig := write("other.sig", serversig.SignManagementProgram(other, program))
	if status, _, errs := call(good, otherSig); status != 1 || !strings.Contains(errs, "does not verify") {
		t.Fatalf("a signature by another key: status %d, stderr %q", status, errs)
	}
	if status, _, _ := call(good, write("empty.sig", nil)); status != 1 {
		t.Fatalf("an empty signature file: status %d", status)
	}
	if status, _, errs := call(filepath.Join(dir, "absent"), sig); status != 1 || errs == "" {
		t.Fatalf("a program that is not there: status %d, stderr %q", status, errs)
	}

	// The program inside a download, written out for a byte comparison.
	archive := write("hyperdrop-server-management_1.2.3-4_amd64.deb", fixture.Deb("./usr/bin/hyperdrop-server-management", program))
	taken := filepath.Join(dir, "taken")
	status, out, errs = call("-archive", "-out", taken, archive, sig)
	if status != 0 || !strings.Contains(out, "signature valid (sha256 "+hex.EncodeToString(sum[:])+")") {
		t.Fatalf("a signed program inside a .deb: status %d, stdout %q, stderr %q", status, out, errs)
	}
	if got, _ := os.ReadFile(taken); !bytes.Equal(got, program) {
		t.Fatalf("-out wrote %d bytes, not the program", len(got))
	}
	wrong := write("server-management-1.2.3-4-linux-amd64.zip", fixture.Zip(map[string][]byte{"hyperdrop-server-management": []byte("another")}))
	refused := filepath.Join(dir, "refused")
	if status, _, _ := call("-archive", "-out", refused, wrong, sig); status != 1 {
		t.Fatalf("another program inside a zip: status %d", status)
	}
	if _, err := os.Stat(refused); err != nil {
		t.Fatalf("-out writes the program even when its signature is refused, so it can be compared: %v", err)
	}

	for _, args := range [][]string{{}, {good}, {good, sig, "extra"}, {"-nope", good, sig}} {
		if status, _, errs := call(args...); status != 2 || !strings.Contains(errs, "usage") {
			t.Errorf("%q: status %d, stderr %q; want the usage and 2", args, status, errs)
		}
	}
}

// The tool trusts the keys every installed Server Management trusts.
func TestTheToolChecksAgainstTheReleaseKeys(t *testing.T) {
	if len(serversig.ManagementKeys) == 0 {
		t.Fatal("serversig.ManagementKeys is empty")
	}
	if len(trustedKeys) != len(serversig.ManagementKeys) {
		t.Fatal("verify-program does not check against serversig.ManagementKeys")
	}
}
