package serversig

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
)

// vectorSeed, vectorRaw and vectorFile are the shared test vector: the
// verifier's TestTheCoreVectorVerifies (server/internal/updatesig) holds the
// same file and the public key of this seed. Changing the format means
// changing both.
var (
	vectorSeed = bytes.Repeat([]byte{7}, ed25519.SeedSize)
	vectorRaw  = []byte("hyperdrop test binary\n")
)

const vectorFile = "hyperdrop-server-signature 3\n" +
	"version 1.0.0\n" +
	"arch amd64\n" +
	"sha256 702689a4f1fefb4715e4314fc922f035ab121586a74c39cb17c85279940bfab6\n" +
	"signature /wYtAQ2eBbHRiADUZ2CfpPAbzrhQaiFHzvgnLRTKE7Zk9+xo4GN83YvaLgnN4JpWZE0Cj8s48Wm3uHq4BT+OAQ==\n"

func TestTheVectorIsStable(t *testing.T) {
	got, err := Sign(ed25519.NewKeyFromSeed(vectorSeed), "1.0.0", "amd64", vectorRaw)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != vectorFile {
		t.Fatalf("the signature format moved; update BOTH vectors:\n%s", got)
	}
}

func TestSignRefusesAMalformedStatement(t *testing.T) {
	key := ed25519.NewKeyFromSeed(vectorSeed)
	for _, c := range [][2]string{{"4.2", "amd64"}, {"4.2.0\nx", "amd64"}, {"4.2.0", "amd 64"}, {"4.2.0", ""}} {
		if _, err := Sign(key, c[0], c[1], vectorRaw); err == nil {
			t.Fatalf("signed version %q arch %q", c[0], c[1])
		}
	}
}

func TestRawUncompressesAGzipAndPassesAnythingElse(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(vectorRaw)
	zw.Close()
	for _, in := range [][]byte{buf.Bytes(), vectorRaw} {
		out, err := Raw(in)
		if err != nil || !bytes.Equal(out, vectorRaw) {
			t.Fatalf("Raw = %q, %v", out, err)
		}
	}
}

func TestAKeyRoundTripsAndAMissingOneIsErrNoKey(t *testing.T) {
	key := ed25519.NewKeyFromSeed(vectorSeed)
	pemBytes, err := MarshalKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadKey(func(string) string { return path })
	if err != nil || !got.Equal(key) {
		t.Fatalf("LoadKey = %v", err)
	}
	if _, err := LoadKey(func(string) string { return path + "-missing" }); err != ErrNoKey {
		t.Fatalf("missing key: %v", err)
	}
}

func TestSourceVersionReadsTheServerConstant(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nconst version = \"4.2.0\"\n"), 0o644)
	if v, err := SourceVersion(dir); err != nil || v != "4.2.0" {
		t.Fatalf("SourceVersion = %q, %v", v, err)
	}
}
