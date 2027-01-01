package pqsig

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "write testdata/vector.json again")

// fixedKey is a key made from a fixed seed: a test key that signs nothing
// anyone trusts.
func fixedKey(t *testing.T, fill byte) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{fill}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var statement = []byte("hyperdrop-server-signature 3\nversion 1.20.0\narch amd64\nsha256 " + strings.Repeat("ab", 32) + "\n")

func TestCheckAcceptsOnlyTheSignedStatement(t *testing.T) {
	key, other := fixedKey(t, 1), fixedKey(t, 2)
	raw, err := Sign(key, ServerBinary, statement)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != SignatureSize {
		t.Fatalf("signature is %d bytes, want %d", len(raw), SignatureSize)
	}
	changed := bytes.Clone(statement)
	changed[len(changed)-2] ^= 1
	flipped := bytes.Clone(raw)
	flipped[100] ^= 1
	keys := []string{"not a key", PublicKey(key)}
	for _, mode := range []Mode{Checked, Required} {
		for _, c := range []struct {
			name      string
			keys      []string
			ctx       Context
			statement []byte
			raw       []byte
			want      error
		}{
			{"good", keys, ServerBinary, statement, raw, nil},
			{"another context", keys, WebBundle, statement, raw, ErrUntrusted},
			{"a changed statement", keys, ServerBinary, changed, raw, ErrUntrusted},
			{"a changed signature", keys, ServerBinary, statement, flipped, ErrUntrusted},
			{"another key", []string{PublicKey(other)}, ServerBinary, statement, raw, ErrUntrusted},
			{"no keys", nil, ServerBinary, statement, raw, ErrUntrusted},
			{"cut short", keys, ServerBinary, statement, raw[:SignatureSize-1], ErrMalformed},
		} {
			present, err := Check(mode, c.keys, c.ctx, c.statement, c.raw)
			if !errors.Is(err, c.want) {
				t.Errorf("mode %d, %s: %v, want %v", mode, c.name, err, c.want)
			}
			if !present {
				t.Errorf("mode %d, %s: a signature that was sent reads as missing", mode, c.name)
			}
		}
	}
}

func TestAMissingSignature(t *testing.T) {
	keys := []string{PublicKey(fixedKey(t, 1))}
	if present, err := Check(Checked, keys, ServerBinary, statement, nil); present || err != nil {
		t.Errorf("Checked: %v, %v; want missing and accepted", present, err)
	}
	if present, err := Check(Required, keys, ServerBinary, statement, nil); present || !errors.Is(err, ErrMissing) {
		t.Errorf("Required: %v, %v; want ErrMissing", present, err)
	}
	if _, err := Check(Mode(0), keys, ServerBinary, statement, nil); err == nil {
		t.Error("the zero Mode accepted a missing signature")
	}
}

func TestContextsDiffer(t *testing.T) {
	seen := map[Context]bool{}
	for _, c := range []Context{ServerBinary, WebBundle, Extension, WindowsInstaller, WindowsPrograms, ManagementArchive, ManagementProgram} {
		if c == "" || seen[c] {
			t.Errorf("context %q is empty or used twice", c)
		}
		seen[c] = true
	}
	if _, err := Sign(fixedKey(t, 1), "", statement); err == nil {
		t.Error("signed without a context")
	}
}

func TestASidecarHasOneSpelling(t *testing.T) {
	raw := bytes.Repeat([]byte{7}, SignatureSize)
	file := File(raw)
	if len(file) != 4413 {
		t.Errorf("a sidecar is %d bytes, want 4413", len(file))
	}
	got, err := ParseFile(file)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("ParseFile: %v", err)
	}
	line := string(file[:len(file)-1])
	for name, bad := range map[string]string{
		"empty":           "",
		"no newline":      line,
		"CRLF":            line + "\r\n",
		"two newlines":    line + "\n\n",
		"a second line":   line + "\nmore\n",
		"a leading space": " " + line + "\n",
		"split":           line[:76] + "\n" + line[76:] + "\n",
		"an HTML page":    "<!doctype html><title>Not found</title>\n",
		"one byte short":  base64.StdEncoding.EncodeToString(raw[1:]) + "\n",
		"one byte long":   base64.StdEncoding.EncodeToString(append(bytes.Clone(raw), 1)) + "\n",
		"oversized":       strings.Repeat("A", MaxFile+1),
	} {
		if _, err := ParseFile([]byte(bad)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v, want ErrMalformed", name, err)
		}
	}
}

type vector struct {
	Context   string `json:"context"`
	Statement string `json:"statement"`
	PublicKey string `json:"publicKey"`
	Sidecar   string `json:"sidecar"`
}

// TestTheVectorVerifies holds the format to a stored signature, which the
// Windows extensions' C# verifier reads too.
func TestTheVectorVerifies(t *testing.T) {
	const path = "testdata/vector.json"
	if *update {
		key := fixedKey(t, 1)
		raw, err := Sign(key, WindowsPrograms, statement)
		if err != nil {
			t.Fatal(err)
		}
		out, err := json.MarshalIndent(vector{string(WindowsPrograms), string(statement), PublicKey(key), string(File(raw))}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if v.PublicKey != PublicKey(fixedKey(t, 1)) || v.Context != string(WindowsPrograms) {
		t.Error("the vector's key or context is not the one this package makes")
	}
	raw, err := ParseFile([]byte(v.Sidecar))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Check(Required, []string{v.PublicKey}, Context(v.Context), []byte(v.Statement), raw); err != nil {
		t.Error(err)
	}
}
