package serversig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestVerifyAcceptsWhatSignWrites(t *testing.T) {
	k := newKey(t)
	raw := []byte("a server binary")
	sig, err := Sign(k, "4.2.0", "amd64", raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify([]string{PublicKey(k)}, sig, raw, "amd64")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Version != "4.2.0" || got.Arch != "amd64" {
		t.Fatalf("got %+v", got)
	}
}

// withCR puts a carriage return inside the signature line's base64.
func withCR(sig []byte) []byte {
	i := bytes.Index(sig, []byte("signature ")) + len("signature ") + 10
	return append(append(append([]byte{}, sig[:i]...), '\r'), sig[i:]...)
}

func TestVerifyRefuses(t *testing.T) {
	k, other := newKey(t), newKey(t)
	raw := []byte("a server binary")
	sig, _ := Sign(k, "4.2.0", "amd64", raw)
	cases := map[string]struct {
		keys []string
		sig  []byte
		raw  []byte
		arch string
		want string
	}{
		"another key":      {[]string{PublicKey(other)}, sig, raw, "amd64", "release key"},
		"changed binary":   {[]string{PublicKey(k)}, sig, []byte("something else"), "amd64", "not the one"},
		"other arch":       {[]string{PublicKey(k)}, sig, raw, "arm64", "signed for amd64"},
		"no signature":     {[]string{PublicKey(k)}, nil, raw, "amd64", "not signed"},
		"CR in the base64": {[]string{PublicKey(k)}, withCR(sig), raw, "amd64", "malformed"},
		"garbage":          {[]string{PublicKey(k)}, []byte("hello\n"), raw, "amd64", "malformed"},
	}
	for name, c := range cases {
		_, err := Verify(c.keys, c.sig, c.raw, c.arch)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want it to mention %q", name, err, c.want)
		}
	}
}

// TrustedKeys is the server's own list: a key the server trusts and a
// client does not (or the reverse) would install binaries one side refuses.
func TestTrustedKeysMatchTheServer(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "server", "internal", "updatesig", "updatesig.go"))
	if err != nil {
		t.Fatal(err)
	}
	for name, ours := range map[string][]string{"TrustedKeys": TrustedKeys, "TrustedKeysMLDSA": TrustedKeysMLDSA} {
		block := regexp.MustCompile(`(?s)var ` + name + ` = \[\]string\{(.*?)\}`).FindSubmatch(src)
		if block == nil {
			t.Fatalf("no %s in server/internal/updatesig/updatesig.go", name)
		}
		var server []string
		for _, m := range regexp.MustCompile(`"([^"]+)"`).FindAllSubmatch(block[1], -1) {
			server = append(server, string(m[1]))
		}
		if len(ours) == 0 || !slices.Equal(server, ours) {
			t.Errorf("serversig.%s = %v, the server trusts %v", name, ours, server)
		}
	}
}
