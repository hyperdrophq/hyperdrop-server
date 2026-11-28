package loginunlock

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

// testKey is a key pair of the tests' own; the release key signs nothing here.
func testKey(seed byte) (ed25519.PrivateKey, []ed25519.PublicKey) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	return priv, []ed25519.PublicKey{priv.Public().(ed25519.PublicKey)}
}

// sealed is the code priv makes over any statement text, a well-formed one or not.
func sealed(priv ed25519.PrivateKey, statement string) string {
	return encode([]byte(statement), ed25519.Sign(priv, []byte(statement)))
}

var issuedDay = time.Date(2026, 11, 28, 15, 4, 5, 0, time.UTC)

func TestMintOpenRoundTrip(t *testing.T) {
	priv, keys := testKey(1)
	code, err := Mint(priv, "Demo.Example.com.", issuedDay)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, Prefix) || strings.ContainsAny(code, " \n=") {
		t.Fatalf("code %q is not one line under %q without padding", code, Prefix)
	}
	st, err := Open(code, keys)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Statement{Domain: "demo.example.com", Issued: "2026-11-28"}); st != want {
		t.Fatalf("Open answers %+v, want %+v", st, want)
	}
}

func TestTheStatementIsFourLines(t *testing.T) {
	priv, _ := testKey(1)
	code, err := Mint(priv, "demo.example.com", issuedDay)
	if err != nil {
		t.Fatal(err)
	}
	body, _, _ := strings.Cut(strings.TrimPrefix(code, Prefix), ".")
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		t.Fatal(err)
	}
	want := "hyperdrop company login unlock\nversion 1\ndomain demo.example.com\nissued 2026-11-28\n"
	if string(raw) != want {
		t.Fatalf("statement %q, want %q", raw, want)
	}
}

func TestOpenRefusesAnotherKey(t *testing.T) {
	priv, _ := testKey(1)
	_, other := testKey(2)
	code, err := Mint(priv, "demo.example.com", issuedDay)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(code, other); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("another key: err %v, want ErrUntrusted", err)
	}
	if _, err := Open(code, nil); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("no keys: err %v, want ErrUntrusted", err)
	}
}

func TestOpenRefusesATamperedStatement(t *testing.T) {
	priv, keys := testKey(1)
	code, err := Mint(priv, "demo.example.com", issuedDay)
	if err != nil {
		t.Fatal(err)
	}
	body, sig, _ := strings.Cut(strings.TrimPrefix(code, Prefix), ".")
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		t.Fatal(err)
	}
	at := bytes.Index(raw, []byte("demo"))
	raw[at] = 'm'
	tampered := Prefix + base64.RawURLEncoding.EncodeToString(raw) + "." + sig
	if _, err := Open(tampered, keys); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("err %v, want ErrUntrusted", err)
	}
}

func TestOpenRefusesAnUnknownLine(t *testing.T) {
	priv, keys := testKey(1)
	code := sealed(priv, "hyperdrop company login unlock\nversion 1\ndomain demo.example.com\nissued 2026-11-28\nexpires 2027-01-01\n")
	if _, err := Open(code, keys); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err %v, want ErrMalformed", err)
	}
}

func TestOpenRefusesASignedStatementOfAnotherShape(t *testing.T) {
	priv, keys := testKey(1)
	for name, statement := range map[string]string{
		"empty":            "",
		"missing issued":   "hyperdrop company login unlock\nversion 1\ndomain demo.example.com\n",
		"missing header":   "version 1\ndomain demo.example.com\nissued 2026-11-28\n",
		"another order":    "hyperdrop company login unlock\nversion 1\nissued 2026-11-28\ndomain demo.example.com\n",
		"version 2":        "hyperdrop company login unlock\nversion 2\ndomain demo.example.com\nissued 2026-11-28\n",
		"no last newline":  "hyperdrop company login unlock\nversion 1\ndomain demo.example.com\nissued 2026-11-28",
		"blank last line":  "hyperdrop company login unlock\nversion 1\ndomain demo.example.com\nissued 2026-11-28\n\n",
		"carriage returns": "hyperdrop company login unlock\r\nversion 1\r\ndomain demo.example.com\r\nissued 2026-11-28\r\n",
		"upper domain":     "hyperdrop company login unlock\nversion 1\ndomain Demo.example.com\nissued 2026-11-28\n",
		"trailing dot":     "hyperdrop company login unlock\nversion 1\ndomain demo.example.com.\nissued 2026-11-28\n",
		"wildcard":         "hyperdrop company login unlock\nversion 1\ndomain *.example.com\nissued 2026-11-28\n",
		"empty domain":     "hyperdrop company login unlock\nversion 1\ndomain \nissued 2026-11-28\n",
		"two spaces":       "hyperdrop company login unlock\nversion 1\ndomain  demo.example.com\nissued 2026-11-28\n",
		"not a day":        "hyperdrop company login unlock\nversion 1\ndomain demo.example.com\nissued 2026-02-30\n",
		"short day":        "hyperdrop company login unlock\nversion 1\ndomain demo.example.com\nissued 2026-2-3\n",
		"day and time":     "hyperdrop company login unlock\nversion 1\ndomain demo.example.com\nissued 2026-11-28T00:00:00Z\n",
	} {
		if _, err := Open(sealed(priv, statement), keys); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err %v, want ErrMalformed", name, err)
		}
	}
}

// malformedCodes are inputs that are not a code at all, whoever signed them.
func malformedCodes(priv ed25519.PrivateKey) map[string]string {
	valid, err := Mint(priv, "demo.example.com", issuedDay)
	if err != nil {
		panic(err)
	}
	rest := strings.TrimPrefix(valid, Prefix)
	body, sig, _ := strings.Cut(rest, ".")
	return map[string]string{
		"empty":             "",
		"no prefix":         rest,
		"hdcl2 prefix":      "hdcl2." + rest,
		"one part":          Prefix + body,
		"three parts":       valid + "." + sig,
		"bad base64":        Prefix + body + "!." + sig,
		"bad signature":     Prefix + body + ".!" + sig[1:],
		"short signature":   Prefix + body + "." + sig[:40],
		"padded":            Prefix + body + "." + sig + "=",
		"standard alphabet": Prefix + body + "." + strings.Repeat("+", len(sig)),
		"spaces around":     " " + valid + "\n",
		"newline inside":    Prefix + body + "." + sig[:40] + "\n" + sig[40:],
		"return inside":     Prefix + body[:20] + "\r" + body[20:] + "." + sig,
		"quoted":            `"` + valid + `"`,
		"5 MB":              Prefix + strings.Repeat("A", 5<<20) + "." + sig,
	}
}

func TestOpenRefusesMalformed(t *testing.T) {
	priv, keys := testKey(1)
	for name, code := range malformedCodes(priv) {
		if _, err := Open(code, keys); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err %v, want ErrMalformed", name, err)
		}
	}
}

func TestOpenReadsNothingPastItsCap(t *testing.T) {
	priv, keys := testKey(1)
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	code, err := Mint(priv, long, issuedDay)
	if err != nil {
		t.Fatalf("a 253-byte domain: %v", err)
	}
	if len(code) > maxCodeLen {
		t.Fatalf("the longest domain's code is %d bytes, over the cap of %d", len(code), maxCodeLen)
	}
	if _, err := Open(code, keys); err != nil {
		t.Fatal(err)
	}
	if _, err := Mint(priv, long+"e", issuedDay); !errors.Is(err, ErrMalformed) {
		t.Fatalf("a 254-byte domain: err %v, want ErrMalformed", err)
	}
}

func TestMintRefusesABadDomain(t *testing.T) {
	priv, _ := testKey(1)
	for _, domain := range []string{"a b", "", ".", "exa_mple.com", "https://x.com", "x.com/", "x.com:443", "*.x.com", "x.com..", "x.com\n", "exämple.com", "K.com"} {
		if code, err := Mint(priv, domain, issuedDay); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: code %q, err %v, want ErrMalformed", domain, code, err)
		}
	}
}

func TestMintRefusesADayOpenWouldRefuse(t *testing.T) {
	priv, _ := testKey(1)
	if code, err := Mint(priv, "demo.example.com", time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("code %q, err %v, want ErrMalformed", code, err)
	}
}

func TestNormalDomain(t *testing.T) {
	for in, want := range map[string]string{
		"Demo.Example.com.":      "demo.example.com",
		"demo.example.com":       "demo.example.com",
		"FILES.demo.example.com": "files.demo.example.com",
		"":                       "",
		"x.com..":                "x.com.",
	} {
		if got := NormalDomain(in); got != want {
			t.Errorf("NormalDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKeys(t *testing.T) {
	_, pubs := testKey(1)
	enc := base64.StdEncoding.EncodeToString(pubs[0])
	got, err := Keys([]string{enc})
	if err != nil || len(got) != 1 || !got[0].Equal(pubs[0]) {
		t.Fatalf("Keys = %v, %v", got, err)
	}
	if got, err := Keys(nil); err != nil || len(got) != 0 {
		t.Fatalf("Keys(nil) = %v, %v", got, err)
	}
	for name, bad := range map[string]string{"not base64": "!!!", "short": "AAAA", "empty": ""} {
		if _, err := Keys([]string{enc, bad}); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err %v, want ErrMalformed", name, err)
		}
	}
}

func TestTrustedKeysDecode(t *testing.T) {
	if _, err := Keys(TrustedKeys); err != nil {
		t.Fatal(err)
	}
}

// A server that trusts no release key could never be unlocked.
func TestTrustedKeysHoldAReleaseKey(t *testing.T) {
	keys, err := Keys(TrustedKeys)
	if err != nil {
		t.Fatalf("Keys(TrustedKeys): %v", err)
	}
	if len(keys) == 0 {
		t.Fatal("TrustedKeys is empty: no code could unlock a released server")
	}
}
