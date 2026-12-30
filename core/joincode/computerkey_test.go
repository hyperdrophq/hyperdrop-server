package joincode

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fixtureKey is 32 bytes 0..31, base64url.
const fixtureKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"

func TestHddesk2RoundTripsAndRefusesGarbage(t *testing.T) {
	k := ComputerKey{Key: fixtureKey, Label: `Maya's "MacBook" <Pro> & ☕`, Platform: "macos"}
	code, err := EncodeComputerKey(k)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, "hddesk2:") {
		t.Fatalf("code %q", code)
	}
	got, err := DecodeComputerKey("  " + code + "\n")
	if err != nil || got != k {
		t.Fatalf("decode = %+v, %v; want %+v", got, err, k)
	}
	// The pinned fixture: the exact bytes every computer writes.
	const fixture = "hddesk2:eyJrIjoiQUFFQ0F3UUZCZ2NJQ1FvTERBME9EeEFSRWhNVUZSWVhHQmthR3h3ZEhoOCIsImwiOiJXb3JrIE1hYyIsInAiOiJtYWNvcyJ9"
	if code, _ := EncodeComputerKey(ComputerKey{Key: fixtureKey, Label: "Work Mac", Platform: "macos"}); code != fixture {
		t.Fatalf("the fixture's code is %q, want %q", code, fixture)
	}

	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	good := `{"k":"` + fixtureKey + `","l":"Mac","p":"linux"}`
	if _, err := DecodeComputerKey("hddesk2:" + b64(good)); err != nil {
		t.Fatalf("a well-formed code: %v", err)
	}
	for name, text := range map[string]string{
		"empty":                 "",
		"the prefix alone":      "hddesk2:",
		"a hddesk1 code":        "hddesk1." + b64(good),
		"a dot for the colon":   "hddesk2." + b64(good),
		"upper case":            "HDDESK2:" + b64(good),
		"padded base64":         "hddesk2:" + base64.URLEncoding.EncodeToString([]byte(good+" ")),
		"standard base64":       "hddesk2:" + base64.StdEncoding.EncodeToString([]byte(`{"k":"`+fixtureKey+`","l":"Mac?>","p":"linux"}`)),
		"not json":              "hddesk2:" + b64("hello"),
		"an array":              "hddesk2:" + b64(`["`+fixtureKey+`","Mac","linux"]`),
		"an extra field":        "hddesk2:" + b64(`{"k":"`+fixtureKey+`","l":"Mac","p":"linux","s":"https://x"}`),
		"a missing field":       "hddesk2:" + b64(`{"k":"`+fixtureKey+`","l":"Mac"}`),
		"fields reordered":      "hddesk2:" + b64(`{"l":"Mac","k":"`+fixtureKey+`","p":"linux"}`),
		"a repeated key":        "hddesk2:" + b64(`{"k":"`+fixtureKey+`","k":"`+fixtureKey+`","l":"Mac","p":"linux"}`),
		"spacing":               "hddesk2:" + b64(`{"k": "`+fixtureKey+`","l":"Mac","p":"linux"}`),
		"trailing data":         "hddesk2:" + b64(good+`{}`),
		"a short key":           "hddesk2:" + b64(`{"k":"AAEC","l":"Mac","p":"linux"}`),
		"a padded key":          "hddesk2:" + b64(`{"k":"`+fixtureKey+`=","l":"Mac","p":"linux"}`),
		"a phone's platform":    "hddesk2:" + b64(`{"k":"`+fixtureKey+`","l":"Mac","p":"ios"}`),
		"a blank label":         "hddesk2:" + b64(`{"k":"`+fixtureKey+`","l":"  ","p":"linux"}`),
		"a label too long":      "hddesk2:" + b64(`{"k":"`+fixtureKey+`","l":"`+strings.Repeat("a", 257)+`","p":"linux"}`),
		"a code with a newline": "hddesk2:" + b64(good) + "\nyes",
		"too long":              "hddesk2:" + strings.Repeat("A", MaxLen),
	} {
		if _, err := DecodeComputerKey(text); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	for name, k := range map[string]ComputerKey{
		"no key":      {Label: "Mac", Platform: "macos"},
		"no label":    {Key: fixtureKey, Platform: "macos"},
		"no platform": {Key: fixtureKey, Label: "Mac"},
	} {
		if _, err := EncodeComputerKey(k); !errors.Is(err, ErrInvalid) {
			t.Errorf("encode %s: %v, want ErrInvalid", name, err)
		}
	}
	// No other format decodes a computer's key code.
	if _, err := Decode(fixture); err == nil {
		t.Fatal("Decode read a hddesk2 code")
	}
}

// The server builds the arrival's text itself; this fixture is pinned in
// the server's TestDesktopArriveMessageFixture too.
func TestServerDesktopArriveMessageFixture(t *testing.T) {
	const want = "hddesk2-arrive\nsrv-1\nAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	if got := ArriveMessage("srv-1", fixtureKey); got != want {
		t.Fatalf("message %q, want %q", got, want)
	}
}

func TestAProofVerifiesForItsServerAlone(t *testing.T) {
	p, err := NewComputerKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := base64.RawURLEncoding.DecodeString(p.Key)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		t.Fatalf("key %q", p.Key)
	}
	sig, err := base64.RawURLEncoding.DecodeString(p.Prove("srv-1"))
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, []byte(ArriveMessage("srv-1", p.Key)), sig) {
		t.Fatal("the proof does not verify for its server")
	}
	if ed25519.Verify(pub, []byte(ArriveMessage("srv-2", p.Key)), sig) {
		t.Fatal("the proof verifies for another server")
	}
	other, _ := NewComputerKeyPair()
	if other.Key == p.Key {
		t.Fatal("two attempts made one key")
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if s := fmt.Sprintf(verb, p); s != "ComputerKeyPair{Key:"+p.Key+"}" {
			t.Fatalf("%s formats the pair as %q", verb, s)
		}
	}
}

// The server's expectation lives as long as the computer shows its code. The
// server links no client package, so this reads its source.
func TestTheExpectationLastsAsLongAsTheCode(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "server", "internal", "api", "desktopexpect.go"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^const desktopExpectFor = (\d+) \* time\.Minute$`).FindSubmatch(src)
	if m == nil {
		t.Fatal("server/internal/api/desktopexpect.go declares no desktopExpectFor in minutes")
	}
	n, _ := strconv.Atoi(string(m[1]))
	if got := time.Duration(n) * time.Minute; got != ComputerCodeFor {
		t.Fatalf("the server's expectation lasts %v, the computer's code %v", got, ComputerCodeFor)
	}
}

// fixtureKey's two spellings are one key to a loose decoder, which is why
// the strict one refuses the second.
func TestTheOtherSpellingIsTheSameBytes(t *testing.T) {
	alt := fixtureKey[:len(fixtureKey)-1] + "9"
	a, _ := base64.RawURLEncoding.DecodeString(fixtureKey)
	b, err := base64.RawURLEncoding.DecodeString(alt)
	if err != nil || string(a) != string(b) {
		t.Fatalf("%q and %q decode apart: %v", fixtureKey, alt, err)
	}
}
