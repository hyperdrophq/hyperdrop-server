package pushseal

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func newKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestASealedMessageOpensOnlyWithItsKey(t *testing.T) {
	k := newKey(t)
	m := Message{V: 1, Kind: "inboxReceived", Title: "Client uploads", Body: "brief-v2.docx",
		Thread: "inbox-r1", Tag: "e1", Unseen: 3, Ref: "r1"}
	ct, err := Seal(k.PublicKey().Bytes(), m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := base64.StdEncoding.Strict().DecodeString(ct); err != nil {
		t.Fatalf("not standard base64: %v", err)
	}
	got, err := Open(k, ct)
	if err != nil || got != m {
		t.Fatalf("opened %+v, %v", got, err)
	}
	if _, err := Open(newKey(t), ct); err == nil {
		t.Fatal("another key opened it")
	}
	again, _ := Seal(k.PublicKey().Bytes(), m)
	if again == ct {
		t.Fatal("two seals of one message are equal: the ephemeral key is not fresh")
	}
}

func TestAnOversizedMessageIsCutToFit(t *testing.T) {
	k := newKey(t)
	m := Message{V: 1, Kind: "inboxReceived", Title: strings.Repeat("Ünïcödé ", 600),
		Body: strings.Repeat("ファイル", 2000), Thread: "inbox-r1", Tag: "e1"}
	ct, err := Seal(k.PublicKey().Bytes(), m)
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) > MaxCiphertext {
		t.Fatalf("ciphertext %d characters, limit %d", len(ct), MaxCiphertext)
	}
	got, _ := Open(k, ct)
	if !utf8.ValidString(got.Title) || !utf8.ValidString(got.Body) || !strings.HasSuffix(got.Body, "…") {
		t.Fatalf("cut badly: title %q… body %q…", got.Title[:20], got.Body[:20])
	}
	if got.Thread != "inbox-r1" || got.Tag != "e1" || got.Kind != "inboxReceived" {
		t.Fatalf("a cut touched the routing fields: %+v", got)
	}
}

func TestOnlyAUsableX25519KeyIsAccepted(t *testing.T) {
	if err := ParsePublicKey(newKey(t).PublicKey().Bytes()); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{"short": make([]byte, 31), "long": make([]byte, 33),
		"all zero (low order)": make([]byte, 32)} {
		if ParsePublicKey(raw) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// fixturePath is the file the iPhone tests open with CryptoKit: Go seals,
// Swift opens, so the two HPKE implementations are proven to agree.
var fixturePath = filepath.Join("..", "..", "platforms", "ios", "HyperDropTests", "Fixtures", "push-hpke.json")

// swiftTag is the push tag the Swift fixture's message names its account by
// (`PushFixtureKey.tag`, which the iPhone's tests pin to the fixture): a
// made-up value in the minted shape, since a push never names an account by
// its entry id.
const swiftTag = "3f9d2b7c1e8a4605b2d9c0e7f1a3b5c8"

type fixture struct {
	PrivateKey string  `json:"privateKey"` // hex, raw X25519
	PublicKey  string  `json:"publicKey"`  // base64, raw X25519
	Info       string  `json:"info"`
	Ciphertext string  `json:"ciphertext"`
	Message    Message `json:"message"`
}

func TestTheSwiftFixtureOpensWithItsKey(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	k, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	m := Message{V: 1, Kind: "inboxReceived", Title: "Band photos", Body: "Received 23 files",
		Thread: "inbox-Ab3dE5gH9k", Tag: swiftTag, Unseen: 23, Ref: "Ab3dE5gH9k"}
	if os.Getenv("HYPERDROP_UPDATE_PUSH_FIXTURE") == "1" {
		ct, err := Seal(k.PublicKey().Bytes(), m)
		if err != nil {
			t.Fatal(err)
		}
		f := fixture{PrivateKey: hex.EncodeToString(seed), PublicKey: base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()),
			Info: Info, Ciphertext: ct, Message: m}
		b, _ := json.MarshalIndent(f, "", "  ")
		if err := os.MkdirAll(filepath.Dir(fixturePath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fixturePath, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("%v (run with HYPERDROP_UPDATE_PUSH_FIXTURE=1 to create it)", err)
	}
	var f fixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if f.Info != Info || !bytes.Equal(must(base64.StdEncoding.DecodeString(f.PublicKey)), k.PublicKey().Bytes()) {
		t.Fatal("the fixture's info or key drifted from this package")
	}
	got, err := Open(k, f.Ciphertext)
	if err != nil || got != m || f.Message != m {
		t.Fatalf("fixture opens to %+v (%v), records %+v", got, err, f.Message)
	}
}

// androidFixturePath is the file the Android tests open through the
// in-process core: pushes this package sealed, as the server seals them, so
// the phone's handling is tested on real ciphertexts.
var androidFixturePath = filepath.Join("..", "..", "platforms", "android", "app", "src", "androidTest", "assets", "push-fixtures.json")

type androidPush struct {
	Ciphertext string  `json:"ciphertext"`
	Message    Message `json:"message"`
}

type androidFixture struct {
	PrivateKey string                 `json:"privateKey"` // base64, raw X25519: what push-device-key holds
	PublicKey  string                 `json:"publicKey"`  // base64, raw X25519
	Account    string                 `json:"account"`    // the entry id the tests register
	Tag        string                 `json:"tag"`        // the tag the tests keep as push-tag-<account>
	Pushes     map[string]androidPush `json:"pushes"`
}

// androidTag is the push tag the fixture's account holds: a push names its
// account by the tag the core minted for it, never by the entry id. A made-up
// value in the minted shape (32 lowercase hex); strangerTag is one no entry
// holds.
const (
	androidTag  = "7a3c19e04b5d82f6a1c0e9d74b3f2a58"
	strangerTag = "c6b1f0e2d9a8473c5e1b0a9f8d7c6e5b"
)

// androidPushes are the fixture's messages (fixture words, not the server's).
// otherKey is sealed to another key, so this fixture's key cannot open it.
var androidPushes = map[string]Message{
	"inboxReceived":  {V: 1, Kind: "inboxReceived", Title: "Band photos", Body: "Received 23 files", Thread: "inbox-Ab3dE5gH9k", Tag: androidTag, Unseen: 23, Ref: "Ab3dE5gH9k"},
	"accessRevoked":  {V: 1, Kind: "accessRevoked", Title: "Folder access removed", Body: "“Holiday” no longer shows its files.", Thread: "revoked", Tag: androidTag, Ref: "Sh4reId0001"},
	"domain":         {V: 1, Kind: "domain", Title: "photos.example.com stopped working", Body: "Links using this address no longer reach your files.", Thread: "domain", Tag: androidTag},
	"serverUpdate":   {V: 1, Kind: "serverUpdate", Title: "Update HyperDrop Server", Body: "Version 1.4.0 is available.", Thread: "server-update", Tag: androidTag},
	"unknownAccount": {V: 1, Kind: "inboxReceived", Title: "Elsewhere", Body: "Received 1 file", Thread: "inbox-Zz9yX8wV7u", Tag: strangerTag, Unseen: 1, Ref: "Zz9yX8wV7u"},
	"otherKey":       {V: 1, Kind: "inboxReceived", Title: "Not for this phone", Body: "Received 2 files", Thread: "inbox-Ab3dE5gH9k", Tag: androidTag, Unseen: 2, Ref: "Ab3dE5gH9k"},
}

// seedFrom is the 32 bytes first, first+1, ..., first+31.
func seedFrom(first int) []byte {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + first)
	}
	return seed
}

func TestTheAndroidFixturesOpenWithTheirKey(t *testing.T) {
	// A throwaway key for the Android tests; it opens nothing but this fixture.
	seed, other := seedFrom(65), seedFrom(129)
	pub, err := PublicKeyOf(seed)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, err := PublicKeyOf(other)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("HYPERDROP_UPDATE_ANDROID_PUSH_FIXTURE") == "1" {
		f := androidFixture{PrivateKey: base64.StdEncoding.EncodeToString(seed), PublicKey: base64.StdEncoding.EncodeToString(pub),
			Account: "entry-7", Tag: androidTag, Pushes: map[string]androidPush{}}
		for name, m := range androidPushes {
			to := pub
			if name == "otherKey" {
				to = otherPub
			}
			ct, err := Seal(to, m)
			if err != nil {
				t.Fatal(err)
			}
			f.Pushes[name] = androidPush{Ciphertext: ct, Message: m}
		}
		b, _ := json.MarshalIndent(f, "", "  ")
		if err := os.MkdirAll(filepath.Dir(androidFixturePath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(androidFixturePath, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(androidFixturePath)
	if err != nil {
		t.Fatalf("%v (run with HYPERDROP_UPDATE_ANDROID_PUSH_FIXTURE=1 to create it)", err)
	}
	var f androidFixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if f.PrivateKey != base64.StdEncoding.EncodeToString(seed) || f.PublicKey != base64.StdEncoding.EncodeToString(pub) || f.Account != "entry-7" || f.Tag != androidTag {
		t.Fatal("the fixture's key, account or tag drifted from this test")
	}
	if len(f.Pushes) != len(androidPushes) {
		t.Fatalf("the fixture holds %d pushes, this test %d", len(f.Pushes), len(androidPushes))
	}
	for name, want := range androidPushes {
		p, ok := f.Pushes[name]
		if !ok || p.Message != want {
			t.Fatalf("%s: the fixture records %+v, this test %+v", name, p.Message, want)
		}
		got, err := OpenRaw(seed, p.Ciphertext)
		if name == "otherKey" {
			if err == nil {
				t.Fatalf("otherKey opened with the fixture's key: %+v", got)
			}
			if got, err := OpenRaw(other, p.Ciphertext); err != nil || got != want {
				t.Fatalf("otherKey opens to %+v (%v) with its own key", got, err)
			}
			continue
		}
		if err != nil || got != want {
			t.Fatalf("%s opens to %+v (%v), records %+v", name, got, err, want)
		}
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// TestTheLimitsAgree pins the arithmetic between the two caps: a plaintext of
// exactly MaxPlaintext bytes seals to at most MaxCiphertext characters, which
// stays under the relay's limit (names PushCiphertextLimit, 3,976).
func TestTheLimitsAgree(t *testing.T) {
	const relayLimit = 3976
	if n := 4 * ((32 + MaxPlaintext + 16 + 2) / 3); n > MaxCiphertext || MaxCiphertext > relayLimit {
		t.Fatalf("a %d-byte plaintext seals to %d characters; caps %d and relay %d", MaxPlaintext, n, MaxCiphertext, relayLimit)
	}
}
