package joincode

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// A computer signing in phone first (contract 1.6) shows "hddesk2:"
// followed by unpadded base64url of {"k":key,"l":label,"p":platform}: key
// is the public half of an Ed25519 key pair the computer made for this one
// attempt (unpadded base64url of its 32 bytes), label what the computer
// calls itself and platform its system. The code names no server: the phone
// that scans it expects the key on its own server and shows that server's
// address for the person to type on the computer, which arrives there and
// signs ArriveMessage with the private half. Only a code in exactly this
// shape decodes.

// ComputerKeyPrefix is the format of a phone-first computer's code.
const ComputerKeyPrefix = "hddesk2:"

// ArrivePrefix starts the text a phone-first computer signs. The server
// builds the same text itself; TestServerDesktopArriveMessageFixture here
// and the server's TestDesktopArriveMessageFixture hold one fixture.
const ArrivePrefix = "hddesk2-arrive\n"

// ComputerCodeFor is how long a phone-first computer shows one code, and how
// long a phone waits for it to arrive. The server's expectation lasts as
// long (server/internal/api desktopExpectFor, pinned to this by
// TestTheExpectationLastsAsLongAsTheCode), so an address typed while the
// code shows finds it.
const ComputerCodeFor = 5 * time.Minute

// computerLabelMax bounds a code's label in bytes.
const computerLabelMax = 256

// ComputerPlatforms are the systems a phone-first computer names.
var ComputerPlatforms = map[string]bool{"macos": true, "windows": true, "linux": true}

// ComputerKey is what a phone-first computer's code carries.
type ComputerKey struct {
	// Key is the computer's Ed25519 public key, unpadded base64url.
	Key      string
	Label    string
	Platform string
}

type computerKeyWire struct {
	K string `json:"k"`
	L string `json:"l"`
	P string `json:"p"`
}

func (k ComputerKey) validate() error {
	if b, err := base64.RawURLEncoding.DecodeString(k.Key); err != nil || len(b) != ed25519.PublicKeySize ||
		base64.RawURLEncoding.EncodeToString(b) != k.Key {
		return fmt.Errorf("%w: the computer's key is not an Ed25519 public key", ErrInvalid)
	}
	if k.Label == "" || len(k.Label) > computerLabelMax || !utf8.ValidString(k.Label) || strings.TrimSpace(k.Label) == "" {
		return fmt.Errorf("%w: the computer's label is empty, too long or not text", ErrInvalid)
	}
	if !ComputerPlatforms[k.Platform] {
		return fmt.Errorf("%w: the computer's system is not macos, windows or linux", ErrInvalid)
	}
	return nil
}

// EncodeComputerKey is k's code.
func EncodeComputerKey(k ComputerKey) (string, error) {
	if err := k.validate(); err != nil {
		return "", err
	}
	b, err := json.Marshal(computerKeyWire{K: k.Key, L: k.Label, P: k.Platform})
	if err != nil {
		return "", err
	}
	return ComputerKeyPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// DecodeComputerKey reads a phone-first computer's code, surrounding space
// aside: the prefix in exactly that spelling, unpadded base64url, and the
// JSON object EncodeComputerKey writes, byte for byte, with each field
// valid. Anything else is ErrInvalid.
func DecodeComputerKey(text string) (ComputerKey, error) {
	text = strings.TrimSpace(text)
	if len(text) > MaxLen {
		return ComputerKey{}, fmt.Errorf("%w: the code is too long", ErrInvalid)
	}
	body, ok := strings.CutPrefix(text, ComputerKeyPrefix)
	if !ok {
		return ComputerKey{}, fmt.Errorf("%w: not a computer's sign-in code", ErrInvalid)
	}
	// The decoder skips line breaks, which the alphabet does not hold.
	if strings.ContainsAny(body, "\r\n") {
		return ComputerKey{}, fmt.Errorf("%w: the code is not base64url", ErrInvalid)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(body)
	if err != nil {
		return ComputerKey{}, fmt.Errorf("%w: the code is not base64url", ErrInvalid)
	}
	var w computerKeyWire
	if err := json.Unmarshal(raw, &w); err != nil {
		return ComputerKey{}, fmt.Errorf("%w: the code does not hold a computer's key", ErrInvalid)
	}
	// Only the bytes EncodeComputerKey writes decode: no other field, order,
	// spacing, escape or repeated key.
	if again, err := json.Marshal(w); err != nil || !bytes.Equal(again, raw) {
		return ComputerKey{}, fmt.Errorf("%w: the code is not a computer's key as computers write it", ErrInvalid)
	}
	k := ComputerKey{Key: w.K, Label: w.L, Platform: w.P}
	if err := k.validate(); err != nil {
		return ComputerKey{}, err
	}
	return k, nil
}

// ArriveMessage is the text a phone-first computer signs to prove it holds
// key at the server whose identity (GET /api/health's serverID) is
// serverID.
func ArriveMessage(serverID, key string) string {
	return ArrivePrefix + serverID + "\n" + key
}

// ComputerKeyPair is one attempt's key pair. It is held in memory for the
// attempt alone, never written anywhere.
type ComputerKeyPair struct {
	// Key is the public half, unpadded base64url, as the code carries it.
	Key  string
	priv ed25519.PrivateKey
}

// NewComputerKeyPair makes a key pair for one attempt.
func NewComputerKeyPair() (ComputerKeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return ComputerKeyPair{}, err
	}
	return ComputerKeyPair{Key: base64.RawURLEncoding.EncodeToString(pub), priv: priv}, nil
}

// Prove is the arrival's proof for the server whose identity is serverID:
// the signature over ArriveMessage, unpadded base64url.
func (p ComputerKeyPair) Prove(serverID string) string {
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(p.priv, []byte(ArriveMessage(serverID, p.Key))))
}

// Format hides the private half for every verb.
func (p ComputerKeyPair) Format(f fmt.State, _ rune) {
	fmt.Fprintf(f, "ComputerKeyPair{Key:%s}", p.Key)
}
