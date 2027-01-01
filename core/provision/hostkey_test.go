package provision

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func testHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testAddr(t *testing.T, host string, port int) net.Addr {
	t.Helper()
	ip := net.ParseIP(host)
	if ip == nil {
		ip = net.ParseIP("203.0.113.9")
	}
	return &net.TCPAddr{IP: ip, Port: port}
}

func newHostKeys(t *testing.T) *HostKeys {
	t.Helper()
	return &HostKeys{Path: filepath.Join(t.TempDir(), "known_hosts")}
}

func TestKnownHostsFollowsTheConfigDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HYPERDROP_CONFIG_DIR", dir)
	if got := DefaultKnownHostsPath(); got != filepath.Join(dir, "known_hosts") {
		t.Fatalf("known_hosts at %q", got)
	}
}

// First contact with a brand-new VPS has nothing to compare against, so it is
// recorded rather than refused, and the fingerprint is reported so the
// operator can check it against their provider's console.
func TestFirstContactRecordsTheHostKey(t *testing.T) {
	hk := newHostKeys(t)
	var learned string
	hk.OnLearn = func(fp string) { learned = fp }
	key := testHostKey(t)

	if err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), key); err != nil {
		t.Fatalf("first contact refused: %v", err)
	}
	if want := ssh.FingerprintSHA256(key); learned != want {
		t.Errorf("OnLearn fingerprint = %q, want %q", learned, want)
	}
	if !hk.Known("203.0.113.9", 22) {
		t.Error("host not recorded after first contact")
	}
}

func TestSameHostKeyIsAcceptedAgain(t *testing.T) {
	hk := newHostKeys(t)
	key := testHostKey(t)
	cb := hk.Callback("203.0.113.9", 22)
	if err := cb("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), key); err != nil {
		t.Fatal(err)
	}
	if err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), key); err != nil {
		t.Errorf("second contact with the same key refused: %v", err)
	}
}

// The whole point: once a host is known, a different key means something is
// answering that is not the machine we installed onto, so the credentials
// must not be sent.
func TestChangedHostKeyIsRefused(t *testing.T) {
	hk := newHostKeys(t)
	first, second := testHostKey(t), testHostKey(t)
	if err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), first); err != nil {
		t.Fatal(err)
	}

	err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), second)
	if err == nil {
		t.Fatal("a changed host key was accepted")
	}
	var changed *HostKeyChangedError
	if !errors.As(err, &changed) {
		t.Fatalf("err = %v (%T), want *HostKeyChangedError", err, err)
	}
	if changed.Expected != ssh.FingerprintSHA256(first) || changed.Got != ssh.FingerprintSHA256(second) {
		t.Errorf("error names %q/%q, want %q/%q",
			changed.Expected, changed.Got,
			ssh.FingerprintSHA256(first), ssh.FingerprintSHA256(second))
	}
}

// A changed key's sentence sends the reader to Server Management to confirm the
// new key, and never to editing known_hosts by hand.
func TestAChangedHostKeySaysToConfirmTheNewKeyInServerManagement(t *testing.T) {
	err := &HostKeyChangedError{Host: "203.0.113.9:22", Expected: "SHA256:old", Got: "SHA256:new", Path: "/home/me/known_hosts"}
	msg := err.Error()
	for _, want := range []string{"203.0.113.9:22", "SHA256:old", "SHA256:new", "Server Management", "Check on the server's row"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the message does not name %q: %q", want, msg)
		}
	}
	for _, bad := range []string{"/home/me/known_hosts", "remove its line"} {
		if strings.Contains(msg, bad) {
			t.Errorf("the message names %q: %q", bad, msg)
		}
	}
}

// Two servers must not share a record.
func TestDifferentHostsAreRecordedSeparately(t *testing.T) {
	hk := newHostKeys(t)
	a, b := testHostKey(t), testHostKey(t)
	if err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), a); err != nil {
		t.Fatal(err)
	}
	if err := hk.Callback("198.51.100.4", 22)("198.51.100.4:22", testAddr(t, "198.51.100.4", 22), b); err != nil {
		t.Errorf("second host refused: %v", err)
	}
	if err := hk.Callback("198.51.100.4", 22)("198.51.100.4:22", testAddr(t, "198.51.100.4", 22), a); err == nil {
		t.Error("host b accepted host a's key")
	}
}

// A non-default port is part of the identity, so the same IP on two ports is
// two records.
func TestPortIsPartOfTheHostIdentity(t *testing.T) {
	hk := newHostKeys(t)
	a, b := testHostKey(t), testHostKey(t)
	if err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), a); err != nil {
		t.Fatal(err)
	}
	if err := hk.Callback("203.0.113.9", 2222)("[203.0.113.9]:2222", testAddr(t, "203.0.113.9", 2222), b); err != nil {
		t.Errorf("same IP on another port refused: %v", err)
	}
}

// --host-key lets an operator who read the fingerprint off their provider's
// console close the first-contact window entirely.
func TestPinnedFingerprintMustMatchOnFirstContact(t *testing.T) {
	key := testHostKey(t)
	other := testHostKey(t)

	hk := newHostKeys(t)
	hk.Pin = ssh.FingerprintSHA256(other)
	err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), key)
	if err == nil {
		t.Fatal("a key that does not match the pin was accepted")
	}
	if !strings.Contains(err.Error(), ssh.FingerprintSHA256(key)) {
		t.Errorf("error %q does not name the key actually presented", err)
	}
	if hk.Known("203.0.113.9", 22) {
		t.Error("a refused key was recorded")
	}

	hk2 := newHostKeys(t)
	hk2.Pin = ssh.FingerprintSHA256(key)
	if err := hk2.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), key); err != nil {
		t.Errorf("matching pin refused: %v", err)
	}
}

// A pin mismatch is detectable with errors.Is, so a front end can give it a
// machine code, and it keeps its sentence naming both fingerprints.
func TestAPinMismatchIsErrHostKeyMismatch(t *testing.T) {
	key, other := testHostKey(t), testHostKey(t)
	hk := newHostKeys(t)
	hk.Pin = ssh.FingerprintSHA256(other)
	err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), key)
	if !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("err = %v (%T), want ErrHostKeyMismatch", err, err)
	}
	want := "host key for 203.0.113.9 is " + ssh.FingerprintSHA256(key) + ", but " + ssh.FingerprintSHA256(other) + " was required"
	if err.Error() != want {
		t.Errorf("message = %q, want %q", err.Error(), want)
	}
	var mismatch *HostKeyMismatchError
	if !errors.As(err, &mismatch) || mismatch.Got != ssh.FingerprintSHA256(key) || mismatch.Pin != ssh.FingerprintSHA256(other) {
		t.Errorf("mismatch %+v", mismatch)
	}
}

// A rebuilt server is a legitimate, ordinary event: same address, new host
// key. A pin naming the new key is NOT enough to replace the recorded one:
// a fingerprint anybody can read off a refusal must not be a way through.
// Only Adopt, set once a person confirmed that key in a window, replaces
// the record.
func TestAPinAloneNeverReplacesARecordedKey(t *testing.T) {
	hk := newHostKeys(t)
	old, rebuilt := testHostKey(t), testHostKey(t)
	if err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), old); err != nil {
		t.Fatal(err)
	}
	hk.Pin = ssh.FingerprintSHA256(rebuilt)
	err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), rebuilt)
	var changed *HostKeyChangedError
	if !errors.As(err, &changed) || changed.Expected != ssh.FingerprintSHA256(old) || changed.Got != ssh.FingerprintSHA256(rebuilt) {
		t.Fatalf("a pin replaced the recorded key: %v", err)
	}
	if got, _ := hk.Recorded("203.0.113.9", 22); got != ssh.FingerprintSHA256(old) {
		t.Fatalf("recorded %q, want the old key", got)
	}
}

func TestAdoptReplacesTheRecordedKeyWithThePin(t *testing.T) {
	hk := newHostKeys(t)
	old, rebuilt := testHostKey(t), testHostKey(t)
	if err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), old); err != nil {
		t.Fatal(err)
	}
	// Adopt without a pin adopts nothing.
	hk.Adopt = true
	if err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), rebuilt); err == nil {
		t.Fatal("Adopt with no pin accepted a changed key")
	}
	// Adopt with a pin naming another key than the one presented refuses.
	hk.Pin = ssh.FingerprintSHA256(testHostKey(t))
	if err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), rebuilt); !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("err = %v, want a mismatch", err)
	}
	var learned string
	hk.OnLearn = func(fp string) { learned = fp }
	hk.Pin = ssh.FingerprintSHA256(rebuilt)
	if err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), rebuilt); err != nil {
		t.Fatalf("Adopt with the pin did not replace the key: %v", err)
	}
	if learned != ssh.FingerprintSHA256(rebuilt) {
		t.Fatalf("learned %q", learned)
	}
	hk.Pin, hk.Adopt = "", false
	if err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), rebuilt); err != nil {
		t.Errorf("record not updated: the next connection is still refused: %v", err)
	}
	if err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), old); err == nil {
		t.Error("the superseded key is still accepted")
	}
}

// Recorded names the fingerprint known_hosts holds for a host, and nothing
// for a host it does not hold or a missing file.
func TestRecordedNamesTheRecordedFingerprint(t *testing.T) {
	hk := newHostKeys(t)
	if got, err := hk.Recorded("203.0.113.9", 22); got != "" || err != nil {
		t.Fatalf("missing file: %q, %v", got, err)
	}
	key := testHostKey(t)
	if err := hk.Callback("203.0.113.9", 22)("203.0.113.9:22", testAddr(t, "203.0.113.9", 22), key); err != nil {
		t.Fatal(err)
	}
	if got, err := hk.Recorded("203.0.113.9", 22); got != ssh.FingerprintSHA256(key) || err != nil {
		t.Fatalf("recorded %q, %v", got, err)
	}
	if got, _ := hk.Recorded("203.0.113.9", 2222); got != "" {
		t.Fatalf("another port recorded %q", got)
	}
}
